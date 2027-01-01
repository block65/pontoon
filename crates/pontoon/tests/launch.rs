//! `pontoon up`, `start` and `restart` against a stand-in QEMU.
//!
//! This test binary is its own stand-in: run under the name
//! `qemu-system-x86_64` (a symlink pontoon finds first on PATH) it plays
//! QEMU's part as pontoon sees it. It locks its `-pidfile`, prints the boot
//! token to its console log, serves the agent port, and greets its peer on
//! each link network descriptor it was handed. What it found goes to a JSON
//! record the tests read. Run under any other name it runs the tests.

#[path = "support/fake_agent.rs"]
mod fake_agent;

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::fd::FromRawFd as _;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use fake_agent::{FakeAgent, exit};
use pontoon::agent_proto::EXIT_CODE;
use pontoon::vmstate::{QEMU, lock_holder};
use serde_json::{Value, json};

// ── the stand-in QEMU ────────────────────────────────────────────────────────

/// The value after `flag` in argv.
fn arg_after<'a>(argv: &'a [String], flag: &str) -> Option<&'a str> {
    let at = argv.iter().position(|arg| arg == flag)?;
    argv.get(at + 1).map(String::as_str)
}

/// `key=value` out of a comma-separated QEMU option string.
fn option<'a>(spec: &'a str, key: &str) -> Option<&'a str> {
    spec.split(',')
        .find_map(|opt| opt.strip_prefix(key)?.strip_prefix('='))
}

/// Whether `vm` is named in the comma list in environment variable `var`.
fn named_in(var: &str, vm: &str) -> bool {
    std::env::var(var).is_ok_and(|list| list.split(',').any(|name| name == vm))
}

fn fake_qemu(argv: &[String]) -> ExitCode {
    let name = arg_after(argv, "-name")
        .and_then(|value| option(value, "guest"))
        .unwrap_or_default()
        .to_owned();
    let vm = name.rsplit('.').next().unwrap_or_default().to_owned();
    let Some(pidfile) = arg_after(argv, "-pidfile") else {
        // Named only, as an orphan or another project's QEMU: wait to be killed.
        loop {
            std::thread::sleep(Duration::from_mins(1));
        }
    };
    if named_in("FAKE_QEMU_FAIL", &vm) {
        eprintln!("qemu-system-x86_64: boom");
        return ExitCode::from(1);
    }
    let pidfile = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(pidfile)
        .unwrap();
    // SAFETY: lockf on a descriptor this process holds.
    assert_eq!(
        unsafe { libc::lockf(std::os::fd::AsRawFd::as_raw_fd(&pidfile), libc::F_TLOCK, 0) },
        0
    );
    write!(&pidfile, "{}", std::process::id()).unwrap();

    // SAFETY: umask and getsid have no preconditions; the umask is put back at once.
    let umask = unsafe {
        let old = libc::umask(0o077);
        libc::umask(old);
        old
    };
    // SAFETY: as above.
    let sid = unsafe { libc::getsid(0) };
    let fds: Vec<i32> = fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
        .collect();
    let mut links = BTreeMap::new();
    for spec in argv.iter().filter(|arg| arg.starts_with("stream,")) {
        let fd: i32 = option(spec, "addr.str").unwrap().parse().unwrap();
        links.insert(option(spec, "id").unwrap().to_owned(), fd);
    }
    let record_dir = PathBuf::from(std::env::var("FAKE_QEMU_RECORD").unwrap());
    let record = json!({
        "argv": argv,
        "umask": umask,
        "session_leader": i64::from(sid) == i64::from(std::process::id()),
        "fds": fds,
        "links": links,
    });
    fs::write(record_dir.join(format!("{vm}.json")), record.to_string()).unwrap();

    take_up_secrets(argv, &vm, &record_dir);

    // Greet the far end of each link and note what it says back.
    for (id, fd) in links {
        // SAFETY: pontoon handed this descriptor to this process alone.
        let mut stream = unsafe { UnixStream::from_raw_fd(fd) };
        let heard = record_dir.join(format!("{vm}.{id}.heard"));
        let me = vm.clone();
        std::thread::spawn(move || {
            stream
                .write_all(format!("hello from {me}\n").as_bytes())
                .unwrap();
            let mut got = [0_u8; 64];
            if let Ok(read) = stream.read(&mut got) {
                fs::write(heard, &got[..read]).unwrap();
            }
        });
    }

    let console =
        arg_after_prefix(argv, "socket,id=char0,").and_then(|spec| option(spec, "logfile"));
    let agent = arg_after_prefix(argv, "socket,id=char2,").and_then(|spec| option(spec, "path"));
    let status: i32 = i32::from(named_in("FAKE_QEMU_UNHEALTHY", &vm));
    let _agent = agent.map(|path| {
        // As QEMU, replace the socket an earlier run left.
        let _ = fs::remove_file(path);
        FakeAgent::start(
            Path::new(path),
            Box::new(move |conn, _, _| conn.write_all(&exit(EXIT_CODE, status, b"")).unwrap()),
        )
    });
    if named_in("FAKE_QEMU_DIE", &vm) {
        std::thread::sleep(Duration::from_millis(300));
        eprintln!("qemu-system-x86_64: guest crashed");
        return ExitCode::from(1);
    }
    if named_in("FAKE_QEMU_SLOW", &vm) {
        std::thread::sleep(Duration::from_secs(1));
    }
    if let Some(console) = console {
        let mut log = open_log(argv, console);
        // More than one scan chunk of output before the token, as a chatty boot prints.
        for _ in 0..2000 {
            log.write_all(b"guest console noise zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz\r\n")
                .unwrap();
        }
        log.write_all(b"init: BOOT_COMPLETE_V2\r\n").unwrap();
    }
    loop {
        std::thread::sleep(Duration::from_mins(1));
    }
}

/// The console log `logfile` names, opened as QEMU opens it: a
/// `/dev/fdset/N` log is the descriptor `-add-fd` put in set N.
fn open_log(argv: &[String], logfile: &str) -> File {
    let Some(set) = logfile.strip_prefix("/dev/fdset/") else {
        return File::create(logfile).unwrap();
    };
    let fd = argv
        .windows(2)
        .filter(|pair| pair[0] == "-add-fd")
        .find(|pair| option(&pair[1], "set") == Some(set))
        .and_then(|pair| option(&pair[1], "fd"))
        .and_then(|fd| fd.parse().ok())
        .unwrap();
    // SAFETY: pontoon passed this descriptor to this process alone.
    unsafe { File::from_raw_fd(fd) }
}

/// Take up staged secrets as the stdlib init does, before the boot token,
/// copying them to `<vm>.secrets/` in the record directory.
fn take_up_secrets(argv: &[String], vm: &str, record_dir: &Path) {
    let share = arg_after_prefix(argv, "local,id=fs0,").and_then(|spec| option(spec, "path"));
    let staged = share.map(|share| Path::new(share).join(".pontoon-secrets"));
    if let Some(staged) = staged.filter(|dir| dir.is_dir())
        && !named_in("FAKE_QEMU_KEEP_SECRETS", vm)
    {
        let taken = record_dir.join(format!("{vm}.secrets"));
        fs::create_dir_all(&taken).unwrap();
        // QEMU runs with umask 177, which leaves a new directory unsearchable.
        fs::set_permissions(&taken, fs::Permissions::from_mode(0o700)).unwrap();
        for entry in fs::read_dir(&staged).unwrap() {
            let path = entry.unwrap().path();
            fs::copy(&path, taken.join(path.file_name().unwrap())).unwrap();
            fs::remove_file(&path).unwrap();
        }
    }
}

fn arg_after_prefix<'a>(argv: &'a [String], prefix: &str) -> Option<&'a str> {
    argv.iter()
        .map(String::as_str)
        .find(|arg| arg.starts_with(prefix))
}

// ── fixture ──────────────────────────────────────────────────────────────────

static PROJECTS: AtomicUsize = AtomicUsize::new(0);

/// A project with its own directories, kernel, initrds and a PATH whose QEMU is this binary.
struct Range {
    dir: tempfile::TempDir,
    name: String,
    env: Vec<(String, String)>,
    /// The runtime directory `run` links to when one can be made on tmpfs, as secrets need.
    tmpfs_run: Option<tempfile::TempDir>,
}

/// Whether `path` is on tmpfs.
fn on_tmpfs(path: &Path) -> bool {
    let Ok(text) = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()) else {
        return false;
    };
    // SAFETY: statfs is plain data, filled in by the call.
    let mut filesystem: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: a NUL-terminated path and a valid output pointer.
    let found = unsafe { libc::statfs(text.as_ptr(), &raw mut filesystem) } == 0;
    found && filesystem.f_type == libc::TMPFS_MAGIC
}

/// a ← b (`depends_on`), joined by link network `wire`; c stands alone with an environment.
const TOPOLOGY: &str = "\
networks:
  wire: {link: true}
services:
  a:
    layers: [base]
    networks: {wire: {ipv4_address: 10.9.0.1}}
    healthcheck: {test: 'true', interval: 0s, retries: 2}
  b:
    layers: [base]
    depends_on: [a]
    networks: {wire: {ipv4_address: 10.9.0.2}}
  c:
    layers: [base]
    environment: {SECRET: '${SECRET:-one}'}
";

impl Range {
    fn new(topology: &str) -> Self {
        let dir = tempfile::Builder::new()
            .prefix("lt-")
            .tempdir_in("/tmp")
            .unwrap();
        let name = format!(
            "lt{}x{}",
            std::process::id(),
            PROJECTS.fetch_add(1, Ordering::Relaxed)
        );
        fs::write(dir.path().join("pontoon.yml"), topology).unwrap();
        let build = dir.path().join("vm/build");
        fs::create_dir_all(&build).unwrap();
        // The shared kernel, in this range's own cache.
        let kernel = dir
            .path()
            .join("cache/pontoon/kernel")
            .join(pontoon::kernel::definition_key());
        fs::create_dir_all(&kernel).unwrap();
        fs::write(kernel.join("vmlinuz"), b"").unwrap();
        for vm in ["a", "b", "c"] {
            fs::write(build.join(format!("initrd-{vm}.gz")), b"").unwrap();
        }
        let bin = dir.path().join("bin");
        fs::create_dir_all(&bin).unwrap();
        std::os::unix::fs::symlink(std::env::current_exe().unwrap(), bin.join(QEMU)).unwrap();
        fs::create_dir_all(dir.path().join("record")).unwrap();
        let path = format!(
            "{}:{}",
            bin.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let env = vec![
            ("PATH".to_owned(), path),
            (
                "XDG_RUNTIME_DIR".to_owned(),
                dir.path().join("run").display().to_string(),
            ),
            (
                "XDG_STATE_HOME".to_owned(),
                dir.path().join("state").display().to_string(),
            ),
            (
                "XDG_CONFIG_HOME".to_owned(),
                dir.path().join("config").display().to_string(),
            ),
            (
                "XDG_CACHE_HOME".to_owned(),
                dir.path().join("cache").display().to_string(),
            ),
            (
                "FAKE_QEMU_RECORD".to_owned(),
                dir.path().join("record").display().to_string(),
            ),
        ];
        // /tmp is not tmpfs everywhere (Debian, Ubuntu, CI runners); /dev/shm nearly always is.
        let tmpfs_run = [Path::new("/tmp"), Path::new("/dev/shm")]
            .into_iter()
            .find(|base| on_tmpfs(base))
            .map(|base| {
                tempfile::Builder::new()
                    .prefix("lt-run-")
                    .tempdir_in(base)
                    .unwrap()
            });
        let run = dir.path().join("run");
        match &tmpfs_run {
            Some(target) => std::os::unix::fs::symlink(target.path(), &run).unwrap(),
            None => fs::create_dir_all(&run).unwrap(),
        }
        fs::set_permissions(&run, fs::Permissions::from_mode(0o700)).unwrap();
        Self {
            dir,
            name,
            env,
            tmpfs_run,
        }
    }

    /// The kernel the range's project boots: the shared one, in its cache.
    fn kernel(&self) -> PathBuf {
        self.dir
            .path()
            .join("cache/pontoon/kernel")
            .join(pontoon::kernel::definition_key())
            .join("vmlinuz")
    }

    fn pontoon(&self, args: &[&str], extra: &[(&str, &str)]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_pontoon"))
            .args(["-p", &self.name])
            .args(args)
            .current_dir(self.dir.path())
            .env_remove("PONTOON_PROJECT_NAME")
            .env_remove("PONTOON_CID_BASE")
            .env_remove("PONTOON_PROFILE")
            .envs(self.env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
            .envs(extra.iter().copied())
            .output()
            .unwrap()
    }

    /// Run pontoon, expecting it to succeed; returns its stderr.
    fn ok(&self, args: &[&str], extra: &[(&str, &str)]) -> String {
        let out = self.pontoon(args, extra);
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(out.status.success(), "pontoon {args:?} failed:\n{stderr}");
        stderr
    }

    /// Run pontoon, expecting it to fail; returns its stderr.
    fn fails(&self, args: &[&str], extra: &[(&str, &str)]) -> String {
        let out = self.pontoon(args, extra);
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert_eq!(out.status.code(), Some(1), "pontoon {args:?}:\n{stderr}");
        stderr
    }

    fn run_dir(&self) -> PathBuf {
        self.dir.path().join("run/pontoon").join(&self.name)
    }

    fn state_dir(&self, vm: &str) -> PathBuf {
        self.dir
            .path()
            .join("state/pontoon")
            .join(&self.name)
            .join(vm)
    }

    fn pid(&self, vm: &str) -> Option<i32> {
        lock_holder(&self.run_dir().join(vm).join("pid"))
    }

    fn record(&self, vm: &str) -> Value {
        let text =
            fs::read_to_string(self.dir.path().join("record").join(format!("{vm}.json"))).unwrap();
        serde_json::from_str(&text).unwrap()
    }

    fn heard(&self, vm: &str, id: &str) -> String {
        let path = self
            .dir
            .path()
            .join("record")
            .join(format!("{vm}.{id}.heard"));
        let deadline = Instant::now() + Duration::from_secs(5);
        while !path.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        fs::read_to_string(path).unwrap_or_default()
    }
}

impl Drop for Range {
    fn drop(&mut self) {
        let _ = self.pontoon(&["down"], &[]);
    }
}

/// A process named as a QEMU by its argv alone, for the host-wide checks to find.
struct Impostor(Child);

impl Impostor {
    fn start(args: &[&str]) -> Self {
        let child = Command::new("/bin/sh")
            .arg0(QEMU)
            .args(["-c", "read line", "sh"])
            .args(args)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        Self(child)
    }
}

impl Drop for Impostor {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn index_of(haystack: &str, needle: &str) -> usize {
    haystack
        .find(needle)
        .unwrap_or_else(|| panic!("{needle:?} not in:\n{haystack}"))
}

// ── tests ────────────────────────────────────────────────────────────────────

fn up_launches_in_tiers_each_booted_and_healthy_before_the_next() {
    let range = Range::new(TOPOLOGY);
    let out = range.ok(&["up"], &[]);
    let tier_a = index_of(&out, "up: launching tier (a, c)...");
    let healthy = index_of(&out, "  [a] healthy");
    let tier_b = index_of(&out, "up: launching tier (b)...");
    assert!(
        tier_a < index_of(&out, "  [a] launched (pid=") && healthy < tier_b,
        "{out}"
    );
    assert!(
        out.contains("  [c] ready (") && out.ends_with("up: all VMs ready\n"),
        "{out}"
    );
    for vm in ["a", "b", "c"] {
        assert!(range.pid(vm).is_some(), "{vm} holds no pidfile lock");
    }
}

fn link_ends_are_one_socketpair_handed_to_each_qemu_alone() {
    let range = Range::new(TOPOLOGY);
    range.ok(&["up"], &[]);
    assert_eq!(range.heard("a", "net0"), "hello from b\n");
    assert_eq!(range.heard("b", "net0"), "hello from a\n");
    for vm in ["a", "b"] {
        let record = range.record(vm);
        let fd = record["links"]["net0"].as_i64().unwrap();
        let spec = format!("stream,id=net0,server=off,addr.type=fd,addr.str={fd}");
        assert!(
            record["argv"].as_array().unwrap().contains(&json!(spec)),
            "{record}"
        );
    }
    assert!(
        !range.run_dir().join("links").exists(),
        "a link left a socket file"
    );
    // c is on no link, so it inherits nothing beyond its stdio and its console log pipe.
    let record = range.record("c");
    let console: i64 = record["argv"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .find_map(|arg| arg.strip_prefix("fd=")?.split(',').next()?.parse().ok())
        .unwrap();
    let fds: Vec<i64> = record["fds"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_i64)
        .filter(|&fd| fd != console)
        .collect();
    let pidfile = fds.len();
    assert!(
        fds.contains(&0) && fds.contains(&1) && fds.contains(&2),
        "{fds:?}"
    );
    assert!(pidfile <= 5, "c inherited descriptors: {fds:?}");
}

fn qemu_runs_detached_with_a_private_umask() {
    let range = Range::new(TOPOLOGY);
    range.ok(&["up"], &[]);
    let record = range.record("c");
    assert_eq!(record["umask"], json!(0o177));
    assert_eq!(record["session_leader"], json!(true));
}

fn each_vm_gets_its_terminal_ports_beside_its_agent_port() {
    let range = Range::new(TOPOLOGY);
    range.ok(&["up"], &[]);
    let argv: Vec<String> = serde_json::from_value(range.record("c")["argv"].clone()).unwrap();
    let sockets: Vec<&str> = argv
        .iter()
        .filter(|arg| arg.starts_with("socket,id=term"))
        .map(String::as_str)
        .collect();
    let expected: Vec<String> = (0..8)
        .map(|index| {
            let path = range.run_dir().join(format!("c/term{index}.sock"));
            format!(
                "socket,id=term{index},path={},server=on,wait=off",
                path.display()
            )
        })
        .collect();
    assert_eq!(sockets, expected);
    for index in 0..8 {
        let device = format!("virtserialport,chardev=term{index},name=pontoon.term{index}");
        assert!(argv.contains(&device), "no {device} in {argv:?}");
    }
}

fn launch_leaves_private_records_and_the_environment_in_the_share() {
    let range = Range::new(TOPOLOGY);
    range.ok(&["up"], &[]);
    let run_dir = range.run_dir();
    assert_eq!(fs::metadata(&run_dir).unwrap().mode() & 0o777, 0o700);
    assert_eq!(
        fs::read_link(run_dir.join("compose")).unwrap(),
        fs::canonicalize(range.dir.path().join("pontoon.yml")).unwrap()
    );
    let env = run_dir.join("c/share/.pontoon-env");
    assert_eq!(
        fs::read_to_string(&env).unwrap(),
        format!(
            "export PONTOON_PROJECT_DIR='/{}'\nexport SECRET='one'\n",
            range.name
        )
    );
    assert_eq!(fs::metadata(&env).unwrap().mode() & 0o777, 0o600);
    let booted = fs::read_to_string(run_dir.join("c/booted")).unwrap();
    let mtime_ns = |path: PathBuf| {
        let meta = fs::metadata(path).unwrap();
        i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec())
    };
    assert!(
        booted.starts_with(&format!(
            "initrd_mtime_ns {}\nkernel_mtime_ns {}\nenv ",
            mtime_ns(range.dir.path().join("vm/build/initrd-c.gz")),
            mtime_ns(range.kernel())
        )),
        "{booted}"
    );
}

fn a_guest_link_in_the_share_is_replaced_not_followed() {
    let range = Range::new(TOPOLOGY);
    range.ok(&["up"], &[]);
    let target = range.dir.path().join("outside");
    fs::write(&target, "untouched").unwrap();
    let env = range.run_dir().join("c/share/.pontoon-env");
    fs::remove_file(&env).unwrap();
    std::os::unix::fs::symlink(&target, &env).unwrap();
    range.ok(&["restart", "c"], &[]);
    assert_eq!(fs::read_to_string(&target).unwrap(), "untouched");
    assert!(!fs::symlink_metadata(&env).unwrap().file_type().is_symlink());
}

fn up_again_is_up_to_date_and_reports_a_changed_environment() {
    let range = Range::new(TOPOLOGY);
    range.ok(&["up"], &[]);
    let pid = range.pid("c");
    assert!(range.ok(&["up"], &[]).ends_with("up: all VMs up to date\n"));
    let out = range.ok(&["up"], &[("SECRET", "two")]);
    assert!(
        out.contains(
            "up: environment changed since launch for c; `pontoon restart c` applies it\n"
        ),
        "{out}"
    );
    assert_eq!(range.pid("c"), pid, "a changed environment recreated c");
    range.ok(&["restart", "c"], &[("SECRET", "two")]);
    assert_ne!(range.pid("c"), pid);
    assert!(
        !range
            .ok(&["up"], &[("SECRET", "two")])
            .contains("environment changed")
    );
}

fn up_leaves_a_vm_whose_initrd_was_rebuilt_running_and_reports_it() {
    let range = Range::new(TOPOLOGY);
    range.ok(&["up"], &[]);
    let pid = range.pid("c");
    std::thread::sleep(Duration::from_millis(20));
    // A whole page, as builds pad it: shorter would be rebuilt as an old pontoon's.
    fs::write(range.dir.path().join("vm/build/initrd-c.gz"), [b'r'; 4096]).unwrap();
    let out = range.ok(&["up"], &[]);
    assert!(
        out.contains("up: initrd rebuilt since launch for c; `pontoon restart c` applies it\n"),
        "{out}"
    );
    assert!(out.ends_with("up: all VMs up to date\n"), "{out}");
    assert_eq!(range.pid("c"), pid, "a rebuilt initrd stopped c");
    range.ok(&["restart", "c"], &[]);
    assert_ne!(range.pid("c"), pid);
    let state = range.state_dir("c");
    assert!(state.join("console.log.1").exists() && state.join("qemu.log.1").exists());
    assert_eq!(
        fs::metadata(state.join("qemu.log")).unwrap().mode() & 0o777,
        0o600
    );
    assert!(!range.ok(&["up"], &[]).contains("initrd rebuilt"));
}

fn up_leaves_vms_whose_kernel_was_rebuilt_running_and_reports_them() {
    let range = Range::new(TOPOLOGY);
    range.ok(&["up"], &[]);
    let pid = range.pid("c");
    std::thread::sleep(Duration::from_millis(20));
    fs::write(range.kernel(), b"rebuilt").unwrap();
    let out = range.ok(&["up"], &[]);
    assert!(
        out.contains(
            "up: kernel rebuilt since launch for a b c; `pontoon restart a b c` applies it\n"
        ),
        "{out}"
    );
    assert!(!out.contains("initrd rebuilt"), "{out}");
    assert!(out.ends_with("up: all VMs up to date\n"), "{out}");
    assert_eq!(range.pid("c"), pid, "a rebuilt kernel stopped c");
    range.ok(&["restart", "a", "b", "c"], &[]);
    assert!(!range.ok(&["up"], &[]).contains("kernel rebuilt"));
}

fn up_does_not_report_a_kernel_a_booted_record_predating_it_omits() {
    let range = Range::new(TOPOLOGY);
    range.ok(&["up"], &[]);
    let record = range.run_dir().join("c/booted");
    let old: Vec<String> = fs::read_to_string(&record)
        .unwrap()
        .lines()
        .filter(|line| !line.starts_with("kernel_mtime_ns "))
        .map(|line| format!("{line}\n"))
        .collect();
    fs::write(&record, old.concat()).unwrap();
    std::thread::sleep(Duration::from_millis(20));
    fs::write(range.kernel(), b"rebuilt").unwrap();
    let out = range.ok(&["up"], &[]);
    assert!(
        out.contains("up: kernel rebuilt since launch for a b;"),
        "{out}"
    );
    assert!(!out.contains("initrd rebuilt"), "{out}");
}

fn up_leaves_a_vm_without_a_booted_record_running() {
    let range = Range::new(TOPOLOGY);
    range.ok(&["up"], &[]);
    let pid = range.pid("c");
    fs::remove_file(range.run_dir().join("c/booted")).unwrap();
    let out = range.ok(&["up"], &[]);
    assert!(
        out.contains("up: initrd rebuilt since launch for c;"),
        "{out}"
    );
    assert_eq!(
        range.pid("c"),
        pid,
        "a VM without a booted record was stopped"
    );
}

fn up_of_one_vm_brings_its_dependencies() {
    let range = Range::new(
        "services:\n  a: {layers: [base]}\n  b: {layers: [base], depends_on: [a]}\n  c: {layers: [base]}\n",
    );
    let out = range.ok(&["up", "b"], &[]);
    assert!(
        out.contains("launching tier (a)") && out.contains("launching tier (b)"),
        "{out}"
    );
    assert!(range.pid("c").is_none());
}

fn one_end_of_a_link_never_launches_alone() {
    let range = Range::new(TOPOLOGY);
    range.ok(&["up"], &[]);
    let pid = range.pid("b");
    let out = range.fails(&["restart", "b"], &[]);
    assert!(
        out.contains("error: link network 'wire' would be split — a running, b starting — run `pontoon restart a b`"),
        "{out}"
    );
    assert_eq!(
        range.pid("b"),
        pid,
        "b was stopped before the restart was refused"
    );
    range.ok(&["stop"], &[]);
    let out = range.fails(&["start", "b"], &[]);
    assert!(out.contains("run `pontoon start a b`"), "{out}");
    range.ok(&["start", "a", "b"], &[]);
    assert_eq!(range.heard("b", "net0"), "hello from a\n");
}

fn start_launches_only_what_is_not_running() {
    let range = Range::new(TOPOLOGY);
    range.ok(&["up"], &[]);
    let a = range.pid("a");
    // SAFETY: kill on a pid this test's range owns.
    unsafe { libc::kill(range.pid("c").unwrap(), libc::SIGKILL) };
    let deadline = Instant::now() + Duration::from_secs(5);
    while range.pid("c").is_some() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    let out = range.ok(&["start"], &[]);
    assert!(
        out.contains("start: 2 already running, starting 1...")
            && out.ends_with("start: 1 VMs ready\n"),
        "{out}"
    );
    assert_eq!(range.pid("a"), a);
    assert!(
        range
            .ok(&["start"], &[])
            .contains("start: all specified VMs already running")
    );
}

fn a_qemu_that_fails_to_start_is_reported_with_its_output() {
    let range = Range::new(TOPOLOGY);
    let out = range.fails(&["up", "c"], &[("FAKE_QEMU_FAIL", "c")]);
    assert!(out.contains("launching c"), "{out}");
    assert!(
        out.contains("while starting: qemu-system-x86_64: boom"),
        "{out}"
    );
}

fn a_qemu_that_dies_before_booting_fails_the_launch() {
    let range = Range::new(TOPOLOGY);
    let out = range.fails(&["up", "c"], &[("FAKE_QEMU_DIE", "c")]);
    assert!(
        out.contains("  [c] QEMU exited unexpectedly:\n    qemu-system-x86_64: guest crashed"),
        "{out}"
    );
}

fn a_failing_healthcheck_stops_the_launch_before_the_next_tier() {
    let range = Range::new(TOPOLOGY);
    let out = range.fails(&["up"], &[("FAKE_QEMU_UNHEALTHY", "a")]);
    assert!(
        out.contains("  [a] unhealthy (2 failed checks, last: exit status 1)"),
        "{out}"
    );
    assert!(
        out.contains("error: VMs failed healthcheck: a") && !out.contains("tier (b)"),
        "{out}"
    );
}

fn a_healthcheck_passes_within_a_start_period_longer_than_the_wait_for_it() {
    let topology =
        "services:\n  a: {layers: [base], healthcheck: {test: 'true', start_period: 10m}}\n";
    let range = Range::new(topology);
    let begun = Instant::now();
    let out = range.ok(&["up"], &[]);
    assert!(out.contains("  [a] healthy"), "{out}");
    assert!(begun.elapsed() < Duration::from_secs(60), "{out}");
}

fn failed_checks_count_only_once_the_start_period_is_over() {
    let topology = "services:\n  a: {layers: [base], healthcheck: \
                    {test: 'true', interval: 0.1, retries: 2, start_period: 1s}}\n";
    let range = Range::new(topology);
    let begun = Instant::now();
    let out = range.fails(&["up"], &[("FAKE_QEMU_UNHEALTHY", "a")]);
    assert!(
        out.contains("  [a] unhealthy (2 failed checks, last: exit status 1)"),
        "{out}"
    );
    assert!(begun.elapsed() >= Duration::from_secs(1), "{out}");
}

fn a_runtime_directory_with_a_comma_in_its_path_is_refused() {
    let range = Range::new(TOPOLOGY);
    let run = range.dir.path().join("run,time");
    fs::create_dir(&run).unwrap();
    fs::set_permissions(&run, fs::Permissions::from_mode(0o700)).unwrap();
    let out = range.fails(&["up", "c"], &[("XDG_RUNTIME_DIR", run.to_str().unwrap())]);
    assert!(
        out.contains(&format!(
            "error: the runtime directory {}/pontoon/{} has a comma in its path",
            run.display(),
            range.name
        )),
        "{out}"
    );
    assert!(!run.join("pontoon").join(&range.name).join("c").exists());
}

fn a_cid_another_qemu_holds_is_refused_before_launch() {
    let topology = "vsock: {cid_base: 7000}\nservices:\n  a: {layers: [base], vsock: true}\n";
    let range = Range::new(topology);
    let other = Impostor::start(&["-device", "vhost-vsock-pci,guest-cid=7000"]);
    std::thread::sleep(Duration::from_millis(100));
    let out = range.fails(&["up"], &[]);
    assert!(
        out.contains("error: vsock CIDs already in use by another QEMU on this host:"),
        "{out}"
    );
    assert!(
        out.contains(&format!("a: cid 7000 held by pid {}", other.0.id())),
        "{out}"
    );
    assert!(
        out.contains("(first free block: 3)") || out.contains("first free block"),
        "{out}"
    );
    assert!(range.pid("a").is_none());
}

fn an_unset_cid_base_takes_a_free_block_and_keeps_it_while_running() {
    let topology = "services:\n  a: {layers: [base], vsock: true}\n  b: {layers: [base]}\n";
    let range = Range::new(topology);
    // CID 3, the default base, is held; other QEMUs on the host may hold more.
    let _other = Impostor::start(&["-device", "vhost-vsock-device,guest-cid=3"]);
    std::thread::sleep(Duration::from_millis(100));
    range.ok(&["up", "a"], &[]);
    let cid_of = |vm: &str| -> i64 {
        range.record(vm)["argv"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|arg| {
                arg.as_str()?
                    .split(',')
                    .find_map(|o| o.strip_prefix("guest-cid="))
            })
            .find_map(|cid| cid.parse().ok())
            .unwrap()
    };
    let base = cid_of("a");
    assert!(base > 3, "{base}");
    let recorded = fs::read_to_string(range.run_dir().join("cid_base")).unwrap();
    assert_eq!(recorded.trim(), base.to_string());

    // A VM launched beside a running one takes the recorded block, not a new one.
    range.ok(&["up", "b"], &[]);
    assert_eq!(
        fs::read_to_string(range.run_dir().join("cid_base")).unwrap(),
        recorded
    );
}

fn boot_windows_are_staged_in_the_share() {
    let topology = "services:\n  a:\n    layers: [base]\n    boot: [claude, {name: server, run: 'cargo leptos watch'}]\n";
    let range = Range::new(topology);
    range.ok(&["up"], &[]);
    let dir = range.run_dir().join("a/share/.pontoon-boot");
    assert_eq!(
        fs::read_to_string(dir.join("01")).unwrap(),
        "claude\nclaude\n"
    );
    assert_eq!(
        fs::read_to_string(dir.join("02")).unwrap(),
        "server\ncargo leptos watch\n"
    );
}

fn a_qemu_left_without_its_pidfile_is_refused_before_launch() {
    let range = Range::new(TOPOLOGY);
    let orphan = Impostor::start(&[
        "-name",
        &format!("guest=pontoon.{}.c", range.name),
        "-pidfile",
        range.run_dir().join("c/pid").to_str().unwrap(),
    ]);
    std::thread::sleep(Duration::from_millis(100));
    let out = range.fails(&["up", "c"], &[]);
    assert!(
        out.contains(&format!(
            "a QEMU for c (pid={}) runs without its pidfile",
            orphan.0.id()
        )),
        "{out}"
    );
}

fn a_qemu_of_the_same_name_in_another_runtime_directory_is_left_alone() {
    let range = Range::new(TOPOLOGY);
    // As the same project run under another XDG_RUNTIME_DIR.
    let mut theirs = Impostor::start(&[
        "-name",
        &format!("guest=pontoon.{}.c", range.name),
        "-pidfile",
        &format!("/elsewhere/pontoon/{}/c/pid", range.name),
    ]);
    std::thread::sleep(Duration::from_millis(100));
    range.ok(&["up", "c"], &[]);
    let out = range.ok(&["down"], &[]);
    assert!(out.contains("down: stopping 1 VMs..."), "{out}");
    assert!(theirs.0.try_wait().unwrap().is_none(), "{out}");
}

fn a_vm_renamed_while_running_keeps_its_files_until_down_stops_it() {
    let topology = |vm: &str| {
        format!("vsock: {{cid_base: 7100}}\nservices:\n  {vm}: {{layers: [base], vsock: true}}\n")
    };
    let range = Range::new(&topology("c"));
    fs::write(range.dir.path().join("vm/build/initrd-d.gz"), b"").unwrap();
    range.ok(&["up"], &[]);
    let pid = range.pid("c").unwrap();
    fs::write(range.dir.path().join("pontoon.yml"), topology("d")).unwrap();

    let ps = String::from_utf8(range.pontoon(&["ps"], &[]).stdout).unwrap();
    assert!(ps.contains(&format!("[c] former pid={pid}")), "{ps}");
    // d takes the place, and so the CID, that c still holds.
    let out = range.fails(&["up"], &[]);
    assert!(
        out.contains(&format!(
            "up: c (pid={pid}) still runs but is no longer in the topology; `pontoon down c` stops it"
        )),
        "{out}"
    );
    assert!(
        out.contains(&format!(
            "d: cid 7100 held by this project's c (pid {pid}), which is no longer in the topology"
        )),
        "{out}"
    );
    assert!(!out.contains("set vsock.cid_base"), "{out}");
    assert_eq!(range.pid("c"), Some(pid));

    range.ok(&["down"], &[]);
    let deadline = Instant::now() + Duration::from_secs(5);
    while pontoon::vmstate::process_running(pid) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(!pontoon::vmstate::process_running(pid));
    range.ok(&["up"], &[]);
}

fn a_kernel_that_cannot_find_its_devices_is_refused_and_stops_nothing() {
    let range = Range::new("services:\n  a: {layers: [base]}\n");
    range.ok(&["up"], &[]);
    let pid = range.pid("a");
    let config = range.kernel().with_file_name("vmlinuz.config");
    // As an older pontoon built it, for devices described on the command line.
    fs::write(&config, "CONFIG_ACPI=y\n# CONFIG_PCI is not set\n").unwrap();

    let wanted = "was built without CONFIG_PCI, CONFIG_PCI_MSI, CONFIG_PCI_MMCONFIG, \
                  CONFIG_VIRTIO_PCI";
    let out = range.fails(&["restart"], &[]);
    assert!(out.contains(wanted), "{out}");
    assert_eq!(range.pid("a"), pid, "the running VM was stopped");

    range.ok(&["down"], &[]);
    let out = range.fails(&["up"], &[]);
    assert!(out.contains(wanted) && !out.contains("launched"), "{out}");

    fs::write(
        &config,
        "CONFIG_ACPI=y\nCONFIG_PCI=y\nCONFIG_PCI_MSI=y\nCONFIG_PCI_MMCONFIG=y\nCONFIG_VIRTIO_PCI=y\n",
    )
    .unwrap();
    range.ok(&["up"], &[]);
}

fn vms_sharing_a_volume_boot_one_at_a_time_until_it_is_filled() {
    let mount = "mounts: [{source: {volume: data}, target: /data, read_only: false}]";
    let range = Range::new(&format!(
        "volumes: {{data: {{}}}}\nservices:\n  a: {{layers: [base], {mount}}}\n  \
         b: {{layers: [base], {mount}}}\n  c: {{layers: [base]}}\n"
    ));
    let volume = range.state_dir("volumes").join("data");
    let waits = "up: b shares an empty volume with a; waiting for it to be filled...";

    let out = range.ok(&["up"], &[]);
    assert!(
        index_of(&out, "[a] launched") < index_of(&out, waits)
            && index_of(&out, "[a] ready (") < index_of(&out, "[b] launched"),
        "{out}"
    );

    // One whose filling was cut short is finished by one VM, too.
    range.ok(&["down"], &[]);
    fs::write(volume.join("file"), b"").unwrap();
    fs::create_dir(volume.join(".pontoon-seeded")).unwrap();
    assert!(range.ok(&["up"], &[]).contains(waits));

    // A filled one is nobody's to wait for.
    range.ok(&["down"], &[]);
    fs::remove_dir(volume.join(".pontoon-seeded")).unwrap();
    let out = range.ok(&["up"], &[]);
    assert!(!out.contains("shares an empty volume"), "{out}");
}

fn restart_refused_for_a_held_cid_or_an_orphan_stops_nothing() {
    let topology = |first: &str| {
        format!(
            "vsock: {{cid_base: 7200}}\nservices:\n{first}  a: {{layers: [base], vsock: true}}\n"
        )
    };
    let range = Range::new(&topology(""));
    range.ok(&["up"], &[]);
    let pid = range.pid("a");
    assert!(pid.is_some());

    // A service ahead of a moves it to the next CID, which another QEMU holds.
    fs::write(
        range.dir.path().join("pontoon.yml"),
        topology("  z: {layers: [base]}\n"),
    )
    .unwrap();
    let other = Impostor::start(&["-device", "vhost-vsock-pci,guest-cid=7201"]);
    std::thread::sleep(Duration::from_millis(100));
    let out = range.fails(&["restart", "a"], &[]);
    assert!(
        out.contains(&format!("a: cid 7201 held by pid {}", other.0.id())),
        "{out}"
    );
    assert_eq!(range.pid("a"), pid, "{out}");
    drop(other);

    let orphan = Impostor::start(&[
        "-name",
        &format!("guest=pontoon.{}.a", range.name),
        "-pidfile",
        range.run_dir().join("a/pid").to_str().unwrap(),
    ]);
    std::thread::sleep(Duration::from_millis(100));
    let out = range.fails(&["restart", "a"], &[]);
    assert!(
        out.contains(&format!(
            "a QEMU for a (pid={}) runs without its pidfile",
            orphan.0.id()
        )),
        "{out}"
    );
    assert_eq!(range.pid("a"), pid, "{out}");
    drop(orphan);

    // The CID a itself holds is free once it stops.
    fs::write(range.dir.path().join("pontoon.yml"), topology("")).unwrap();
    range.ok(&["restart", "a"], &[]);
    assert_ne!(range.pid("a"), pid);
}

/// Wait for c to be launched as another QEMU than `before`.
fn launched(range: &Range, before: Option<i32>) -> i32 {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match range.pid("c") {
            Some(pid) if Some(pid) != before => return pid,
            _ => assert!(Instant::now() < deadline, "c not launched"),
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn a_command_waits_for_another_working_on_the_project() {
    let range = Range::new(TOPOLOGY);
    let waiting = format!(
        "waiting for another pontoon to finish with project {}...",
        range.name
    );
    let slow = [("FAKE_QEMU_SLOW", "c")];
    let succeeded = |output: Output| {
        let out = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(output.status.success(), "{out}");
        out
    };
    std::thread::scope(|scope| {
        // While c boots, a second up finds it launched instead of racing the first.
        let first = scope.spawn(|| range.pontoon(&["up", "c"], &slow));
        let pid = launched(&range, None);
        let second = range.ok(&["up", "c"], &[]);
        assert!(second.contains(&format!("up: {waiting}")), "{second}");
        assert!(second.ends_with("up: all VMs up to date\n"), "{second}");
        assert!(succeeded(first.join().unwrap()).ends_with("up: all VMs ready\n"));
        assert_eq!(range.pid("c"), Some(pid));

        // A down meanwhile stops c only once its restart has finished.
        let first = scope.spawn(|| range.pontoon(&["restart", "c"], &slow));
        launched(&range, Some(pid));
        let second = range.ok(&["down"], &[]);
        assert!(second.contains(&format!("down: {waiting}")), "{second}");
        assert!(succeeded(first.join().unwrap()).ends_with("restart: 1 VMs ready\n"));
        assert_eq!(range.pid("c"), None);
    });
}

fn missing_kernel_or_initrd_is_built_before_anything_runs() {
    let range = Range::new(TOPOLOGY);
    // A docker that fails: the build is attempted, and its failure stops the launch.
    let bin = range.dir.path().join("failing-docker");
    fs::create_dir(&bin).unwrap();
    let docker = bin.join("docker");
    fs::write(&docker, "#!/bin/sh\necho \"docker $*\" >&2\nexit 1\n").unwrap();
    fs::set_permissions(&docker, fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let path = [("PATH", path.as_str())];

    fs::remove_file(range.dir.path().join("vm/build/initrd-b.gz")).unwrap();
    let out = range.fails(&["up"], &path);
    assert!(
        out.contains("up: initrd missing or out of date for b; building"),
        "{out}"
    );
    // An initrd an older pontoon left unpadded is rebuilt too.
    fs::write(range.dir.path().join("vm/build/initrd-b.gz"), b"unpadded").unwrap();
    let out = range.fails(&["up"], &path);
    assert!(
        out.contains("up: initrd missing or out of date for b; building"),
        "{out}"
    );
    assert!(out.contains("docker "), "{out}");
    fs::remove_file(range.kernel()).unwrap();
    let out = range.fails(&["start"], &path);
    assert!(
        out.contains("start: no kernel built yet; building it"),
        "{out}"
    );
    assert!(range.pid("a").is_none());
}

/// `up` finds b's initrd missing while another pontoon builds the project:
/// it waits for that build, then boots what it built rather than build again.
fn up_waits_for_a_build_under_way_and_does_not_repeat_it() {
    use std::io::BufRead as _;
    use std::os::fd::AsRawFd as _;

    let range = Range::new(TOPOLOGY);
    let bin = range.dir.path().join("failing-docker");
    fs::create_dir(&bin).unwrap();
    let docker = bin.join("docker");
    fs::write(&docker, "#!/bin/sh\necho \"docker $*\" >&2\nexit 1\n").unwrap();
    fs::set_permissions(&docker, fs::Permissions::from_mode(0o755)).unwrap();
    // Before the range's own PATH, whose QEMU is the fake one.
    let range_path = &range.env.iter().find(|(name, _)| name == "PATH").unwrap().1;
    let path = format!("{}:{range_path}", bin.display());

    let initrd = range.dir.path().join("vm/build/initrd-b.gz");
    fs::remove_file(&initrd).unwrap();
    let lock = File::create(range.dir.path().join("vm/build/build.lock")).unwrap();
    // SAFETY: flock on a descriptor this test owns.
    assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) }, 0);

    let mut child = Command::new(env!("CARGO_BIN_EXE_pontoon"))
        .args(["-p", &range.name, "up"])
        .current_dir(range.dir.path())
        .env_remove("PONTOON_PROJECT_NAME")
        .env_remove("PONTOON_CID_BASE")
        .env_remove("PONTOON_PROFILE")
        .envs(range.env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .env("PATH", path)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut said = std::io::BufReader::new(child.stderr.take().unwrap());
    let mut out = String::new();
    while !out.contains("another pontoon is building in ") {
        assert_ne!(said.read_line(&mut out).unwrap(), 0, "{out}");
    }
    assert!(range.pid("a").is_none());

    fs::write(&initrd, b"").unwrap();
    drop(lock);
    said.read_to_string(&mut out).unwrap();
    assert!(child.wait().unwrap().success(), "{out}");
    assert!(!out.contains("docker "), "{out}");
    assert!(range.pid("b").is_some());
}

/// a asks for two secrets; b for none.
const SECRETS: &str = "\
services:
  a:
    layers: [base]
    secrets: [key, token]
  b:
    layers: [base]
";

/// The `test` profile grants a's key from a file and its token from `FAKE_TOKEN`.
const PROFILE: (&str, &str) = ("PONTOON_PROFILE", "test");

impl Range {
    /// A project asking for secrets, and the host configuration granting them;
    /// none where no runtime directory can be made on tmpfs.
    fn with_secrets() -> Option<Self> {
        let range = Self::new(SECRETS);
        if range.tmpfs_run.is_none() {
            eprintln!("skipped: neither /tmp nor /dev/shm is tmpfs, which secrets need");
            return None;
        }
        let config = range.dir.path().join("config/pontoon");
        fs::create_dir_all(&config).unwrap();
        let key = range.dir.path().join("key.txt");
        fs::write(
            config.join("config.yml"),
            format!(
                "version: 1\nsecrets:\n  disk: {{file: {}}}\n  shell: {{environment: FAKE_TOKEN}}\n\
                 profiles:\n  test:\n    grants:\n      key: {{secret: disk}}\n      token: {{secret: shell}}\n",
                key.display()
            ),
        )
        .unwrap();
        fs::set_permissions(config.join("config.yml"), fs::Permissions::from_mode(0o600)).unwrap();
        Some(range)
    }
}

fn secrets_reach_only_the_vms_asking_for_them_on_every_launch() {
    let Some(range) = Range::with_secrets() else {
        return;
    };
    fs::write(range.dir.path().join("key.txt"), "key-one\n").unwrap();
    range.ok(&["up"], &[("FAKE_TOKEN", "token-one"), PROFILE]);
    let taken = range.dir.path().join("record/a.secrets");
    assert_eq!(fs::read_to_string(taken.join("key")).unwrap(), "key-one\n");
    assert_eq!(
        fs::read_to_string(taken.join("token")).unwrap(),
        "token-one"
    );
    assert!(!range.dir.path().join("record/b.secrets").exists());
    // Nothing is left on the host once the VM has booted.
    assert!(!range.run_dir().join("a/share/.pontoon-secrets").exists());

    fs::write(range.dir.path().join("key.txt"), "key-two").unwrap();
    range.ok(&["restart", "a"], &[("FAKE_TOKEN", "token-two"), PROFILE]);
    assert_eq!(fs::read_to_string(taken.join("key")).unwrap(), "key-two");
    assert_eq!(
        fs::read_to_string(taken.join("token")).unwrap(),
        "token-two"
    );
}

fn a_secret_not_granted_stops_its_vm_launching_and_nothing_is_stopped() {
    let Some(range) = Range::with_secrets() else {
        return;
    };
    fs::write(range.dir.path().join("key.txt"), "key").unwrap();
    let out = range.fails(&["up"], &[("FAKE_TOKEN", "token")]);
    assert!(
        out.contains("a: secret key is not granted: no profile is selected"),
        "{out}"
    );
    assert!(range.pid("a").is_none() && range.pid("b").is_none());

    range.ok(&["up"], &[("FAKE_TOKEN", "token"), PROFILE]);
    let pid = range.pid("a");
    let out = range.fails(&["restart", "a"], &[("FAKE_TOKEN", "token")]);
    assert!(out.contains("not granted"), "{out}");
    assert_eq!(range.pid("a"), pid);
}

fn a_secret_that_cannot_be_read_stops_its_vm_launching() {
    let Some(range) = Range::with_secrets() else {
        return;
    };
    fs::write(range.dir.path().join("key.txt"), "key").unwrap();
    let out = range.fails(&["up"], &[PROFILE]);
    assert!(
        out.contains("secret token for a, from environment source shell")
            && out.contains("its environment variable is not set"),
        "{out}"
    );
    // Errors reach MCP clients: they name the host secret, never where it is kept.
    assert!(!out.contains("FAKE_TOKEN"), "{out}");
    assert!(range.pid("a").is_none());
    assert!(!range.run_dir().join("a/share/.pontoon-secrets").exists());
}

fn restart_reads_every_secret_before_stopping_anything() {
    let Some(range) = Range::with_secrets() else {
        return;
    };
    let key = range.dir.path().join("key.txt");
    fs::write(&key, "key").unwrap();
    range.ok(&["up"], &[("FAKE_TOKEN", "token"), PROFILE]);
    let pid = range.pid("a");
    assert!(pid.is_some());
    fs::remove_file(&key).unwrap();
    let out = range.fails(&["restart", "a"], &[("FAKE_TOKEN", "token"), PROFILE]);
    assert!(
        out.contains("secret key for a, from file source disk")
            && out.contains("cannot open its file"),
        "{out}"
    );
    assert!(!out.contains("key.txt"), "{out}");
    assert_eq!(range.pid("a"), pid);
    assert!(!range.run_dir().join("a/.secrets").exists());
}

fn restart_checks_an_attachments_shared_project_is_built_before_stopping_anything() {
    let range = Range::new("services:\n  a:\n    layers: [base]\n");
    range.ok(&["up"], &[]);
    let pid = range.pid("a");
    assert!(pid.is_some());

    let config = range.dir.path().join("config/pontoon");
    fs::create_dir_all(&config).unwrap();
    fs::write(
        config.join("config.yml"),
        "version: 1\n\
         profiles:\n  test: {attachments: {depot.files: {}}}\n\
         projects:\n  depot:\n    services:\n      store:\n        layers: [base]\n        \
         healthcheck: {test: 'true'}\n    exports:\n      files:\n        service: store\n        \
         type: tcp\n        endpoints: {files: {port: 80}}\n",
    )
    .unwrap();
    fs::set_permissions(config.join("config.yml"), fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(
        range.dir.path().join("pontoon.yml"),
        "attachments:\n  files: {project: depot, export: files, start: if-needed}\n\
         services:\n  a:\n    layers: [base]\n    attachments: [files]\n",
    )
    .unwrap();

    let out = range.fails(&["restart", "a"], &[PROFILE]);
    assert!(
        out.contains("`pontoon -p depot build` builds it")
            && out.contains("initrds not built for: store"),
        "{out}"
    );
    assert_eq!(range.pid("a"), pid);
}

fn a_guest_that_leaves_its_secrets_fails_the_launch_and_they_are_wiped() {
    let Some(range) = Range::with_secrets() else {
        return;
    };
    fs::write(range.dir.path().join("key.txt"), "key").unwrap();
    let out = range.fails(
        &["up"],
        &[
            ("FAKE_TOKEN", "token"),
            ("FAKE_QEMU_KEEP_SECRETS", "a"),
            PROFILE,
        ],
    );
    assert!(out.contains("did not take up its secrets"), "{out}");
    assert!(!range.run_dir().join("a/share/.pontoon-secrets").exists());
}

const TESTS: &[(&str, fn())] = &[
    (
        "a_kernel_that_cannot_find_its_devices_is_refused_and_stops_nothing",
        a_kernel_that_cannot_find_its_devices_is_refused_and_stops_nothing,
    ),
    (
        "vms_sharing_a_volume_boot_one_at_a_time_until_it_is_filled",
        vms_sharing_a_volume_boot_one_at_a_time_until_it_is_filled,
    ),
    (
        "secrets_reach_only_the_vms_asking_for_them_on_every_launch",
        secrets_reach_only_the_vms_asking_for_them_on_every_launch,
    ),
    (
        "a_secret_not_granted_stops_its_vm_launching_and_nothing_is_stopped",
        a_secret_not_granted_stops_its_vm_launching_and_nothing_is_stopped,
    ),
    (
        "a_secret_that_cannot_be_read_stops_its_vm_launching",
        a_secret_that_cannot_be_read_stops_its_vm_launching,
    ),
    (
        "restart_reads_every_secret_before_stopping_anything",
        restart_reads_every_secret_before_stopping_anything,
    ),
    (
        "restart_checks_an_attachments_shared_project_is_built_before_stopping_anything",
        restart_checks_an_attachments_shared_project_is_built_before_stopping_anything,
    ),
    (
        "a_guest_that_leaves_its_secrets_fails_the_launch_and_they_are_wiped",
        a_guest_that_leaves_its_secrets_fails_the_launch_and_they_are_wiped,
    ),
    (
        "up_launches_in_tiers_each_booted_and_healthy_before_the_next",
        up_launches_in_tiers_each_booted_and_healthy_before_the_next,
    ),
    (
        "link_ends_are_one_socketpair_handed_to_each_qemu_alone",
        link_ends_are_one_socketpair_handed_to_each_qemu_alone,
    ),
    (
        "qemu_runs_detached_with_a_private_umask",
        qemu_runs_detached_with_a_private_umask,
    ),
    (
        "each_vm_gets_its_terminal_ports_beside_its_agent_port",
        each_vm_gets_its_terminal_ports_beside_its_agent_port,
    ),
    (
        "launch_leaves_private_records_and_the_environment_in_the_share",
        launch_leaves_private_records_and_the_environment_in_the_share,
    ),
    (
        "a_guest_link_in_the_share_is_replaced_not_followed",
        a_guest_link_in_the_share_is_replaced_not_followed,
    ),
    (
        "up_again_is_up_to_date_and_reports_a_changed_environment",
        up_again_is_up_to_date_and_reports_a_changed_environment,
    ),
    (
        "up_leaves_a_vm_whose_initrd_was_rebuilt_running_and_reports_it",
        up_leaves_a_vm_whose_initrd_was_rebuilt_running_and_reports_it,
    ),
    (
        "up_leaves_vms_whose_kernel_was_rebuilt_running_and_reports_them",
        up_leaves_vms_whose_kernel_was_rebuilt_running_and_reports_them,
    ),
    (
        "up_does_not_report_a_kernel_a_booted_record_predating_it_omits",
        up_does_not_report_a_kernel_a_booted_record_predating_it_omits,
    ),
    (
        "up_leaves_a_vm_without_a_booted_record_running",
        up_leaves_a_vm_without_a_booted_record_running,
    ),
    (
        "up_of_one_vm_brings_its_dependencies",
        up_of_one_vm_brings_its_dependencies,
    ),
    (
        "one_end_of_a_link_never_launches_alone",
        one_end_of_a_link_never_launches_alone,
    ),
    (
        "start_launches_only_what_is_not_running",
        start_launches_only_what_is_not_running,
    ),
    (
        "a_qemu_that_fails_to_start_is_reported_with_its_output",
        a_qemu_that_fails_to_start_is_reported_with_its_output,
    ),
    (
        "a_qemu_that_dies_before_booting_fails_the_launch",
        a_qemu_that_dies_before_booting_fails_the_launch,
    ),
    (
        "a_failing_healthcheck_stops_the_launch_before_the_next_tier",
        a_failing_healthcheck_stops_the_launch_before_the_next_tier,
    ),
    (
        "a_cid_another_qemu_holds_is_refused_before_launch",
        a_cid_another_qemu_holds_is_refused_before_launch,
    ),
    (
        "an_unset_cid_base_takes_a_free_block_and_keeps_it_while_running",
        an_unset_cid_base_takes_a_free_block_and_keeps_it_while_running,
    ),
    (
        "boot_windows_are_staged_in_the_share",
        boot_windows_are_staged_in_the_share,
    ),
    (
        "a_qemu_left_without_its_pidfile_is_refused_before_launch",
        a_qemu_left_without_its_pidfile_is_refused_before_launch,
    ),
    (
        "a_qemu_of_the_same_name_in_another_runtime_directory_is_left_alone",
        a_qemu_of_the_same_name_in_another_runtime_directory_is_left_alone,
    ),
    (
        "a_vm_renamed_while_running_keeps_its_files_until_down_stops_it",
        a_vm_renamed_while_running_keeps_its_files_until_down_stops_it,
    ),
    (
        "restart_refused_for_a_held_cid_or_an_orphan_stops_nothing",
        restart_refused_for_a_held_cid_or_an_orphan_stops_nothing,
    ),
    (
        "a_command_waits_for_another_working_on_the_project",
        a_command_waits_for_another_working_on_the_project,
    ),
    (
        "a_healthcheck_passes_within_a_start_period_longer_than_the_wait_for_it",
        a_healthcheck_passes_within_a_start_period_longer_than_the_wait_for_it,
    ),
    (
        "failed_checks_count_only_once_the_start_period_is_over",
        failed_checks_count_only_once_the_start_period_is_over,
    ),
    (
        "a_runtime_directory_with_a_comma_in_its_path_is_refused",
        a_runtime_directory_with_a_comma_in_its_path_is_refused,
    ),
    (
        "missing_kernel_or_initrd_is_built_before_anything_runs",
        missing_kernel_or_initrd_is_built_before_anything_runs,
    ),
    (
        "up_waits_for_a_build_under_way_and_does_not_repeat_it",
        up_waits_for_a_build_under_way_and_does_not_repeat_it,
    ),
];

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().collect();
    if argv
        .first()
        .is_some_and(|arg0| Path::new(arg0).file_name().is_some_and(|name| name == QEMU))
    {
        return fake_qemu(&argv);
    }
    // libtest's options are not understood here; a plain word filters by name.
    let filters: Vec<&String> = argv
        .iter()
        .skip(1)
        .filter(|arg| !arg.starts_with('-'))
        .collect();
    let mut failed = Vec::new();
    let mut ran = 0;
    for (name, test) in TESTS {
        if !filters.is_empty() && !filters.iter().any(|filter| name.contains(filter.as_str())) {
            continue;
        }
        ran += 1;
        if std::panic::catch_unwind(test).is_err() {
            failed.push(*name);
        }
    }
    eprintln!("launch: {} of {ran} tests passed", ran - failed.len());
    if failed.is_empty() {
        ExitCode::SUCCESS
    } else {
        eprintln!("failed: {}", failed.join(", "));
        ExitCode::FAILURE
    }
}
