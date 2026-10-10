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
    if let Some(console) = console {
        let mut log = File::create(console).unwrap();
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
        fs::write(build.join("vmlinuz"), b"").unwrap();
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
                "FAKE_QEMU_RECORD".to_owned(),
                dir.path().join("record").display().to_string(),
            ),
        ];
        fs::create_dir_all(dir.path().join("run")).unwrap();
        fs::set_permissions(dir.path().join("run"), fs::Permissions::from_mode(0o700)).unwrap();
        Self { dir, name, env }
    }

    fn pontoon(&self, args: &[&str], extra: &[(&str, &str)]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_pontoon"))
            .args(["-p", &self.name])
            .args(args)
            .current_dir(self.dir.path())
            .env_remove("PONTOON_PROJECT_NAME")
            .env_remove("PONTOON_CID_BASE")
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
    // c is on no link, so it inherits nothing beyond its stdio.
    let fds: Vec<i64> = range.record("c")["fds"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_i64)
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
    assert_eq!(fs::read_to_string(&env).unwrap(), "export SECRET='one'\n");
    assert_eq!(fs::metadata(&env).unwrap().mode() & 0o777, 0o600);
    assert!(!run_dir.join("a/share/.pontoon-env").exists());
    let booted = fs::read_to_string(run_dir.join("c/booted")).unwrap();
    let mtime_ns = |name: &str| {
        let meta = fs::metadata(range.dir.path().join("vm/build").join(name)).unwrap();
        i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec())
    };
    assert!(
        booted.starts_with(&format!(
            "initrd_mtime_ns {}\nkernel_mtime_ns {}\nenv ",
            mtime_ns("initrd-c.gz"),
            mtime_ns("vmlinuz")
        )),
        "{booted}"
    );
    assert!(
        fs::read_to_string(run_dir.join("a/booted"))
            .unwrap()
            .ends_with("env -\n")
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
    fs::write(range.dir.path().join("vm/build/initrd-c.gz"), b"rebuilt").unwrap();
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
    fs::write(range.dir.path().join("vm/build/vmlinuz"), b"rebuilt").unwrap();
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
    fs::write(range.dir.path().join("vm/build/vmlinuz"), b"rebuilt").unwrap();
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

fn a_cid_another_qemu_holds_is_refused_before_launch() {
    let topology = "vsock: {cid_base: 7000}\nservices:\n  a: {layers: [base], vsock: true}\n";
    let range = Range::new(topology);
    let other = Impostor::start(&["-device", "vhost-vsock-device,guest-cid=7000"]);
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

fn a_qemu_left_without_its_pidfile_is_refused_before_launch() {
    let range = Range::new(TOPOLOGY);
    let orphan = Impostor::start(&["-name", &format!("guest=pontoon.{}.c", range.name)]);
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

fn missing_kernel_or_initrd_is_reported_before_anything_runs() {
    let range = Range::new(TOPOLOGY);
    fs::remove_file(range.dir.path().join("vm/build/initrd-b.gz")).unwrap();
    let out = range.fails(&["up"], &[]);
    assert!(
        out.contains("error: initrds not built for: b — run `pontoon build` first"),
        "{out}"
    );
    fs::remove_file(range.dir.path().join("vm/build/vmlinuz")).unwrap();
    assert!(
        range
            .fails(&["up"], &[])
            .contains("run `pontoon build-kernel` first")
    );
    assert!(range.pid("a").is_none());
}

const TESTS: &[(&str, fn())] = &[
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
        "a_qemu_left_without_its_pidfile_is_refused_before_launch",
        a_qemu_left_without_its_pidfile_is_refused_before_launch,
    ),
    (
        "missing_kernel_or_initrd_is_reported_before_anything_runs",
        missing_kernel_or_initrd_is_reported_before_anything_runs,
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
