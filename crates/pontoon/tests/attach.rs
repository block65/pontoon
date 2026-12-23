//! Attachments to a shared project's exports, against a stand-in QEMU.
//!
//! As `launch.rs` does, this test binary plays QEMU when run under the name
//! `qemu-system-x86_64`: it locks its `-pidfile`, prints the boot token and
//! serves the agent port, noting each command it is given. A VM named `proxy`
//! makes its export's CA certificate once it is healthy, as the proxy does.

#[path = "support/fake_agent.rs"]
mod fake_agent;

use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::os::fd::{AsRawFd as _, FromRawFd as _};
use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use fake_agent::{FakeAgent, exit};
use pontoon::agent_proto::EXIT_CODE;
use pontoon::vmstate::{QEMU, lock_holder};
use serde_json::Value;

/// How long a VM named in `FAKE_QEMU_SLOW_START` waits before taking its pidfile.
const SLOW_START: Duration = Duration::from_secs(3);
/// How long a VM named in `FAKE_QEMU_SLOW_BOOT` takes to boot, and then to become healthy.
const SLOW_BOOT: Duration = Duration::from_millis(1500);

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

fn arg_with_prefix<'a>(argv: &'a [String], prefix: &str) -> Option<&'a str> {
    argv.iter()
        .map(String::as_str)
        .find(|arg| arg.starts_with(prefix))
}

/// Whether `vm` is named in the comma list in environment variable `var`.
fn named_in(var: &str, vm: &str) -> bool {
    std::env::var(var).is_ok_and(|list| list.split(',').any(|name| name == vm))
}

fn fake_qemu(argv: &[String]) -> ExitCode {
    let name = arg_after(argv, "-name")
        .and_then(|value| option(value, "guest"))
        .unwrap()
        .to_owned();
    let mut parts = name.split('.');
    let (project, vm) = (parts.nth(1).unwrap(), parts.next().unwrap());
    if named_in("FAKE_QEMU_SLOW_START", vm) {
        std::thread::sleep(SLOW_START);
    }
    let pidfile = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(arg_after(argv, "-pidfile").unwrap())
        .unwrap();
    // SAFETY: lockf on a descriptor this process holds.
    assert_eq!(
        unsafe { libc::lockf(pidfile.as_raw_fd(), libc::F_TLOCK, 0) },
        0
    );
    write!(&pidfile, "{}", std::process::id()).unwrap();

    let root = PathBuf::from(std::env::var("FAKE_QEMU_ROOT").unwrap());
    let healthy = Arc::new(AtomicBool::new(false));
    let agent = arg_with_prefix(argv, "socket,id=char2,").and_then(|spec| option(spec, "path"));
    let _agent = agent.map(|path| {
        let _ = fs::remove_file(path);
        let healthy = Arc::clone(&healthy);
        let commands = root.join("record").join(format!("{name}.exec"));
        FakeAgent::start(
            Path::new(path),
            Box::new(move |conn, request, _| {
                let line = String::from_utf8_lossy(&request.command).into_owned();
                let status = i32::from(line.contains("/ready") && !healthy.load(Ordering::Relaxed));
                let mut log = OpenOptions::new()
                    .append(true)
                    .create(true)
                    .open(&commands)
                    .unwrap();
                writeln!(log, "{line}").unwrap();
                conn.write_all(&exit(EXIT_CODE, status, b"")).unwrap();
            }),
        )
    });
    let slow = named_in("FAKE_QEMU_SLOW_BOOT", vm);
    if slow {
        std::thread::sleep(SLOW_BOOT);
    }
    let console = arg_with_prefix(argv, "socket,id=char0,")
        .and_then(|spec| option(spec, "logfile"))
        .unwrap();
    open_log(argv, console)
        .write_all(b"init: BOOT_COMPLETE_V2\r\n")
        .unwrap();
    if slow {
        std::thread::sleep(SLOW_BOOT);
    }
    if vm == "proxy" {
        let ca = root
            .join("state/pontoon")
            .join(project)
            .join("exports/http/ca/ca.crt");
        fs::write(
            ca,
            "-----BEGIN CERTIFICATE-----\nstand-in\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
    }
    healthy.store(true, Ordering::Relaxed);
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

static HOSTS: AtomicUsize = AtomicUsize::new(0);

/// A host's `config.yml`: shared project `@E` exporting an `http-proxy` and a
/// `tcp` service, consumer `@A` attached to both, mapped at `work` and (as
/// instance `@Ab`) `work2`, and consumer `@C` attached to the `tcp` one alone.
const CONFIG: &str = "\
version: 1
profiles:
  p:
    attachments:
      @E.http: {}
      @E.ci: {}
projects:
  @E:
    services:
      proxy: {layers: [http-proxy]}
      cache: {layers: [shell], healthcheck: {test: 'true', interval: 0s, retries: 2}}
    exports:
      http: {service: proxy, type: http-proxy}
      ci:
        service: cache
        type: tcp
        network: {subnet: 10.254.1.0/24}
        endpoints: {bazel: {port: 9092, scheme: grpc}}
  @A:
    attachments:
      one: {project: @E, export: http}
      two: {project: @E, export: ci}
      three: {project: @E, export: ci}
    services:
      vm: {layers: [shell], attachments: [one, two, three]}
  @C:
    attachments:
      only: {project: @E, export: ci}
    services:
      vm: {layers: [shell], attachments: [only]}
directories:
  '@ROOT/work': {project: @A, instance: @A, profile: p}
  '@ROOT/work2': {project: @A, instance: @Ab, profile: p}
  '@ROOT/work3': {project: @C, instance: @C, profile: p}
";

/// A host with its own directories, configuration, kernel, initrds and a PATH whose QEMU is this binary.
struct HostFixture {
    dir: tempfile::TempDir,
    /// The shared project, and the consumers at `work`, `work2` and `work3`.
    provider: String,
    consumers: [String; 3],
    env: Vec<(String, String)>,
    _tmpfs_run: Option<tempfile::TempDir>,
}

impl HostFixture {
    fn new() -> Self {
        let dir = tempfile::Builder::new()
            .prefix("at-")
            .tempdir_in("/tmp")
            .unwrap();
        let root = dir.path();
        // Unique on the host: pontoon finds a project's QEMUs by name in /proc.
        let unique = format!(
            "{}x{}",
            std::process::id(),
            HOSTS.fetch_add(1, Ordering::Relaxed)
        );
        let (provider, agent, single) = (
            format!("eg{unique}"),
            format!("ag{unique}"),
            format!("cg{unique}"),
        );
        let config = root.join("config/pontoon");
        fs::create_dir_all(config.join("layers/shell")).unwrap();
        fs::write(config.join("layers/shell/layer.yml"), "packages: [bash]\n").unwrap();
        let text = CONFIG
            .replace("@ROOT", root.to_str().unwrap())
            .replace("@E", &provider)
            .replace("@A", &agent)
            .replace("@C", &single);
        fs::write(config.join("config.yml"), text).unwrap();
        fs::set_permissions(config.join("config.yml"), fs::Permissions::from_mode(0o600)).unwrap();
        let kernel = root
            .join("cache/pontoon/kernel")
            .join(pontoon::kernel::definition_key());
        fs::create_dir_all(&kernel).unwrap();
        fs::write(kernel.join("vmlinuz"), b"").unwrap();
        for (project, vms) in [
            (&provider, &["proxy", "cache"][..]),
            (&agent, &["vm"]),
            (&single, &["vm"]),
        ] {
            let build = root.join("cache/pontoon/build").join(project);
            fs::create_dir_all(&build).unwrap();
            for vm in vms {
                fs::write(build.join(format!("initrd-{vm}.gz")), b"").unwrap();
            }
        }
        let bin = root.join("bin");
        fs::create_dir_all(&bin).unwrap();
        std::os::unix::fs::symlink(std::env::current_exe().unwrap(), bin.join(QEMU)).unwrap();
        // Nothing here may build an image: a docker that only fails.
        fs::write(bin.join("docker"), "#!/bin/sh\nexit 1\n").unwrap();
        fs::set_permissions(bin.join("docker"), fs::Permissions::from_mode(0o755)).unwrap();
        for sub in ["record", "work", "work2", "work3"] {
            fs::create_dir_all(root.join(sub)).unwrap();
        }
        let tmpfs_run = [Path::new("/tmp"), Path::new("/dev/shm")]
            .into_iter()
            .find(|base| on_tmpfs(base))
            .map(|base| {
                tempfile::Builder::new()
                    .prefix("at-run-")
                    .tempdir_in(base)
                    .unwrap()
            });
        let run = root.join("run");
        match &tmpfs_run {
            Some(target) => std::os::unix::fs::symlink(target.path(), &run).unwrap(),
            None => fs::create_dir_all(&run).unwrap(),
        }
        fs::set_permissions(&run, fs::Permissions::from_mode(0o700)).unwrap();
        let path = format!(
            "{}:{}",
            bin.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let at = |sub: &str| root.join(sub).display().to_string();
        let env = vec![
            ("PATH".to_owned(), path),
            ("XDG_RUNTIME_DIR".to_owned(), at("run")),
            ("XDG_STATE_HOME".to_owned(), at("state")),
            ("XDG_CONFIG_HOME".to_owned(), at("config")),
            ("XDG_CACHE_HOME".to_owned(), at("cache")),
            ("FAKE_QEMU_ROOT".to_owned(), at("")),
        ];
        Self {
            consumers: [agent.clone(), format!("{agent}b"), single],
            provider,
            dir,
            env,
            _tmpfs_run: tmpfs_run,
        }
    }

    /// pontoon run in `work` (a consumer's directory, or any for `-p`).
    fn command(&self, work: &str, args: &[&str], extra: &[(&str, &str)]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_pontoon"));
        command
            .args(args)
            .current_dir(self.dir.path().join(work))
            .env_clear()
            .envs(self.env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
            .envs(extra.iter().copied())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    /// Run pontoon, expecting it to succeed; returns its stderr.
    fn ok(&self, work: &str, args: &[&str]) -> String {
        finished_ok(&self.command(work, args, &[]).output().unwrap(), args)
    }

    /// Replace `from`, which the configuration has once, by `to`.
    fn reconfigure(&self, from: &str, to: &str) {
        let path = self.dir.path().join("config/pontoon/config.yml");
        let text = fs::read_to_string(&path).unwrap();
        assert_eq!(text.matches(from).count(), 1, "{from}");
        fs::write(&path, text.replace(from, to)).unwrap();
    }

    fn run_dir(&self, project: &str) -> PathBuf {
        self.dir.path().join("run/pontoon").join(project)
    }

    fn registry(&self) -> PathBuf {
        self.run_dir(&self.provider).join(".attachments")
    }

    /// The registry's record of `consumer`'s attachment `name`, once it is there.
    fn registered(&self, consumer: &str, name: &str) -> Option<Value> {
        let path = self.registry().join(format!("{consumer}.vm.{name}.json"));
        serde_json::from_str(&fs::read_to_string(path).ok()?).ok()
    }

    fn pid(&self, project: &str, vm: &str) -> Option<i32> {
        lock_holder(&self.run_dir(project).join(vm).join("pid"))
    }

    /// What the stand-in for the shared project's `vm` was told to run.
    fn commands(&self, vm: &str) -> String {
        let path = self
            .dir
            .path()
            .join("record")
            .join(format!("pontoon.{}.{vm}.exec", self.provider));
        fs::read_to_string(path).unwrap_or_default()
    }
}

impl Drop for HostFixture {
    fn drop(&mut self) {
        for (work, project) in [("work", None), ("work2", None), ("work3", None)]
            .into_iter()
            .chain([("work", Some(self.provider.clone()))])
        {
            let args: Vec<&str> = match &project {
                Some(name) => vec!["-p", name, "down", "--force"],
                None => vec!["down"],
            };
            let _ = self.command(work, &args, &[]).output();
        }
    }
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

fn finished_ok(out: &Output, args: &[&str]) -> String {
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(out.status.success(), "pontoon {args:?} failed:\n{stderr}");
    stderr
}

/// Wait, a few seconds at most, until `found` gives a value.
fn eventually<T>(what: &str, mut found: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(value) = found() {
            return value;
        }
        assert!(Instant::now() < deadline, "never happened: {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// A child that is killed if the test ends before it does.
struct Running(Option<Child>);

impl Running {
    fn start(mut command: Command) -> Self {
        Self(Some(command.spawn().unwrap()))
    }

    fn ended(&mut self) -> bool {
        self.0
            .as_mut()
            .is_some_and(|child| child.try_wait().unwrap().is_some())
    }

    fn output(mut self) -> Output {
        self.0.take().unwrap().wait_with_output().unwrap()
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if let Some(child) = &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// The registry's lock, held as a pontoon changing the registry holds it.
fn hold_registry_lock(host: &HostFixture) -> File {
    let lock = File::open(host.registry().join(".lock")).unwrap();
    // SAFETY: flock on a descriptor this function owns.
    assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) }, 0);
    lock
}

fn address(record: &Value) -> String {
    record["address"].as_str().unwrap().to_owned()
}

fn a_vm_attached_twice_to_one_export_gets_two_addresses() {
    let host = HostFixture::new();
    let [agent, ..] = &host.consumers;
    let out = host.ok("work", &["up"]);
    let records: Vec<Value> = ["one", "two", "three"]
        .iter()
        .map(|name| {
            host.registered(agent, name)
                .unwrap_or_else(|| panic!("{name} is not in the registry:\n{out}"))
        })
        .collect();
    assert_ne!(address(&records[1]), address(&records[2]), "{out}");
    assert_ne!(records[1]["mac"], records[2]["mac"], "{out}");
    // Each is the address its VM was launched with.
    for (name, record) in ["one", "two", "three"].iter().zip(&records) {
        let own = host
            .run_dir(agent)
            .join("vm/attachments")
            .join(format!("{name}.json"));
        let own: Value = serde_json::from_str(&fs::read_to_string(own).unwrap()).unwrap();
        assert_eq!(&own, record, "{name}");
    }
}

fn a_consumer_still_launching_keeps_its_addresses_and_its_shared_project() {
    let host = HostFixture::new();
    let [first, second, _] = &host.consumers;
    let slow = [("FAKE_QEMU_SLOW_START", "vm")];
    let launching = Running::start(host.command("work", &["up"], &slow));
    let before: Vec<Value> = ["one", "two", "three"]
        .iter()
        .map(|name| {
            eventually("the first consumer attaches", || {
                host.registered(first, name)
            })
        })
        .collect();
    assert!(host.pid(first, "vm").is_none(), "its QEMU already started");

    // The shared project does not stop under a consumer about to start.
    let stop = host
        .command("work", &["-p", &host.provider, "stop"], &[])
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&stop.stderr).into_owned();
    assert!(!stop.status.success(), "{said}");
    assert!(said.contains(&format!("{first}.vm.one")), "{said}");

    // A second consumer attaching meanwhile takes other addresses.
    let out = host.ok("work2", &["up"]);
    finished_ok(&launching.output(), &["up"]);
    for (name, was) in ["one", "two", "three"].iter().zip(&before) {
        let now = host.registered(first, name);
        assert_eq!(
            now.as_ref(),
            Some(was),
            "{name} of the first consumer\n{out}"
        );
        let other = host.registered(second, name).unwrap();
        assert_ne!(address(&other), address(was), "{name}\n{out}");
    }
}

fn a_shared_project_another_pontoon_is_booting_is_waited_for() {
    let host = HostFixture::new();
    let slow = [("FAKE_QEMU_SLOW_BOOT", "proxy")];
    let booting = Running::start(host.command("work", &["-p", &host.provider, "up"], &slow));
    eventually("the proxy's QEMU starts", || {
        host.pid(&host.provider, "proxy")
    });
    // Attached before the proxy is healthy, the consumer would find no CA certificate.
    let out = host.ok("work", &["up"]);
    assert!(out.contains("attachment one to"), "{out}");
    finished_ok(&booting.output(), &["up"]);
}

fn a_consumer_that_died_is_taken_from_its_own_exports_proxy() {
    let host = HostFixture::new();
    let [first, ..] = &host.consumers;
    host.ok("work", &["up"]);
    let gone = address(&host.registered(first, "one").unwrap());
    let pid = host.pid(first, "vm").unwrap();
    // SAFETY: kill has no memory preconditions; the pid is this test's own stand-in.
    unsafe { libc::kill(pid, libc::SIGKILL) };
    eventually("the consumer's QEMU dies", || {
        host.pid(first, "vm").is_none().then_some(())
    });
    // The next attachment is to the tcp export, whose service has no registrations.
    host.ok("work3", &["up"]);
    assert!(host.registered(first, "one").is_none());
    let removal = format!("rm -rf /run/pontoon-proxy/attachments/{gone}");
    let commands = host.commands("proxy");
    assert!(commands.contains(&removal), "{removal} not in:\n{commands}");
}

fn revoking_waits_for_the_registry_and_leaves_its_lock() {
    let host = HostFixture::new();
    let [first, ..] = &host.consumers;
    host.ok("work", &["up"]);
    let lock_file = host.registry().join(".lock");
    let inode = |path: &Path| fs::metadata(path).map(|meta| MetadataExt::ino(&meta)).ok();
    let before = inode(&lock_file);

    let lock = hold_registry_lock(&host);
    let mut stopping = Running::start(host.command("work", &["stop"], &[]));
    eventually("the consumer's QEMU stops", || {
        host.pid(first, "vm").is_none().then_some(())
    });
    std::thread::sleep(Duration::from_millis(300));
    assert!(!stopping.ended(), "stop did not wait for the registry");
    assert!(host.registered(first, "one").is_some());
    drop(lock);
    finished_ok(&stopping.output(), &["stop"]);
    assert!(host.registered(first, "one").is_none());

    // Forced, the shared project drops its consumers' records the same way.
    host.ok("work", &["up"]);
    let lock = hold_registry_lock(&host);
    let force = ["-p", &host.provider, "stop", "--force"];
    let mut stopping = Running::start(host.command("work", &force, &[]));
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        !stopping.ended(),
        "stop --force did not wait for the registry"
    );
    assert!(host.registered(first, "one").is_some());
    drop(lock);
    finished_ok(&stopping.output(), &force);
    assert!(host.registered(first, "one").is_none());
    assert!(before.is_some());
    assert_eq!(
        inode(&lock_file),
        before,
        "the lock others may hold was replaced"
    );
}

fn a_renamed_consumer_stopped_by_down_gives_its_attachments_back() {
    let host = HostFixture::new();
    let [agent, ..] = &host.consumers;
    host.ok("work", &["up"]);
    let gone = address(&host.registered(agent, "one").unwrap());
    host.reconfigure(
        "vm: {layers: [shell], attachments: [one,",
        "vm2: {layers: [shell], attachments: [one,",
    );

    host.ok("work", &["down", "vm"]);

    assert!(host.pid(agent, "vm").is_none());
    assert!(host.registered(agent, "one").is_none());
    let removal = format!("rm -rf /run/pontoon-proxy/attachments/{gone}");
    let commands = host.commands("proxy");
    assert!(commands.contains(&removal), "{removal} not in:\n{commands}");
}

fn down_of_a_renamed_export_service_with_consumers_needs_force() {
    let host = HostFixture::new();
    host.ok("work3", &["up"]);
    let pid = host.pid(&host.provider, "cache");
    assert!(pid.is_some());
    host.reconfigure("cache: {layers", "store: {layers");
    host.reconfigure("service: cache", "service: store");

    let args = ["-p", &host.provider, "down", "cache"];
    let out = host.command("work", &args, &[]).output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && stderr.contains("attached consumer"),
        "{stderr}"
    );
    assert_eq!(host.pid(&host.provider, "cache"), pid);

    let out = host.ok("work", &["-p", &host.provider, "down", "cache", "--force"]);
    assert!(out.contains("cutting off attached consumers"), "{out}");
    assert!(host.pid(&host.provider, "cache").is_none());
}

fn a_registry_removed_while_waited_for_is_locked_afresh() {
    let host = HostFixture::new();
    let [first, ..] = &host.consumers;
    host.ok("work", &["up"]);
    host.ok("work", &["stop"]);
    let old = hold_registry_lock(&host);
    let starting = Running::start(host.command("work", &["up"], &[]));
    std::thread::sleep(Duration::from_millis(500));
    // As `down` removes it, holding its lock; then another pontoon makes it anew.
    fs::remove_dir_all(host.registry()).unwrap();
    fs::create_dir(host.registry()).unwrap();
    File::create(host.registry().join(".lock")).unwrap();
    let new = hold_registry_lock(&host);
    drop(old);
    std::thread::sleep(Duration::from_millis(500));
    assert!(
        host.registered(first, "one").is_none(),
        "a record was stored without the registry's lock"
    );
    drop(new);
    finished_ok(&starting.output(), &["up"]);
    assert!(host.registered(first, "one").is_some());
}

fn a_consumer_waiting_for_a_busy_shared_project_says_so_meanwhile() {
    let host = HostFixture::new();
    let runtime = host.dir.path().join("run/pontoon");
    fs::create_dir_all(&runtime).unwrap();
    let busy = File::create(runtime.join(format!("{}.lock", host.provider))).unwrap();
    // SAFETY: flock on a descriptor this function owns.
    assert_eq!(unsafe { libc::flock(busy.as_raw_fd(), libc::LOCK_EX) }, 0);
    let log = host.dir.path().join("status");
    let mut command = host.command("work", &["up"], &[]);
    command.stderr(File::create(&log).unwrap());
    let starting = Running::start(command);
    let line = format!(
        "  [{0}] up: waiting for another pontoon to finish with project {0}...\n",
        host.provider
    );
    eventually("the wait is announced", || {
        fs::read_to_string(&log)
            .unwrap()
            .contains(&line)
            .then_some(())
    });
    drop(busy);
    assert!(starting.output().status.success());
}

const TESTS: &[(&str, fn())] = &[
    (
        "a_renamed_consumer_stopped_by_down_gives_its_attachments_back",
        a_renamed_consumer_stopped_by_down_gives_its_attachments_back,
    ),
    (
        "down_of_a_renamed_export_service_with_consumers_needs_force",
        down_of_a_renamed_export_service_with_consumers_needs_force,
    ),
    (
        "a_registry_removed_while_waited_for_is_locked_afresh",
        a_registry_removed_while_waited_for_is_locked_afresh,
    ),
    (
        "a_consumer_waiting_for_a_busy_shared_project_says_so_meanwhile",
        a_consumer_waiting_for_a_busy_shared_project_says_so_meanwhile,
    ),
    (
        "a_vm_attached_twice_to_one_export_gets_two_addresses",
        a_vm_attached_twice_to_one_export_gets_two_addresses,
    ),
    (
        "a_consumer_still_launching_keeps_its_addresses_and_its_shared_project",
        a_consumer_still_launching_keeps_its_addresses_and_its_shared_project,
    ),
    (
        "a_shared_project_another_pontoon_is_booting_is_waited_for",
        a_shared_project_another_pontoon_is_booting_is_waited_for,
    ),
    (
        "a_consumer_that_died_is_taken_from_its_own_exports_proxy",
        a_consumer_that_died_is_taken_from_its_own_exports_proxy,
    ),
    (
        "revoking_waits_for_the_registry_and_leaves_its_lock",
        revoking_waits_for_the_registry_and_leaves_its_lock,
    ),
];

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().collect();
    let program = Path::new(&argv[0]).file_name().unwrap_or_default();
    if program == QEMU {
        return fake_qemu(&argv);
    }
    // libtest's options are not understood here; a plain word filters by name.
    let filters: Vec<&String> = argv[1..]
        .iter()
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
    eprintln!("attach: {} of {ran} tests passed", ran - failed.len());
    if failed.is_empty() {
        ExitCode::SUCCESS
    } else {
        eprintln!("failed: {}", failed.join(", "));
        ExitCode::FAILURE
    }
}
