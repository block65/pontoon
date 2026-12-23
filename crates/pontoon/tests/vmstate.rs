//! VM state as pontoon reads it from pidfile locks and /proc, and the commands that act on it:
//! real locks held by real processes.

use std::ffi::CString;
use std::fmt::Write as _;
use std::fs;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use pontoon::compose::Compose;
use pontoon::environ::Environ;
use pontoon::lifecycle;
use pontoon::logfile::{LOG_SCAN_CHUNK_BYTES, log_contains};
use pontoon::paths::getuid;
use pontoon::project::Project;
use pontoon::ps::{BOOT_TOKEN, ps};
use pontoon::vmstate::{QEMU, VmState, lock_holder, named_qemus, proc_cmdline, qemu_name};

/// A process holding the lock QEMU's -pidfile takes (`lockf` `F_TLOCK`: a POSIX
/// write lock on the whole file), with whatever `-name` a test gives it in its argv.
struct Holder(Child);

impl Holder {
    fn start(pidfile: &Path, name: Option<&str>) -> Self {
        Self::spawn(Some(pidfile), name, "sh", None)
    }

    /// A QEMU by its argv only: named and started with `pidfile`, which it
    /// does not hold, as one whose runtime directory was removed.
    fn orphan(name: &str, pidfile: Option<&Path>) -> Self {
        Self::spawn(None, Some(name), QEMU, pidfile)
    }

    /// `lock` is the pidfile it holds; `pidfile` the one its argv names.
    fn spawn(lock: Option<&Path>, name: Option<&str>, argv0: &str, pidfile: Option<&Path>) -> Self {
        let mut command = Command::new("/bin/sh");
        command
            .arg0(argv0)
            .args(["-c", "read line", "sh"])
            .stdin(Stdio::piped());
        if let Some(name) = name {
            command.args(["-name", &format!("guest={name}")]);
        }
        if let Some(pidfile) = pidfile {
            command.arg("-pidfile").arg(pidfile);
        }
        if let Some(lock) = lock {
            let path = CString::new(lock.as_os_str().as_bytes()).unwrap();
            // SAFETY: the closure makes only async-signal-safe calls (open, lockf) between fork and exec.
            unsafe {
                command.pre_exec(move || {
                    let fd = libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CREAT, 0o600);
                    if fd < 0 || libc::lockf(fd, libc::F_TLOCK, 0) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }
        let holder = Self(command.spawn().expect("lock holder"));
        // spawn returns once exec has closed the child's CLOEXEC descriptors, before the
        // kernel has set its new argv: /proc cmdline can still read empty. QEMU takes its
        // lock after exec, so wait for the argv it would already have.
        wait_for(|| proc_cmdline(holder.pid()).first().map(String::as_str) == Some(argv0));
        holder
    }

    fn pid(&self) -> i32 {
        i32::try_from(self.0.id()).unwrap()
    }

    /// SIGKILL it, leaving it a zombie until reaped.
    fn kill(&mut self) {
        self.0.kill().unwrap();
    }

    fn reap(&mut self) {
        self.0.wait().unwrap();
    }
}

impl Drop for Holder {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn wait_for(mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !condition() {
        assert!(Instant::now() < deadline, "condition not reached");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A project `name` of VMs `vms` with its runtime and state directories in temporary directories.
///
/// Each test names its own project: QEMUs are found host-wide by name.
struct Fixture {
    project: Project,
    _run: tempfile::TempDir,
    _state: tempfile::TempDir,
    _dir: tempfile::TempDir,
}

impl Fixture {
    fn new(name: &str, vms: &[&str]) -> Self {
        let run = tempfile::Builder::new()
            .prefix("pt-")
            .tempdir_in("/tmp")
            .unwrap();
        let state = tempfile::tempdir().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut yml = String::from("services:\n");
        for vm in vms {
            let _ = writeln!(yml, "  {vm}:\n    layers: [base]");
        }
        let path = dir.path().join("pontoon.yml");
        fs::write(&path, yml).unwrap();
        let env: Environ = [
            ("XDG_RUNTIME_DIR", run.path().to_str().unwrap()),
            ("XDG_STATE_HOME", state.path().to_str().unwrap()),
        ]
        .into_iter()
        .collect();
        let compose = Compose::load(&path, &env, &mut Vec::new()).unwrap();
        Self {
            project: Project::new(compose, Some(name), &env).unwrap(),
            _run: run,
            _state: state,
            _dir: dir,
        }
    }

    fn vm_dir(&self, vm: &str) -> PathBuf {
        let dir = self.project.vm_dir(vm).unwrap();
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Start a QEMU stand-in for `vm`, holding its pidfile under its name.
    fn launch(&self, vm: &str) -> Holder {
        let pidfile = self.vm_dir(vm).join("pid");
        Holder::spawn(
            Some(&pidfile),
            Some(&qemu_name(&self.project.name, vm)),
            QEMU,
            Some(&pidfile),
        )
    }

    /// Start a QEMU stand-in for `vm` as this runtime directory's, holding no pidfile.
    fn orphan(&self, vm: &str) -> Holder {
        Holder::orphan(
            &qemu_name(&self.project.name, vm),
            Some(&self.project.pid_file(vm).unwrap()),
        )
    }

    fn state(&self, vm: &str) -> VmState {
        self.project.vm_state(vm).unwrap()
    }

    fn ps(&self) -> String {
        let mut out = Vec::new();
        ps(&self.project, &[], getuid(), &mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    fn running(&self) -> Vec<String> {
        let all: Vec<String> = self
            .project
            .compose
            .service_names()
            .map(str::to_owned)
            .collect();
        self.project
            .running_vms(&all)
            .unwrap()
            .into_iter()
            .map(|(vm, _)| vm)
            .collect()
    }
}

fn names(names: &[&str]) -> Vec<String> {
    names.iter().map(|&name| name.to_owned()).collect()
}

fn entries(dir: &Path) -> Vec<String> {
    let mut found: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    found.sort();
    found
}

#[test]
fn no_vm_dir_is_not_created() {
    let fx = Fixture::new("st-none", &["vm"]);
    assert_eq!(fx.state("vm"), VmState::NotCreated);
}

#[test]
fn locked_pidfile_is_running_until_its_holder_is_killed() {
    let fx = Fixture::new("st-kill", &["vm"]);
    let mut holder = fx.launch("vm");
    let pidfile = fx.project.vm_dir("vm").unwrap().join("pid");
    assert_eq!(lock_holder(&pidfile), Some(holder.pid()));
    assert_eq!(fx.state("vm"), VmState::Running(holder.pid()));

    holder.kill();
    holder.reap();
    // SIGKILL leaves the pidfile; only the lock is gone.
    assert!(pidfile.exists());
    assert_eq!(fx.state("vm"), VmState::Exited);
}

#[test]
fn lock_is_released_while_the_dead_holder_is_still_a_zombie() {
    let fx = Fixture::new("st-zombie", &["vm"]);
    let mut holder = fx.launch("vm");
    holder.kill();
    let pidfile = fx.project.vm_dir("vm").unwrap().join("pid");
    wait_for(|| lock_holder(&pidfile).is_none());
    // Not reaped: the pid still exists, the lock does not.
    // SAFETY: signal 0 only checks that the pid exists.
    assert_eq!(unsafe { libc::kill(holder.pid(), 0) }, 0);
    assert_eq!(fx.state("vm"), VmState::Exited);
    holder.reap();
}

#[test]
fn pidfile_naming_a_live_pid_without_its_lock_is_not_running() {
    let fx = Fixture::new("st-stale", &["vm"]);
    // A stale pidfile whose pid has since been reused by a live process (ours).
    fs::write(
        fx.vm_dir("vm").join("pid"),
        format!("{}\n", std::process::id()),
    )
    .unwrap();
    assert_eq!(fx.state("vm"), VmState::Exited);
}

#[test]
fn lock_held_by_a_process_of_another_name_is_not_this_vm() {
    let fx = Fixture::new("st-other", &["vm"]);
    let pidfile = fx.vm_dir("vm").join("pid");
    let other = Holder::start(&pidfile, Some(&qemu_name("st-otherx", "vm")));
    assert_eq!(fx.state("vm"), VmState::Exited);
    drop(other);
    let _unnamed = Holder::start(&pidfile, None);
    assert_eq!(fx.state("vm"), VmState::Exited);
}

#[test]
fn asking_who_holds_the_lock_does_not_take_it() {
    let dir = tempfile::tempdir().unwrap();
    let pidfile = dir.path().join("pid");
    let mut holder = Holder::start(&pidfile, Some("x"));
    holder.kill();
    holder.reap();
    assert_eq!(lock_holder(&pidfile), None);
    // A new holder can still lock it: the query left nothing behind.
    let again = Holder::start(&pidfile, Some("x"));
    assert_eq!(lock_holder(&pidfile), Some(again.pid()));
}

#[test]
fn named_qemus_finds_this_projects_qemus_by_name_and_where_each_was_started() {
    let fx = Fixture::new("st-named", &["vm"]);
    let run_dir = fx.project.run_dir().unwrap();
    let ours = fx.orphan("vm");
    let elsewhere = Holder::orphan(
        &qemu_name("st-named", "vm"),
        Some(Path::new("/elsewhere/pontoon/st-named/vm/pid")),
    );
    let unplaced = Holder::orphan(&qemu_name("st-named", "vm"), None);
    let other = Holder::orphan(&qemu_name("st-namedx", "vm"), None);
    let found = named_qemus("st-named", getuid());
    let started_here = |holder: &Holder| {
        let qemu = found.iter().find(|qemu| qemu.pid == holder.pid());
        qemu.map(|qemu| (qemu.vm.as_str(), qemu.started_in(run_dir)))
    };
    assert_eq!(started_here(&ours), Some(("vm", true)), "{found:?}");
    assert_eq!(started_here(&elsewhere), Some(("vm", false)), "{found:?}");
    assert_eq!(started_here(&unplaced), Some(("vm", false)), "{found:?}");
    assert_eq!(started_here(&other), None);
    assert_eq!(named_qemus("st-named", getuid() + 1), []);
}

#[test]
fn a_qemu_is_this_runtime_directorys_through_a_link_to_it() {
    let fx = Fixture::new("st-link", &["vm"]);
    let run_dir = fx.project.run_dir().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let link = dir.path().join("run");
    std::os::unix::fs::symlink(run_dir.parent().unwrap(), &link).unwrap();
    let linked = Holder::orphan(
        &qemu_name("st-link", "vm"),
        Some(&link.join("st-link/vm/pid")),
    );
    let found = named_qemus("st-link", getuid());
    let qemu = found.iter().find(|qemu| qemu.pid == linked.pid()).unwrap();
    assert!(qemu.started_in(run_dir), "{qemu:?}");
    assert_eq!(
        fx.project.orphaned_vms(getuid()),
        [("vm".to_owned(), linked.pid())]
    );
}

#[test]
fn down_never_signals_a_qemu_of_the_same_name_started_elsewhere() {
    let fx = Fixture::new("st-foreign", &["vm"]);
    // Another runtime directory's project of this name, and one that names no pidfile.
    let mut elsewhere = Holder::orphan(
        &qemu_name("st-foreign", "vm"),
        Some(Path::new("/elsewhere/pontoon/st-foreign/vm/pid")),
    );
    let mut unplaced = Holder::orphan(&qemu_name("st-foreign", "gone"), None);
    assert_eq!(fx.ps(), "status: project st-foreign is down\n");
    let mut status = Vec::new();
    lifecycle::down(
        &fx.project,
        &[],
        &lifecycle::DownOptions::default(),
        getuid(),
        &mut status,
    )
    .unwrap();
    let status = String::from_utf8(status).unwrap();
    assert!(!status.contains("stopping"), "{status}");
    for holder in [&mut elsewhere, &mut unplaced] {
        assert!(holder.0.try_wait().unwrap().is_none(), "{status}");
    }
}

#[test]
fn ps_lists_and_down_stops_a_vm_the_topology_no_longer_has() {
    let fx = Fixture::new("st-former", &["vm"]);
    let pidfile = fx.vm_dir("old").join("pid");
    let mut former = Holder::spawn(
        Some(&pidfile),
        Some(&qemu_name("st-former", "old")),
        QEMU,
        Some(&pidfile),
    );
    let state = fx.project.state_dir().unwrap();
    for kept in ["old", "older", "volumes/data"] {
        fs::create_dir_all(state.join(kept)).unwrap();
        fs::write(state.join(kept).join("scratch.img"), b"").unwrap();
    }
    let out = fx.ps();
    assert!(
        out.contains(&format!(
            "[old] former pid={} (no longer in the topology",
            former.pid()
        )),
        "{out}"
    );
    let mut status = Vec::new();
    lifecycle::down(
        &fx.project,
        &[],
        &lifecycle::DownOptions::default(),
        getuid(),
        &mut status,
    )
    .unwrap();
    let status = String::from_utf8(status).unwrap();
    assert!(status.contains("down: stopping 1 VMs..."), "{status}");
    former.reap();
    // Scratch disks of VMs the topology no longer has go; a volume never does.
    assert!(!state.join("old/scratch.img").exists());
    assert!(!state.join("older/scratch.img").exists());
    assert!(state.join("volumes/data/scratch.img").exists());
}

#[test]
fn down_of_a_named_former_vm_stops_only_it() {
    let fx = Fixture::new("st-formerone", &["vm"]);
    let _vm = fx.launch("vm");
    let pidfile = fx.vm_dir("old").join("pid");
    let mut former = Holder::spawn(
        Some(&pidfile),
        Some(&qemu_name("st-formerone", "old")),
        QEMU,
        Some(&pidfile),
    );
    let mut status = Vec::new();
    lifecycle::down(
        &fx.project,
        &names(&["old"]),
        &lifecycle::DownOptions::default(),
        getuid(),
        &mut status,
    )
    .unwrap();
    assert_eq!(
        String::from_utf8(status).unwrap(),
        "down: stopping 1 VMs...\ndown: old stopped and removed\n"
    );
    former.reap();
    assert_eq!(fx.running(), ["vm"]);
    assert_eq!(entries(fx.project.run_dir().unwrap()), ["vm"]);
    let error = lifecycle::down(
        &fx.project,
        &names(&["old"]),
        &lifecycle::DownOptions::default(),
        getuid(),
        &mut Vec::new(),
    )
    .unwrap_err();
    assert_eq!(error.to_string(), "unknown VM 'old'");
}

#[test]
fn ps_shows_running_exited_and_not_created() {
    let fx = Fixture::new("st-ps", &["up", "gone", "never"]);
    let _up = fx.launch("up");
    fx.vm_dir("gone");
    let qemu_log = fx.project.vm_state_dir("gone").unwrap();
    fs::create_dir_all(&qemu_log).unwrap();
    fs::write(
        qemu_log.join("qemu.log"),
        "one\ntwo\nqemu: \x1b]0;title\x07 died\n",
    )
    .unwrap();
    let out = fx.ps();
    assert!(out.contains("[up] running pid="), "{out}");
    assert!(
        out.contains("[gone] exited\n        qemu.log: one\n"),
        "{out}"
    );
    assert!(
        out.contains("qemu.log: qemu: \\x1b]0;title\\x07 died"),
        "{out}"
    );
    assert!(out.contains("[never] not created"), "{out}");
}

#[test]
fn ps_of_a_project_with_nothing_created_says_it_is_down() {
    let fx = Fixture::new("st-down", &["vm"]);
    assert_eq!(fx.ps(), "status: project st-down is down\n");
}

/// A console log of `before` noise lines, the boot token unless left out, then `after` noise lines.
fn write_console_log(fx: &Fixture, vm: &str, before: usize, after: usize, token: bool) -> PathBuf {
    let noise = format!("guest console noise {}\r\n", "z".repeat(100));
    let path = fx.project.vm_log(vm).unwrap();
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let mut log = noise.repeat(before);
    if token {
        log.push_str("init: BOOT_COMPLETE_V2\r\n");
    }
    log.push_str(&noise.repeat(after));
    fs::write(&path, log).unwrap();
    path
}

#[test]
fn boot_token_long_before_the_end_of_the_log_still_counts() {
    let fx = Fixture::new("st-boot", &["vm"]);
    let _vm = fx.launch("vm");
    write_console_log(&fx, "vm", 0, 10 * LOG_SCAN_CHUNK_BYTES / 122, true);
    assert!(!fx.ps().contains("not booted"));
}

#[test]
fn running_vm_without_boot_token_is_reported_not_booted() {
    let fx = Fixture::new("st-noboot", &["vm"]);
    let _vm = fx.launch("vm");
    write_console_log(&fx, "vm", 0, 5 * LOG_SCAN_CHUNK_BYTES / 122, false);
    let out = fx.ps();
    assert!(out.contains("running pid="), "{out}");
    assert!(
        out.contains("(not booted: no boot token on its console yet)"),
        "{out}"
    );
}

#[test]
fn log_contains_finds_a_token_straddling_a_chunk_boundary() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vm.log");
    let len = BOOT_TOKEN.len();
    for offset in 0..len + 2 {
        let mut log = vec![b'x'; LOG_SCAN_CHUNK_BYTES + offset - len];
        log.extend_from_slice(BOOT_TOKEN);
        log.push(b'\n');
        fs::write(&path, log).unwrap();
        assert!(log_contains(&path, BOOT_TOKEN), "offset {offset}");
    }
    assert!(!log_contains(&dir.path().join("absent.log"), BOOT_TOKEN));
}

#[test]
fn ps_reports_and_down_stops_a_qemu_whose_runtime_directory_is_gone() {
    let fx = Fixture::new("st-orphan", &["vm"]);
    let mut orphan = fx.orphan("vm");
    let out = fx.ps();
    assert!(
        out.contains(&format!("[vm] orphaned pid={}", orphan.pid())),
        "{out}"
    );
    let mut status = Vec::new();
    lifecycle::down(
        &fx.project,
        &[],
        &lifecycle::DownOptions::default(),
        getuid(),
        &mut status,
    )
    .unwrap();
    let status = String::from_utf8(status).unwrap();
    assert!(status.contains("down: stopping 1 VMs..."), "{status}");
    // SIGTERM ends it; it is a zombie until reaped here.
    orphan.reap();
}

#[test]
fn a_project_lock_is_released_with_a_process_started_under_it_still_running() {
    let fx = Fixture::new("st-lock", &["vm"]);
    let mut status = Vec::new();
    let lock = fx.project.lock("up", &mut status).unwrap();
    // The thread that holds the project takes it again without waiting on itself.
    let again = fx.project.lock("stop", &mut status).unwrap();
    let log = tempfile::tempfile().unwrap();
    let mut child = pontoon::spawn::spawn(
        &names(&["sleep", "30"]),
        &log,
        Vec::new(),
        &pontoon::spawn::RunAs::default(),
    )
    .unwrap();
    drop(again);
    drop(lock);
    // Another open of the lock file finds it free: the child kept no descriptor of it.
    std::thread::scope(|scope| {
        scope
            .spawn(|| drop(fx.project.lock("down", &mut status).unwrap()))
            .join()
            .unwrap();
    });
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(String::from_utf8(status).unwrap(), "");
    // The lock file is beside the runtime directory, which `down` removes.
    assert!(!fx.project.run_dir().unwrap().exists());
}

#[test]
fn stop_keeps_the_runtime_directory_so_ps_shows_exited() {
    let fx = Fixture::new("st-stop", &["a", "b"]);
    let _a = fx.launch("a");
    let _b = fx.launch("b");
    let mut status = Vec::new();
    lifecycle::stop(&fx.project, &names(&["a"]), false, &mut status).unwrap();
    assert_eq!(
        String::from_utf8(status).unwrap(),
        "stop: stopping 1 VMs...\nstop: 1 VMs stopped\n"
    );
    assert_eq!(fx.state("a"), VmState::Exited);
    assert_eq!(fx.running(), ["b"]);

    let mut status = Vec::new();
    lifecycle::stop(&fx.project, &names(&["a"]), false, &mut status).unwrap();
    assert_eq!(String::from_utf8(status).unwrap(), "stop: no VMs to stop\n");
}

#[test]
fn kill_sends_the_named_signal() {
    let fx = Fixture::new("st-signal", &["vm"]);
    let mut vm = fx.launch("vm");
    let mut status = Vec::new();
    lifecycle::kill(&fx.project, &[], "term", &mut status).unwrap();
    assert_eq!(
        String::from_utf8(status).unwrap(),
        format!("kill: vm (pid={}) SIGTERM\n", vm.pid())
    );
    vm.reap();
    assert!(lifecycle::kill(&fx.project, &[], "nope", &mut Vec::new()).is_err());
}

#[test]
fn rm_refuses_a_running_vm_unless_told_to_stop_it() {
    let fx = Fixture::new("st-rm", &["db", "web"]);
    let _db = fx.launch("db");
    let _web = fx.launch("web");
    let error = lifecycle::rm(&fx.project, &names(&["web"]), false, &mut Vec::new()).unwrap_err();
    assert_eq!(
        error.to_string(),
        "web running; `pontoon rm -s web` stops them first"
    );
    assert!(fx.project.vm_dir("web").unwrap().exists());
    lifecycle::rm(&fx.project, &names(&["web"]), true, &mut Vec::new()).unwrap();
    assert!(!fx.project.vm_dir("web").unwrap().exists());
    assert_eq!(fx.running(), ["db"]);
}

#[test]
fn rm_of_every_vm_skips_the_running_ones() {
    let fx = Fixture::new("st-rmall", &["db", "app", "web"]);
    let _app = fx.launch("app");
    let _web = fx.launch("web");
    fx.vm_dir("db");
    let mut status = Vec::new();
    lifecycle::rm(&fx.project, &[], false, &mut status).unwrap();
    assert_eq!(String::from_utf8(status).unwrap(), "rm: removed db\n");
    assert_eq!(entries(fx.project.run_dir().unwrap()), ["app", "web"]);
}

#[test]
fn down_of_named_vms_leaves_the_rest_of_the_project() {
    let fx = Fixture::new("st-downvm", &["db", "app", "web"]);
    let _db = fx.launch("db");
    let _app = fx.launch("app");
    let _web = fx.launch("web");
    for vm in ["db", "app", "web"] {
        fs::create_dir_all(fx.project.vm_state_dir(vm).unwrap()).unwrap();
    }
    fs::create_dir(fx.project.run_dir().unwrap().join("links")).unwrap();
    // The project's volumes outlive a purge of named VMs.
    fs::create_dir_all(fx.project.state_dir().unwrap().join("volumes/home")).unwrap();
    lifecycle::down(
        &fx.project,
        &names(&["web"]),
        &lifecycle::DownOptions {
            purge: true,
            force: false,
        },
        getuid(),
        &mut Vec::new(),
    )
    .unwrap();
    assert_eq!(fx.running(), ["db", "app"]);
    assert_eq!(
        entries(fx.project.run_dir().unwrap()),
        ["app", "db", "links"]
    );
    assert_eq!(
        entries(fx.project.state_dir().unwrap()),
        ["app", "db", "volumes"]
    );
}

#[test]
fn down_removes_the_runtime_directory_and_keeps_logs_unless_purged() {
    let fx = Fixture::new("st-downall", &["vm"]);
    let _vm = fx.launch("vm");
    write_console_log(&fx, "vm", 1, 1, true);
    let mut status = Vec::new();
    lifecycle::down(
        &fx.project,
        &[],
        &lifecycle::DownOptions::default(),
        getuid(),
        &mut status,
    )
    .unwrap();
    let status = String::from_utf8(status).unwrap();
    assert!(status.contains("down: all VMs stopped\n"), "{status}");
    assert!(
        status.contains("logs, captures and volumes kept in"),
        "{status}"
    );
    assert!(!fx.project.run_dir().unwrap().exists());
    assert!(fx.project.vm_log("vm").unwrap().exists());

    lifecycle::down(
        &fx.project,
        &[],
        &lifecycle::DownOptions {
            purge: true,
            force: false,
        },
        getuid(),
        &mut Vec::new(),
    )
    .unwrap();
    assert!(!fx.project.state_dir().unwrap().exists());
}

#[test]
fn another_compose_file_owning_the_running_project_is_refused() {
    let fx = Fixture::new("st-claim", &["vm"]);
    let _vm = fx.launch("vm");
    let owner = fx.project.run_dir().unwrap().join("compose");
    std::os::unix::fs::symlink("/elsewhere/pontoon.yml", &owner).unwrap();
    let error = fx.project.check_claim().unwrap_err().to_string();
    assert!(
        error.contains("is in use by /elsewhere/pontoon.yml (1 VMs running)"),
        "{error}"
    );
    fs::remove_file(&owner).unwrap();
    std::os::unix::fs::symlink(&fx.project.compose.path, &owner).unwrap();
    fx.project.check_claim().unwrap();
}

#[test]
fn the_compose_file_reached_through_a_symlink_still_owns_the_project() {
    let fx = Fixture::new("st-alias", &["vm"]);
    let _vm = fx.launch("vm");
    // As when config.yml is replaced by a link into a dotfiles checkout while
    // its VMs run: the owner recorded at launch is the link's path.
    let alias = fx.project.compose.path.with_file_name("alias.yml");
    std::os::unix::fs::symlink(&fx.project.compose.path, &alias).unwrap();
    let owner = fx.project.run_dir().unwrap().join("compose");
    let _ = fs::remove_file(&owner);
    std::os::unix::fs::symlink(&alias, &owner).unwrap();
    fx.project.check_claim().unwrap();
    fx.project.claim(None).unwrap();
    assert_eq!(
        fs::read_link(&owner).unwrap(),
        alias,
        "claim keeps the owner"
    );
}

#[test]
fn ps_lists_other_projects_with_running_vms() {
    let fx = Fixture::new("st-mine", &["vm"]);
    let _vm = fx.launch("vm");
    let root = fx.project.run_dir().unwrap().parent().unwrap();
    let other_vm = root.join("st-theirs").join("x");
    fs::create_dir_all(&other_vm).unwrap();
    let _theirs = Holder::start(&other_vm.join("pid"), Some(&qemu_name("st-theirs", "x")));
    let out = fx.ps();
    assert!(
        out.contains(&format!(
            "[st-theirs] 1 VMs running ({})",
            root.join("st-theirs").display()
        )),
        "{out}"
    );
}
