//! Stopping VMs, and the switches of networks left without one: `stop`, `kill`, `rm` and `down`.
//!
//! Status lines go to `status` (stderr in the CLI); nothing here writes data.

use std::io::Write;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail};

use crate::guest::Guest;
use crate::project::Project;
use crate::vmstate::{VmState, process_running};

/// How long each of SIGTERM and SIGKILL is given to take effect.
const KILL_TIMEOUT: Duration = Duration::from_secs(3);

fn send(pid: i32, signal: i32) {
    // SAFETY: kill has no memory preconditions; a pid that has gone only makes it fail.
    unsafe { libc::kill(pid, signal) };
}

/// A process to stop, held by a pidfd where the kernel gives one: a signal
/// sent through it reaches that process or nothing, never a process that
/// took its pid after it exited.
struct Stopping {
    pid: i32,
    /// `None` when the kernel refused a pidfd; the pid alone then names the process.
    pidfd: Option<OwnedFd>,
}

impl Stopping {
    /// Hold `pid`, or `None` when no such process exists.
    fn hold(pid: i32) -> Option<Self> {
        // SAFETY: pidfd_open takes a pid and flags, and returns a new descriptor or -1.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        match RawFd::try_from(fd) {
            // SAFETY: pidfd_open returned a new descriptor owned here alone.
            Ok(fd) if fd >= 0 => Some(Self {
                pid,
                pidfd: Some(unsafe { OwnedFd::from_raw_fd(fd) }),
            }),
            _ if std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) => None,
            _ => Some(Self { pid, pidfd: None }),
        }
    }

    fn send(&self, signal: i32) {
        match &self.pidfd {
            // SAFETY: pidfd_send_signal on a pidfd this value owns, with no siginfo.
            Some(pidfd) => unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    pidfd.as_raw_fd(),
                    signal,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                );
            },
            None => send(self.pid, signal),
        }
    }

    /// Whether the process has not exited; a zombie awaiting its parent has.
    fn running(&self) -> bool {
        let Some(pidfd) = &self.pidfd else {
            return process_running(self.pid);
        };
        let mut poll = libc::pollfd {
            fd: pidfd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // A pidfd reads as ready once its process has exited.
        // SAFETY: poll on one valid pollfd, without waiting.
        unsafe { libc::poll(&raw mut poll, 1, 0) == 0 }
    }
}

fn wait_gone(alive: &mut Vec<Stopping>, timeout: Duration, poll: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        alive.retain(Stopping::running);
        if alive.is_empty() || Instant::now() >= deadline {
            return;
        }
        std::thread::sleep(poll);
    }
}

/// SIGTERM every pid, wait for them to exit, then SIGKILL the stragglers and wait again.
pub fn kill_parallel(pids: &[i32]) {
    let mut alive: Vec<Stopping> = pids.iter().filter_map(|&pid| Stopping::hold(pid)).collect();
    for process in &alive {
        process.send(libc::SIGTERM);
    }
    wait_gone(&mut alive, KILL_TIMEOUT, Duration::from_millis(100));
    for process in &alive {
        process.send(libc::SIGKILL);
    }
    wait_gone(&mut alive, KILL_TIMEOUT, Duration::from_millis(50));
}

/// SIGTERM, then SIGKILL, the QEMUs of `running`, saying how many first.
///
/// # Errors
/// `status` cannot be written.
pub fn stop_running(running: &[(String, i32)], verb: &str, status: &mut impl Write) -> Result<()> {
    if !running.is_empty() {
        writeln!(status, "{verb}: stopping {} VMs...", running.len())?;
        let pids: Vec<i32> = running.iter().map(|(_, pid)| *pid).collect();
        kill_parallel(&pids);
    }
    Ok(())
}

/// Have each of `running` that writes to a mount flush what its guest holds
/// unwritten, through its agent, in parallel, before its QEMU is stopped:
/// stopping QEMU gives the guest no warning, so whatever it has not written
/// back is lost, and a disk volume replays its journal at the next boot. A
/// guest whose agent does not answer in time is stopped as it is.
pub fn sync_guests(
    project: &Project,
    running: &[(String, i32)],
    verb: &str,
    status: &mut impl Write,
) {
    let guests: Vec<Guest> = running
        .iter()
        .filter(|(vm, _)| project.compose.writes_mounts(vm))
        .filter_map(|(vm, _)| Guest::of(project, vm).ok())
        .collect();
    sync(&guests, verb, status);
}

/// [`sync_guests`] for `former`, VMs the topology no longer has, so nothing
/// says what they mount: each whose agent port is still there is asked.
fn sync_former_guests(
    project: &Project,
    former: &[(String, i32)],
    verb: &str,
    status: &mut impl Write,
) {
    let guests: Vec<Guest> = former
        .iter()
        .filter_map(|(vm, _)| {
            let guest = Guest {
                name: vm.clone(),
                dir: project.vm_dir(vm).ok()?,
            };
            guest.agent_sock().exists().then_some(guest)
        })
        .collect();
    sync(&guests, verb, status);
}

fn sync(guests: &[Guest], verb: &str, status: &mut impl Write) {
    let timeouts = crate::guest::Timeouts {
        lock: Duration::from_secs(2),
        connect: Duration::from_secs(2),
        hello: Duration::from_secs(2),
        report_grace: Duration::from_secs(2),
    };
    let command = crate::guest::Command {
        line: b"sync",
        user: b"root",
        timeout: Duration::from_secs(20),
    };
    let failed: Vec<String> = std::thread::scope(|scope| {
        let syncs: Vec<_> = guests
            .iter()
            .map(|guest| {
                let (timeouts, command) = (&timeouts, &command);
                scope.spawn(move || {
                    guest
                        .exec(command, &mut crate::agent_client::Discard, timeouts)
                        .err()
                        .map(|error| format!("{error:#}"))
                })
            })
            .collect();
        syncs
            .into_iter()
            .filter_map(|sync| sync.join().ok().flatten())
            .collect()
    });
    for error in failed {
        let _ = writeln!(status, "{verb}: could not flush the guest first: {error}");
    }
}

/// Remove a directory tree; one already gone is fine.
///
/// # Errors
/// The tree exists and cannot be removed.
pub fn remove_tree(path: &Path) -> Result<()> {
    match std::fs::remove_dir_all(path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            bail!("cannot remove {}: {error}", path.display())
        }
        _ => Ok(()),
    }
}

/// Remove everything under `path` but the directories in `keep` that hold
/// something, and `path` itself unless one of them is under it. Whether
/// anything was kept.
fn remove_tree_keeping(path: &Path, keep: &[PathBuf]) -> Result<bool> {
    let holds_something =
        |dir: &Path| std::fs::read_dir(dir).is_ok_and(|mut entries| entries.next().is_some());
    if keep.iter().any(|kept| kept == path) && holds_something(path) {
        return Ok(true);
    }
    let inside = keep
        .iter()
        .any(|kept| kept.starts_with(path) && holds_something(kept));
    if !inside || std::fs::symlink_metadata(path).is_ok_and(|meta| !meta.is_dir()) {
        remove_tree(path)?;
        return Ok(false);
    }
    let entries =
        std::fs::read_dir(path).with_context(|| format!("cannot read {}", path.display()))?;
    for entry in entries {
        let entry = entry.with_context(|| format!("cannot read {}", path.display()))?;
        let child = entry.path();
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            remove_tree_keeping(&child, keep)?;
        } else {
            std::fs::remove_file(&child)
                .with_context(|| format!("cannot remove {}", child.display()))?;
        }
    }
    Ok(true)
}

/// Remove `vm`'s runtime directory, and the sockets its QEMU bound outside
/// it, in its egress networks' ports directories.
fn remove_vm_runtime(project: &Project, vm: &str) -> Result<()> {
    remove_tree(&project.vm_dir(vm)?)?;
    for socket in project.vm_port_sockets(vm)? {
        match std::fs::remove_file(&socket) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                bail!("cannot remove {}: {error}", socket.display())
            }
            _ => {}
        }
    }
    Ok(())
}

/// `pontoon stop`: stop VMs, keeping their runtime directories so `ps` shows
/// them exited, and revoking their attachments. A shared project's export
/// service with consumers attached is stopped only when `force`.
///
/// # Errors
/// An unknown VM, consumers attached without `force`, no runtime directory,
/// or `status` cannot be written.
pub fn stop(project: &Project, vms: &[String], force: bool, status: &mut impl Write) -> Result<()> {
    let _lock = project.lock("stop", status)?;
    let running = project.running_vms(&project.resolve_vm_names(vms)?)?;
    if running.is_empty() {
        writeln!(status, "stop: no VMs to stop")?;
        return Ok(());
    }
    let names: Vec<String> = running.iter().map(|(vm, _)| vm.clone()).collect();
    crate::attach::guard_provider(project, &names, force, "stop", status)?;
    sync_guests(project, &running, "stop", status);
    stop_running(&running, "stop", status)?;
    crate::attach::revoke(project, &names, status)?;
    project.stop_idle_switches("stop", status)?;
    writeln!(status, "stop: {} VMs stopped", running.len())?;
    Ok(())
}

/// A signal by name, as `kill -s` takes it: `KILL`, `term`, `SIGHUP`.
#[must_use]
pub fn signal_number(name: &str) -> Option<(i32, String)> {
    let upper = name.to_ascii_uppercase();
    let bare = upper.strip_prefix("SIG").unwrap_or(&upper);
    let number = match bare {
        "HUP" => libc::SIGHUP,
        "INT" => libc::SIGINT,
        "QUIT" => libc::SIGQUIT,
        "ILL" => libc::SIGILL,
        "TRAP" => libc::SIGTRAP,
        "ABRT" | "IOT" => libc::SIGABRT,
        "BUS" => libc::SIGBUS,
        "FPE" => libc::SIGFPE,
        "KILL" => libc::SIGKILL,
        "USR1" => libc::SIGUSR1,
        "SEGV" => libc::SIGSEGV,
        "USR2" => libc::SIGUSR2,
        "PIPE" => libc::SIGPIPE,
        "ALRM" => libc::SIGALRM,
        "TERM" => libc::SIGTERM,
        "STKFLT" => libc::SIGSTKFLT,
        "CHLD" => libc::SIGCHLD,
        "CONT" => libc::SIGCONT,
        "STOP" => libc::SIGSTOP,
        "TSTP" => libc::SIGTSTP,
        "TTIN" => libc::SIGTTIN,
        "TTOU" => libc::SIGTTOU,
        "URG" => libc::SIGURG,
        "XCPU" => libc::SIGXCPU,
        "XFSZ" => libc::SIGXFSZ,
        "VTALRM" => libc::SIGVTALRM,
        "PROF" => libc::SIGPROF,
        "WINCH" => libc::SIGWINCH,
        "IO" | "POLL" => libc::SIGIO,
        "PWR" => libc::SIGPWR,
        "SYS" => libc::SIGSYS,
        _ => return None,
    };
    Some((number, format!("SIG{bare}")))
}

/// `pontoon kill`: send a signal to the running VMs' QEMUs.
///
/// # Errors
/// An unknown VM or signal, no runtime directory, or `status` cannot be written.
pub fn kill(
    project: &Project,
    vms: &[String],
    signal: &str,
    status: &mut impl Write,
) -> Result<()> {
    let targets = project.resolve_vm_names(vms)?;
    let Some((number, name)) = signal_number(signal) else {
        bail!("unknown signal {}", crate::yaml::repr_str(signal));
    };
    for (vm, pid) in project.running_vms(&targets)? {
        writeln!(status, "kill: {vm} (pid={pid}) {name}")?;
        send(pid, number);
    }
    Ok(())
}

/// `pontoon rm`: remove stopped VMs' runtime directories; logs and captures stay.
///
/// A named VM that runs is refused unless `stop_first`; with no names, running VMs are left alone.
///
/// # Errors
/// An unknown VM, a named VM running without `stop_first`, no runtime directory, or a directory that cannot be removed.
pub fn rm(
    project: &Project,
    vms: &[String],
    stop_first: bool,
    status: &mut impl Write,
) -> Result<()> {
    let _lock = project.lock("rm", status)?;
    let targets = project.resolve_vm_names(vms)?;
    let running = project.running_vms(&targets)?;
    if !running.is_empty() {
        if stop_first {
            let names: Vec<String> = running.iter().map(|(vm, _)| vm.clone()).collect();
            crate::attach::guard_provider(project, &names, false, "stop", status)?;
            sync_guests(project, &running, "rm", status);
            stop_running(&running, "rm", status)?;
            crate::attach::revoke(project, &names, status)?;
            project.stop_idle_switches("rm", status)?;
        } else if !vms.is_empty() {
            let names: Vec<&str> = running.iter().map(|(vm, _)| vm.as_str()).collect();
            let names = names.join(" ");
            bail!("{names} running; `pontoon rm -s {names}` stops them first");
        }
    }
    let mut removed = Vec::new();
    for vm in &targets {
        if project.vm_state(vm)? == VmState::Exited {
            remove_vm_runtime(project, vm)?;
            removed.push(vm.as_str());
        }
    }
    if removed.is_empty() {
        writeln!(status, "rm: no stopped VMs to remove")?;
    } else {
        writeln!(status, "rm: removed {}", removed.join(", "))?;
    }
    Ok(())
}

/// How `pontoon down` goes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DownOptions {
    /// Remove logs and captures too, and with no VMs named, volumes.
    pub purge: bool,
    /// Stop a shared project's export service even with consumers attached.
    pub force: bool,
}

/// `pontoon down`: stop VMs, orphans included, revoke their attachments and
/// remove their runtime files; `purge` also removes logs and captures, and
/// with no VMs named, the project's volumes.
///
/// With no names the whole runtime directory goes, and with it the former
/// VMs: QEMUs started in it for services the topology no longer has. Naming
/// VMs, former ones included, removes only theirs, leaving the rest of the
/// project in place.
///
/// # Errors
/// An unknown VM, consumers attached to a shared project without `force`, no
/// runtime or state directory, or a directory that cannot be removed.
pub fn down(
    project: &Project,
    vms: &[String],
    options: &DownOptions,
    uid: u32,
    status: &mut impl Write,
) -> Result<()> {
    let _lock = project.lock("down", status)?;
    let purge = options.purge;
    let mut former = project.former_vms(uid);
    let targets = if vms.is_empty() {
        project.resolve_vm_names(&[])?
    } else {
        let is_former = |name: &String| former.iter().any(|(vm, _)| vm == name);
        let known: Vec<String> = vms.iter().filter(|vm| !is_former(vm)).cloned().collect();
        former.retain(|(vm, _)| vms.contains(vm));
        if known.is_empty() {
            known
        } else {
            project.resolve_vm_names(&known)?
        }
    };
    crate::attach::guard_provider(
        project,
        &serving(project, &targets, &former)?,
        options.force,
        "down",
        status,
    )?;
    let mut to_kill: Vec<(String, i32)> = project
        .orphaned_vms(uid)
        .into_iter()
        .filter(|(vm, _)| targets.contains(vm))
        .collect();
    let running = project.running_vms(&targets)?;
    sync_guests(project, &running, "down", status);
    sync_former_guests(project, &former, "down", status);
    to_kill.extend(running);
    to_kill.extend(former.iter().cloned());
    stop_running(&to_kill, "down", status)?;
    let mut stopped = targets;
    for (vm, _) in former {
        if !stopped.contains(&vm) {
            stopped.push(vm);
        }
    }
    crate::attach::revoke(project, &stopped, status)?;

    // Scratch disks go with their VMs; the state directory keeps the rest.
    for vm in &stopped {
        crate::scratch::remove(&project.vm_state_dir(vm)?.join(crate::scratch::IMAGE))?;
    }
    if !vms.is_empty() {
        project.stop_idle_switches("down", status)?;
        for vm in &stopped {
            remove_vm_runtime(project, vm)?;
            if purge {
                remove_tree(&project.vm_state_dir(vm)?)?;
            }
        }
        writeln!(status, "down: {} stopped and removed", stopped.join(", "))?;
        return Ok(());
    }

    project.stop_all_switches("down", status)?;
    {
        // Not under a consumer that is reading or changing the registry in it.
        let _registry = crate::attach::hold_registry(project)?;
        remove_tree(project.run_dir()?)?;
    }
    writeln!(status, "down: all VMs stopped")?;
    let state_dir = project.state_dir()?;
    remove_left_scratch_disks(state_dir)?;
    if purge {
        // What a proxy recorded of its consumers is not the project's to lose with its logs.
        let records: Vec<PathBuf> = project
            .compose
            .exports
            .keys()
            .map(|export| crate::attach::records_dir(project, export))
            .collect::<Result<_>>()?;
        let kept = remove_tree_keeping(state_dir, &records)?;
        writeln!(
            status,
            "down: removed logs, captures and volumes in {}",
            state_dir.display()
        )?;
        for records in records.iter().filter(|_| kept) {
            if records.is_dir() {
                writeln!(
                    status,
                    "down: traffic records kept in {}",
                    records.display()
                )?;
            }
        }
    } else if state_dir.is_dir() {
        writeln!(
            status,
            "down: logs, captures and volumes kept in {} (`pontoon down --purge` removes them)",
            state_dir.display()
        )?;
    }
    Ok(())
}

/// The VMs whose exports stopping `targets` and `former` cuts off: `targets`,
/// and with a former VM each export's service that is not running, since a
/// service renamed while its VM ran is still served by that VM.
fn serving(project: &Project, targets: &[String], former: &[(String, i32)]) -> Result<Vec<String>> {
    let mut serving = targets.to_vec();
    if !former.is_empty() {
        for export in project.compose.exports.values() {
            let running = matches!(project.vm_state(&export.service)?, VmState::Running(_));
            if !running && !serving.contains(&export.service) {
                serving.push(export.service.clone());
            }
        }
    }
    Ok(serving)
}

/// Remove the scratch disk in each VM's directory under `state_dir`: those of
/// services the topology no longer has, whose VMs nothing else names. The
/// project's own entries there, its volumes among them, are not VMs' and are
/// left alone.
fn remove_left_scratch_disks(state_dir: &Path) -> Result<()> {
    let Ok(entries) = std::fs::read_dir(state_dir) else {
        return Ok(());
    };
    for entry in entries.filter_map(Result::ok) {
        let reserved = entry
            .file_name()
            .to_str()
            .is_none_or(|name| crate::paths::RESERVED_NAMES.contains(&name));
        if !reserved && entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            crate::scratch::remove(&entry.path().join(crate::scratch::IMAGE))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_purge_keeps_only_the_records_that_hold_something() {
        let state = tempfile::tempdir().unwrap();
        let root = state.path().join("egress");
        let records = root.join("exports/http/records");
        let empty = root.join("exports/other/records");
        for dir in [
            records.join("agent.default.out"),
            empty.clone(),
            root.join("exports/http/ca"),
            root.join("proxy"),
        ] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(root.join("proxy/console.log"), "log").unwrap();
        std::fs::write(root.join("exports/http/ca/ca.key"), "key").unwrap();
        let keep = [records.clone(), empty];

        assert!(remove_tree_keeping(&root, &keep).unwrap());
        assert!(records.join("agent.default.out").is_dir());
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 1);
        assert_eq!(std::fs::read_dir(root.join("exports")).unwrap().count(), 1);
        assert_eq!(
            std::fs::read_dir(root.join("exports/http"))
                .unwrap()
                .count(),
            1
        );

        std::fs::remove_dir(records.join("agent.default.out")).unwrap();
        assert!(!remove_tree_keeping(&root, &keep).unwrap());
        assert!(!root.exists());
    }

    #[test]
    fn a_signal_to_a_held_process_that_exited_reaches_no_other() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = i32::try_from(child.id()).unwrap();
        let held = Stopping::hold(pid).unwrap();
        assert!(held.pidfd.is_some() && held.running());
        child.kill().unwrap();
        // Reaped, its pid is free for another process to take.
        child.wait().unwrap();
        assert!(!held.running());
        held.send(libc::SIGKILL);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ESRCH)
        );
    }
}
