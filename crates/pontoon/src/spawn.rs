//! Starting a QEMU detached, as the user it belongs to, and knowing when it has taken its pidfile.

use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::fd::RawFd;
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail};

use crate::logfile::read_log_tail;
use crate::vmstate::lock_holder;

/// How long QEMU may take to parse its arguments and lock its pidfile, which it does before creating devices.
pub const START_TIMEOUT: Duration = Duration::from_secs(10);
const START_POLL: Duration = Duration::from_millis(20);

/// The program pontoon's own helpers (switches, captures) run as: this pontoon, whatever has since replaced its file.
pub const SELF_EXE: &str = "/proc/self/exe";

/// Who QEMU runs as: under sudo, the caller with all their groups; otherwise whoever runs pontoon.
///
/// Worked out before any fork, since a forked child may only make
/// async-signal-safe calls and a group lookup is not one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RunAs {
    ids: Option<(libc::uid_t, libc::gid_t)>,
    groups: Vec<libc::gid_t>,
}

impl RunAs {
    /// Run as `owner` (uid, gid) when given, with the supplementary groups the
    /// group database gives that user; else as this process.
    #[must_use]
    pub fn new(owner: Option<(u32, u32)>) -> Self {
        let Some((uid, gid)) = owner else {
            return Self::default();
        };
        let groups = group_list(uid, gid).unwrap_or_else(|| vec![gid]);
        Self {
            ids: Some((uid, gid)),
            groups,
        }
    }

    /// The supplementary groups set when dropping to the owner.
    #[must_use]
    pub fn groups(&self) -> &[libc::gid_t] {
        &self.groups
    }
}

/// Every group the user `uid` belongs to, `gid` included, from the
/// password and group databases.
fn group_list(uid: u32, gid: libc::gid_t) -> Option<Vec<libc::gid_t>> {
    let user = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid))
        .ok()
        .flatten()?;
    let name = CString::new(user.name).ok()?;
    let groups = nix::unistd::getgrouplist(&name, nix::unistd::Gid::from_raw(gid)).ok()?;
    Some(groups.into_iter().map(nix::unistd::Gid::as_raw).collect())
}

fn check(rc: libc::c_int) -> io::Result<()> {
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Start `argv` detached in a session of its own, stdin from /dev/null and
/// stdout and stderr to `log`. The descriptors in `pass` reach it under the
/// same numbers; every other descriptor pontoon holds is close-on-exec.
///
/// What it creates (sockets, logs, captures) is its user's alone: it runs
/// with umask 0177, and under sudo as the caller.
///
/// # Errors
/// The program cannot be started.
pub fn spawn(argv: &[String], log: &File, pass: Vec<RawFd>, run_as: &RunAs) -> Result<Child> {
    let (program, program_args) = argv.split_first().context("an empty command line")?;
    let ids = run_as.ids;
    let groups = run_as.groups.clone();
    let mut command = Command::new(program);
    command
        .args(program_args)
        .stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log.try_clone()?);
    let setup = move || -> io::Result<()> {
        for &fd in &pass {
            // SAFETY: fcntl on a descriptor this process holds.
            check(unsafe { libc::fcntl(fd, libc::F_SETFD, 0) })?;
        }
        if let Some((uid, gid)) = ids {
            // SAFETY: groups is a valid array of its length, made before the fork.
            check(unsafe { libc::setgroups(groups.len(), groups.as_ptr()) })?;
            // SAFETY: setgid and setuid have no memory preconditions.
            check(unsafe { libc::setgid(gid) })?;
            // SAFETY: as above.
            check(unsafe { libc::setuid(uid) })?;
        }
        // SAFETY: umask and setsid have no memory preconditions.
        unsafe { libc::umask(0o177) };
        // SAFETY: as above.
        check(unsafe { libc::setsid() })
    };
    // SAFETY: the closure makes only async-signal-safe system calls (fcntl,
    // setgroups, setgid, setuid, umask, setsid) and allocates nothing.
    unsafe { command.pre_exec(setup) };
    command
        .spawn()
        .with_context(|| format!("cannot run {program}"))
}

/// A reaper thread only waits in the kernel for its child.
const REAPER_STACK: usize = 32 * 1024;

/// Leave `child` running, and take its exit status when it ends, so it does
/// not stay a zombie for as long as this process lives: `pontoon mcp` runs
/// for hours while the QEMUs and helpers it started come and go.
///
/// A thread waits on this child alone. Ignoring SIGCHLD, or waiting on any
/// child, would take the exit status away from the code that waits for a
/// build or a helper it runs itself.
pub fn reap_when_exited(mut child: Child) {
    // Without a thread the child is only left unreaped, which harms nothing else.
    let _ = std::thread::Builder::new()
        .name("reap".to_owned())
        .stack_size(REAPER_STACK)
        .spawn(move || {
            let _ = child.wait();
        });
}

/// Wait until `child` holds the POSIX lock on `pidfile`, as QEMU does on its
/// `-pidfile` once its arguments parse. Returns its pid.
///
/// pontoon never locks the pidfile itself, only asks who holds it, so it
/// cannot get in the way of QEMU taking it.
///
/// `what` names the child in errors.
///
/// # Errors
/// The child exits first (the error carries the end of `log`), or does not
/// take the lock within [`START_TIMEOUT`], in which case it is killed.
pub fn await_pidfile(child: &mut Child, pidfile: &Path, log: &Path, what: &str) -> Result<i32> {
    let pid = i32::try_from(child.id()).context("a pid beyond i32")?;
    let deadline = Instant::now() + START_TIMEOUT;
    while Instant::now() < deadline {
        if lock_holder(pidfile) == Some(pid) {
            return Ok(pid);
        }
        if let Some(status) = child.try_wait()? {
            let tail = read_log_tail(log, 5).unwrap_or_default();
            let tail = tail.trim();
            let tail = if tail.is_empty() { "(no output)" } else { tail };
            bail!("{what} exited with {status} while starting: {tail}");
        }
        std::thread::sleep(START_POLL);
    }
    let _ = child.kill();
    let _ = child.wait();
    bail!(
        "{what} did not lock {} within {}s",
        pidfile.display(),
        START_TIMEOUT.as_secs()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dropping_to_a_user_keeps_their_supplementary_groups() {
        // SAFETY: getuid and getgid have no preconditions.
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        // `id -G USER` reads the group database, not this process's groups,
        // which are stale until the next login after a group change.
        let out = std::process::Command::new("id")
            .args(["-G", &uid.to_string()])
            .output()
            .unwrap();
        let mut want: Vec<libc::gid_t> = String::from_utf8(out.stdout)
            .unwrap()
            .split_whitespace()
            .map(|g| g.parse().unwrap())
            .collect();
        want.sort_unstable();
        want.dedup();
        let run_as = RunAs::new(Some((uid, gid)));
        let mut got = run_as.groups().to_vec();
        assert!(got.contains(&gid), "{got:?}");
        got.sort_unstable();
        got.dedup();
        assert_eq!(got, want);
    }

    #[test]
    fn a_child_left_running_is_reaped_when_it_exits() {
        let log = tempfile::tempfile().unwrap();
        let argv = ["sleep".to_owned(), "30".to_owned()];
        let child = spawn(&argv, &log, Vec::new(), &RunAs::default()).unwrap();
        let pid = child.id();
        reap_when_exited(child);
        // SAFETY: kill on the child this test started.
        unsafe { libc::kill(i32::try_from(pid).unwrap(), libc::SIGKILL) };
        // A zombie keeps its /proc entry until its parent takes its status.
        let deadline = Instant::now() + Duration::from_secs(5);
        while Path::new(&format!("/proc/{pid}")).exists() {
            assert!(Instant::now() < deadline, "{pid} was never reaped");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn running_as_this_process_changes_nothing() {
        assert_eq!(RunAs::new(None), RunAs::default());
    }
}
