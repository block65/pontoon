//! Starting a QEMU detached, as the user it belongs to, and knowing when it has taken its pidfile.

use std::ffi::{CStr, CString};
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
        let groups = user_name(uid)
            .and_then(|name| group_list(&name, gid))
            .unwrap_or_else(|| vec![gid]);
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

/// A user's login name from the password database.
fn user_name(uid: u32) -> Option<CString> {
    let mut buf = vec![0_u8; 4096];
    // SAFETY: passwd is plain data; getpwuid_r overwrites it.
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    loop {
        // SAFETY: every pointer is valid for the call and buf's length is passed with it.
        let rc = unsafe {
            libc::getpwuid_r(
                uid,
                &raw mut pwd,
                buf.as_mut_ptr().cast(),
                buf.len(),
                &raw mut result,
            )
        };
        if rc == libc::ERANGE && buf.len() < 1 << 20 {
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        if rc != 0 || result.is_null() || pwd.pw_name.is_null() {
            return None;
        }
        // SAFETY: getpwuid_r succeeded, so pw_name points at a NUL-terminated string inside buf.
        return Some(unsafe { CStr::from_ptr(pwd.pw_name) }.to_owned());
    }
}

/// Every group `name` belongs to, `gid` included.
fn group_list(name: &CStr, gid: libc::gid_t) -> Option<Vec<libc::gid_t>> {
    let mut groups: Vec<libc::gid_t> = vec![0; 32];
    loop {
        let mut count = libc::c_int::try_from(groups.len()).ok()?;
        // SAFETY: name is NUL-terminated; groups holds `count` entries, which getgrouplist may fill.
        let rc =
            unsafe { libc::getgrouplist(name.as_ptr(), gid, groups.as_mut_ptr(), &raw mut count) };
        let count = usize::try_from(count).ok()?;
        if rc >= 0 {
            groups.truncate(count);
            return Some(groups);
        }
        if count <= groups.len() || count > 1 << 16 {
            return None;
        }
        groups.resize(count, 0);
    }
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
    fn running_as_this_process_changes_nothing() {
        assert_eq!(RunAs::new(None), RunAs::default());
    }
}
