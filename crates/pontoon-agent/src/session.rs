//! Running one command for the host and streaming its output back.

use std::ffi::{CStr, CString, OsStr, OsString};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use crate::port::{Hangup, Port, ms_until, read_fd};
use crate::proto::{
    EXIT, EXIT_CODE, EXIT_FAILED, EXIT_SIGNAL, EXIT_TIMEOUT, ExecRequest, MAX_CHUNK, STDERR,
    STDOUT, push_frame,
};

/// After the command exits, how long its pipes may stay silent before they are
/// closed on whatever it left running in the background.
const QUIET_AFTER_EXIT: Duration = Duration::from_millis(200);
/// How long the host gets to take the final frames.
const FLUSH_TIMEOUT: Duration = Duration::from_secs(5);
/// Pipes are only read while less than this is waiting for the host, which
/// bounds the agent's memory whatever the command writes.
const PENDING_LIMIT: usize = 2 * MAX_CHUNK;

struct User {
    name: CString,
    uid: libc::uid_t,
    gid: libc::gid_t,
    home: OsString,
}

impl User {
    fn lookup(name: &[u8]) -> Result<Self, String> {
        let shown = String::from_utf8_lossy(name);
        let c_name = CString::new(name).map_err(|_| format!("invalid user name {shown:?}"))?;
        let mut buf = vec![0u8; 4096];
        // SAFETY: a zeroed passwd is a valid out-parameter for getpwnam_r.
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut found: *mut libc::passwd = std::ptr::null_mut();
        // SAFETY: every pointer is valid for the call; buf outlives the strings pwd points into.
        let rc = unsafe {
            libc::getpwnam_r(
                c_name.as_ptr(),
                &mut pwd,
                buf.as_mut_ptr().cast(),
                buf.len(),
                &mut found,
            )
        };
        if rc != 0 || found.is_null() {
            return Err(format!("unknown user {shown:?}"));
        }
        // SAFETY: getpwnam_r succeeded, so pw_dir is a NUL-terminated string inside buf.
        let home = unsafe { CStr::from_ptr(pwd.pw_dir) }.to_bytes().to_vec();
        Ok(Self {
            name: c_name,
            uid: pwd.pw_uid,
            gid: pwd.pw_gid,
            home: OsString::from_vec(home),
        })
    }

    fn groups(&self) -> Vec<libc::gid_t> {
        let mut groups = vec![0 as libc::gid_t; 64];
        loop {
            let mut count = groups.len() as libc::c_int;
            // SAFETY: groups holds `count` gid_t slots and name is NUL-terminated.
            let rc = unsafe {
                libc::getgrouplist(
                    self.name.as_ptr(),
                    self.gid,
                    groups.as_mut_ptr(),
                    &mut count,
                )
            };
            if rc >= 0 {
                groups.truncate(count.max(0) as usize);
                return groups;
            }
            if groups.len() >= 65536 {
                return vec![self.gid];
            }
            groups.resize((count.max(0) as usize).max(groups.len() * 2), 0);
        }
    }
}

fn exit_frame(kind: u8, value: i32, message: &str) -> Vec<u8> {
    let mut payload = vec![kind];
    payload.extend_from_slice(&value.to_be_bytes());
    payload.extend_from_slice(message.as_bytes());
    let mut frame = Vec::new();
    push_frame(&mut frame, EXIT, &payload);
    frame
}

fn spawn(req: &ExecRequest) -> Result<Child, String> {
    let user = User::lookup(&req.user)?;
    let groups = user.groups();
    let (uid, gid) = (user.uid, user.gid);
    let cwd = if Path::new(&user.home).is_dir() {
        Path::new(&user.home)
    } else {
        Path::new("/")
    };

    let mut command = Command::new("/bin/sh");
    command
        .arg("-c")
        .arg(OsStr::from_bytes(&req.command))
        .current_dir(cwd)
        .env("HOME", &user.home)
        .env("USER", OsStr::from_bytes(user.name.as_bytes()))
        .env("LOGNAME", OsStr::from_bytes(user.name.as_bytes()))
        .env("SHELL", "/bin/sh")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for entry in &req.env {
        if let Some(eq) = entry.iter().position(|&b| b == b'=')
            && eq > 0
        {
            command.env(
                OsStr::from_bytes(&entry[..eq]),
                OsStr::from_bytes(&entry[eq + 1..]),
            );
        }
    }
    // SAFETY: the closure makes only async-signal-safe syscalls on memory captured before fork.
    unsafe {
        command.pre_exec(move || {
            // Its own session and process group, so a timeout kills everything it started.
            if libc::setsid() < 0
                || libc::setgroups(groups.len(), groups.as_ptr()) != 0
                || libc::setgid(gid) != 0
                || libc::setuid(uid) != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    command
        .spawn()
        .map_err(|err| format!("cannot start command as {:?}: {err}", user.name))
}

fn set_nonblocking(fd: RawFd) {
    // SAFETY: fcntl flag changes on an fd the caller owns.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
    }
}

fn pidfd_open(pid: u32) -> Option<OwnedFd> {
    // SAFETY: pidfd_open takes a pid and flags and returns a new fd or -1.
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
    // SAFETY: raw is a freshly created fd nothing else owns.
    (raw >= 0).then(|| unsafe { OwnedFd::from_raw_fd(raw as RawFd) })
}

fn kill_group(child: &Child) {
    // SAFETY: the child called setsid, so its pid is its process group's id.
    unsafe { libc::killpg(child.id() as libc::pid_t, libc::SIGKILL) };
}

/// Run `req`, streaming its output to the port, and end with its EXIT frame.
pub fn run(port: &Port, req: &ExecRequest) -> Result<(), Hangup> {
    let mut child = match spawn(req) {
        Ok(child) => child,
        Err(message) => {
            return port.write_all(
                &exit_frame(EXIT_FAILED, 0, &message),
                Instant::now() + FLUSH_TIMEOUT,
            );
        }
    };
    let mut streams: [Option<OwnedFd>; 2] = [
        child.stdout.take().map(OwnedFd::from),
        child.stderr.take().map(OwnedFd::from),
    ];
    for stream in streams.iter().flatten() {
        set_nonblocking(stream.as_raw_fd());
    }
    let pidfd = pidfd_open(child.id());

    let deadline = Instant::now() + Duration::from_millis(u64::from(req.timeout_ms));
    let mut pending: Vec<u8> = Vec::with_capacity(PENDING_LIMIT + MAX_CHUNK + 16);
    let mut chunk = vec![0u8; MAX_CHUNK];
    let mut status: Option<ExitStatus> = None;
    let mut timed_out = false;
    let mut quiet_until: Option<Instant> = None;

    loop {
        let now = Instant::now();
        if status.is_none() && now >= deadline {
            kill_group(&child);
            timed_out = true;
            status = child.wait().ok();
            quiet_until = Some(now + QUIET_AFTER_EXIT);
        }
        if quiet_until.is_some_and(|until| now >= until) || (status.is_some() && now >= deadline) {
            streams = [None, None];
        }
        if status.is_some() && streams.iter().all(Option::is_none) {
            break;
        }

        let mut fds = [libc::pollfd {
            fd: port.raw(),
            events: 0,
            revents: 0,
        }; 4];
        if !pending.is_empty() {
            fds[0].events = libc::POLLOUT;
        }
        if pending.len() >= PENDING_LIMIT && quiet_until.is_some() {
            // Waiting on the host, not on the pipes: their silence does not count.
            quiet_until = Some(now + QUIET_AFTER_EXIT);
        }
        for (slot, stream) in streams.iter().enumerate() {
            if let Some(stream) = stream
                && pending.len() < PENDING_LIMIT
            {
                fds[1 + slot] = libc::pollfd {
                    fd: stream.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
            } else {
                fds[1 + slot].fd = -1;
            }
        }
        fds[3].fd = match (&pidfd, status) {
            (Some(pidfd), None) => pidfd.as_raw_fd(),
            _ => -1,
        };
        fds[3].events = libc::POLLIN;

        let mut wake = deadline;
        if let Some(until) = quiet_until {
            wake = wake.min(until);
        }
        let mut timeout = ms_until(wake);
        if pidfd.is_none() && status.is_none() {
            timeout = timeout.min(50);
        }
        // SAFETY: fds is a valid array of pollfd of the given length.
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout) };
        if ready < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            break;
        }

        if fds[0].revents & (libc::POLLHUP | libc::POLLERR) != 0 {
            kill_group(&child);
            let _ = child.wait();
            return Err(Hangup);
        }
        if fds[0].revents & libc::POLLOUT != 0 {
            let written = port.write_some(&pending).inspect_err(|_| {
                kill_group(&child);
                let _ = child.wait();
            })?;
            pending.drain(..written);
        }

        for slot in 0..2 {
            if fds[1 + slot].revents == 0 {
                continue;
            }
            let Some(stream) = &streams[slot] else {
                continue;
            };
            match read_fd(stream.as_raw_fd(), &mut chunk) {
                Ok(Some(0)) | Err(_) => streams[slot] = None,
                Ok(Some(n)) => {
                    push_frame(
                        &mut pending,
                        if slot == 0 { STDOUT } else { STDERR },
                        &chunk[..n],
                    );
                    if status.is_some() {
                        quiet_until = Some(Instant::now() + QUIET_AFTER_EXIT);
                    }
                }
                Ok(None) => {}
            }
        }

        if status.is_none()
            && (fds[3].revents != 0 || pidfd.is_none())
            && let Ok(Some(exited)) = child.try_wait()
        {
            status = Some(exited);
            quiet_until = Some(Instant::now() + QUIET_AFTER_EXIT);
        }
    }

    let frame = match (timed_out, status) {
        (true, _) => exit_frame(EXIT_TIMEOUT, 0, ""),
        (false, Some(exited)) => match (exited.code(), exited.signal()) {
            (Some(code), _) => exit_frame(EXIT_CODE, code, ""),
            (None, Some(signal)) => exit_frame(EXIT_SIGNAL, signal, ""),
            (None, None) => exit_frame(EXIT_FAILED, 0, "unknown exit status"),
        },
        (false, None) => {
            kill_group(&child);
            let _ = child.wait();
            exit_frame(EXIT_FAILED, 0, "lost track of the command")
        }
    };
    pending.extend_from_slice(&frame);
    port.write_all(&pending, Instant::now() + FLUSH_TIMEOUT)
}
