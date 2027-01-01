//! Running one command for the host and streaming its output back.

use std::ffi::{CString, OsStr, OsString};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use crate::port::{Hangup, Port, ms_until, read_fd};
use crate::proto::{
    EXIT, EXIT_CODE, EXIT_FAILED, EXIT_SIGNAL, EXIT_TIMEOUT, ExecRequest, MAX_CHUNK, STDERR,
    STDOUT, push_frame,
};

/// After the command exits, how long its output may stay silent before it is
/// closed on whatever the command left running in the background.
pub const QUIET_AFTER_EXIT: Duration = Duration::from_millis(200);
/// How long past the command's end, or its deadline if that is later, its
/// output is still read: what it wrote last reaches the host, well within the
/// time the host waits past the timeout for the report.
pub const DRAIN_AFTER_EXIT: Duration = Duration::from_secs(1);
/// How long the host gets to take the final frames.
pub const FLUSH_TIMEOUT: Duration = Duration::from_secs(5);
/// Output is only read while less than this is waiting for the host, which
/// bounds the agent's memory whatever the command writes.
pub const PENDING_LIMIT: usize = 2 * MAX_CHUNK;

pub struct User {
    pub name: CString,
    pub uid: libc::uid_t,
    pub gid: libc::gid_t,
    pub home: OsString,
}

impl User {
    pub fn lookup(name: &[u8]) -> Result<Self, String> {
        let shown = String::from_utf8_lossy(name);
        let c_name = CString::new(name).map_err(|_| format!("invalid user name {shown:?}"))?;
        let text = std::str::from_utf8(name).map_err(|_| format!("invalid user name {shown:?}"))?;
        let user = match nix::unistd::User::from_name(text) {
            Ok(Some(user)) => user,
            Ok(None) => return Err(format!("unknown user {shown:?}")),
            Err(error) => return Err(format!("cannot look up user {shown:?}: {error}")),
        };
        Ok(Self {
            name: c_name,
            uid: user.uid.as_raw(),
            gid: user.gid.as_raw(),
            home: user.dir.into_os_string(),
        })
    }

    /// Every group the user belongs to, its own included; only that one
    /// when the group database cannot say.
    pub fn groups(&self) -> Vec<libc::gid_t> {
        nix::unistd::getgrouplist(&self.name, nix::unistd::Gid::from_raw(self.gid))
            .map(|groups| groups.into_iter().map(nix::unistd::Gid::as_raw).collect())
            .unwrap_or_else(|_| vec![self.gid])
    }

    /// The directory a command of the user's starts in when none is asked
    /// for: its home, or `/` when the image has none there.
    pub fn start_dir(&self) -> &Path {
        let home = Path::new(&self.home);
        if home.is_dir() { home } else { Path::new("/") }
    }

    /// Give `command` the user's `HOME`, `USER`, `LOGNAME` and `SHELL`, then
    /// each well-formed `NAME=value` of `extra`.
    pub fn set_env(&self, command: &mut Command, extra: &[Vec<u8>]) {
        command
            .env("HOME", &self.home)
            .env("USER", OsStr::from_bytes(self.name.as_bytes()))
            .env("LOGNAME", OsStr::from_bytes(self.name.as_bytes()))
            .env("SHELL", "/bin/sh");
        for entry in extra {
            if let Some(eq) = entry.iter().position(|&b| b == b'=')
                && eq > 0
            {
                command.env(
                    OsStr::from_bytes(&entry[..eq]),
                    OsStr::from_bytes(&entry[eq + 1..]),
                );
            }
        }
    }
}

/// `pontoon-agent as USER COMMAND`: become `USER` and run `COMMAND` with
/// `/bin/sh -c`, keeping the caller's session, terminal, directory and
/// environment but for `HOME`, `USER`, `LOGNAME` and `SHELL`. The init runs
/// the console and boot windows through it: util-linux `su -c` starts a new
/// session, which leaves a console shell without its terminal's job control.
pub fn exec_as(name: &OsStr, command: &OsStr) -> std::process::ExitCode {
    let fail = |message: String| {
        eprintln!("pontoon-agent as: {message}");
        std::process::ExitCode::FAILURE
    };
    let user = match User::lookup(name.as_bytes()) {
        Ok(user) => user,
        Err(message) => return fail(message),
    };
    let groups = user.groups();
    // SAFETY: plain syscalls on live values; this process is single-threaded here.
    let dropped = unsafe {
        libc::setgroups(groups.len(), groups.as_ptr()) == 0
            && libc::setgid(user.gid) == 0
            && libc::setuid(user.uid) == 0
    };
    if !dropped {
        return fail(format!(
            "cannot become {:?}: {}",
            user.name,
            io::Error::last_os_error()
        ));
    }
    let error = Command::new("/bin/sh")
        .arg("-c")
        .arg(command)
        .env("HOME", &user.home)
        .env("USER", OsStr::from_bytes(user.name.as_bytes()))
        .env("LOGNAME", OsStr::from_bytes(user.name.as_bytes()))
        .env("SHELL", "/bin/sh")
        .exec();
    fail(format!("cannot run /bin/sh: {error}"))
}

pub fn exit_frame(kind: u8, value: i32, message: &str) -> Vec<u8> {
    let mut payload = vec![kind];
    payload.extend_from_slice(&value.to_be_bytes());
    payload.extend_from_slice(message.as_bytes());
    let mut frame = Vec::new();
    push_frame(&mut frame, EXIT, &payload);
    frame
}

/// The EXIT frame for a command that ended with `status`.
pub fn exit_frame_of(status: ExitStatus) -> Vec<u8> {
    match (status.code(), status.signal()) {
        (Some(code), _) => exit_frame(EXIT_CODE, code, ""),
        (None, Some(signal)) => exit_frame(EXIT_SIGNAL, signal, ""),
        (None, None) => exit_frame(EXIT_FAILED, 0, "unknown exit status"),
    }
}

fn spawn(req: &ExecRequest) -> Result<Child, String> {
    let user = User::lookup(&req.user)?;
    let groups = user.groups();
    let (uid, gid) = (user.uid, user.gid);

    let mut command = Command::new("/bin/sh");
    command
        .arg("-c")
        .arg(OsStr::from_bytes(&req.command))
        .current_dir(user.start_dir())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    user.set_env(&mut command, &req.env);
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

pub fn set_nonblocking(fd: RawFd) {
    // SAFETY: fcntl flag changes on an fd the caller owns.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
    }
}

pub fn pidfd_open(pid: u32) -> Option<OwnedFd> {
    // SAFETY: pidfd_open takes a pid and flags and returns a new fd or -1.
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
    // SAFETY: raw is a freshly created fd nothing else owns.
    (raw >= 0).then(|| unsafe { OwnedFd::from_raw_fd(raw as RawFd) })
}

pub fn kill_group(child: &Child) {
    // SAFETY: the child called setsid, so its pid is its process group's id.
    unsafe { libc::killpg(child.id() as libc::pid_t, libc::SIGKILL) };
}

/// Run `req`, streaming its output to the port, and end with its EXIT frame.
pub fn run(port: &Port, req: &ExecRequest) -> Result<(), Hangup> {
    match spawn(req) {
        Ok(child) => report(
            port,
            child,
            Duration::from_millis(u64::from(req.timeout_ms)),
        ),
        Err(message) => port.write_all(
            &exit_frame(EXIT_FAILED, 0, &message),
            Instant::now() + FLUSH_TIMEOUT,
        ),
    }
}

/// Stream the output of `child`, which leads its own process group, to the
/// port, killing the group once `timeout` has passed, and end with its EXIT frame.
fn report(port: &Port, mut child: Child, timeout: Duration) -> Result<(), Hangup> {
    let mut streams: [Option<OwnedFd>; 2] = [
        child.stdout.take().map(OwnedFd::from),
        child.stderr.take().map(OwnedFd::from),
    ];
    for stream in streams.iter().flatten() {
        set_nonblocking(stream.as_raw_fd());
    }
    let pidfd = pidfd_open(child.id());

    let deadline = Instant::now() + timeout;
    // When the pipes are closed whatever they still hold.
    let mut cutoff = deadline;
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
            cutoff = now + DRAIN_AFTER_EXIT;
        }
        if quiet_until.is_some_and(|until| now >= until) || (status.is_some() && now >= cutoff) {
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

        let mut wake = cutoff;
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
            let now = Instant::now();
            quiet_until = Some(now + QUIET_AFTER_EXIT);
            cutoff = cutoff.max(now + DRAIN_AFTER_EXIT);
        }
    }

    let frame = match (timed_out, status) {
        (true, _) => exit_frame(EXIT_TIMEOUT, 0, ""),
        (false, Some(exited)) => exit_frame_of(exited),
        (false, None) => {
            kill_group(&child);
            let _ = child.wait();
            exit_frame(EXIT_FAILED, 0, "lost track of the command")
        }
    };
    pending.extend_from_slice(&frame);
    port.write_all(&pending, Instant::now() + FLUSH_TIMEOUT)
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;
    use std::os::unix::net::UnixStream;
    use std::thread;

    use super::*;
    use crate::proto::{MAX_REPLY, REPLY_KINDS, take_frame_of};

    #[test]
    fn what_a_command_wrote_before_its_timeout_still_reaches_the_host() {
        let (agent_end, mut host_end) = UnixStream::pair().unwrap();
        agent_end.set_nonblocking(true).unwrap();
        let port = Port::without_signals(OwnedFd::from(agent_end)).unwrap();
        // The host takes nothing at first, so stdout fills until the agent
        // stops reading the pipes, and the marker stays in the stderr pipe.
        let child = Command::new("/bin/sh")
            .arg("-c")
            .arg("head -c 2000000 /dev/zero & sleep 0.3; echo marker >&2; sleep 30")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .spawn()
            .unwrap();
        let timeout = Duration::from_millis(1500);
        let host = thread::spawn(move || {
            // Only once the command has been killed does the host read.
            thread::sleep(timeout + Duration::from_millis(100));
            let mut received = Vec::new();
            host_end.read_to_end(&mut received).unwrap();
            received
        });

        report(&port, child, timeout).unwrap();
        drop(port);

        let mut received = host.join().unwrap();
        let mut stderr = Vec::new();
        let mut exit = None;
        while let Some(frame) = take_frame_of(&mut received, REPLY_KINDS, MAX_REPLY) {
            match frame.unwrap() {
                (STDERR, payload) => stderr.extend(payload),
                (EXIT, payload) => exit = Some(payload[0]),
                _ => {}
            }
        }
        assert_eq!(String::from_utf8_lossy(&stderr), "marker\n");
        assert_eq!(exit, Some(EXIT_TIMEOUT));
    }
}
