//! Terminals for the host: each `pontoon.term*` port carries one at a time, a
//! pseudo-terminal running a shell as the user the host names. What the shell
//! prints goes to the host as frames, and what the host types, and its window
//! size, come back as frames (see proto.rs). The terminal ends with its shell,
//! or when the host closes the port.

use std::ffi::OsStr;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::port::{Hangup, Port, ms_until, poll_one, read_fd};
use crate::proto::{
    EXIT_FAILED, HELLO, MAX_CHUNK, MAX_NONCE, MAX_REQUEST, TERM_IN, TERM_OPEN, TERM_OUT,
    TERM_PORT_PREFIX, TERM_PORTS, TERM_REQUEST_KINDS, TERM_RESIZE, TermRequest, VERSION,
    parse_size, push_frame, take_frame_of,
};
use crate::session::{
    DRAIN_AFTER_EXIT, FLUSH_TIMEOUT, PENDING_LIMIT, QUIET_AFTER_EXIT, User, exit_frame,
    exit_frame_of, kill_group, pidfd_open,
};

/// What a terminal runs when the host names no command: the user's login shell.
const LOGIN_SHELL: &[u8] = b"exec sh -l";
/// The port is only read while less than this, typed by the host, waits for
/// the shell to read it, which bounds the agent's memory whatever is pasted.
const INPUT_LIMIT: usize = 64 * 1024;
/// How long the shell's process group has to end on the hangup it gets when
/// the host has gone, before it is killed.
const HANGUP_GRACE: Duration = Duration::from_secs(2);
/// How long to wait before opening a port again after it failed.
const REOPEN_AFTER: Duration = Duration::from_secs(1);

/// Serve a terminal on each terminal port the VM has, in the background.
pub fn spawn() {
    for index in 0..TERM_PORTS {
        let Some(path) = Port::find(&format!("{TERM_PORT_PREFIX}{index}")) else {
            continue;
        };
        // The port is opened by the thread that serves it: its signal goes to its opener.
        let serve_port = move || {
            loop {
                if let Ok(port) = Port::open(&path) {
                    let _ = serve(&port);
                }
                thread::sleep(REOPEN_AFTER);
            }
        };
        // A VM whose thread cannot start has one terminal fewer; the agent,
        // which a panic would abort, goes on.
        let _ = thread::Builder::new().spawn(serve_port);
    }
}

/// Where one host's connection to a terminal port has got to.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// Nothing is taken but a greeting.
    Idle,
    /// The host has said HELLO and may open a terminal.
    Greeted,
    /// The host's terminal has ended, and what it still types is dropped.
    Ended,
}

fn serve(port: &Port) -> io::Result<()> {
    let mut inbuf: Vec<u8> = Vec::new();
    let mut chunk = vec![0u8; MAX_CHUNK];
    let mut stage = Stage::Idle;
    loop {
        if port.wait_for_host()? {
            // What the port holds now is the new host's: it may have greeted
            // before this thread woke, so nothing queued is dropped here.
            inbuf.clear();
            stage = Stage::Idle;
        }
        let revents = poll_one(port.raw(), libc::POLLIN, -1)?;
        if revents & (libc::POLLHUP | libc::POLLERR) != 0 {
            // Whatever is still queued was sent by a host that has gone.
            discard_queued(port);
            inbuf.clear();
            stage = Stage::Idle;
            continue;
        }
        if revents & libc::POLLIN == 0 {
            continue;
        }
        match read_fd(port.raw(), &mut chunk)? {
            Some(0) => {
                inbuf.clear();
                stage = Stage::Idle;
                continue;
            }
            Some(n) => inbuf.extend_from_slice(&chunk[..n]),
            None => continue,
        }
        while let Some(frame) = take_frame_of(&mut inbuf, TERM_REQUEST_KINDS, MAX_REQUEST) {
            stage = match (frame, stage) {
                // A greeting starts a host over, whatever the one before it left.
                (Ok((HELLO, nonce)), _) if nonce.len() <= MAX_NONCE => {
                    let mut reply = Vec::new();
                    push_frame(&mut reply, HELLO, &[VERSION, &nonce].concat());
                    match port.write_all(&reply, Instant::now() + crate::HELLO_TIMEOUT) {
                        Ok(()) => Stage::Greeted,
                        Err(Hangup) => Stage::Idle,
                    }
                }
                (Ok((TERM_OPEN, payload)), Stage::Greeted) => {
                    // A host that has gone is found by the next wait or poll.
                    let _ = run(port, &payload, &mut inbuf);
                    Stage::Ended
                }
                (Ok((TERM_IN | TERM_RESIZE, _)), Stage::Ended) => Stage::Ended,
                _ => Stage::Idle,
            };
            if stage == Stage::Idle {
                inbuf.clear();
            }
        }
    }
}

/// Read and drop what the port holds.
fn discard_queued(port: &Port) {
    let mut chunk = [0u8; 4096];
    while let Ok(Some(1..)) = read_fd(port.raw(), &mut chunk) {}
}

/// A pseudo-terminal: the master the agent relays, and the slave a shell runs on.
#[derive(Debug)]
struct Pty {
    master: OwnedFd,
    slave: OwnedFd,
}

fn checked(rc: libc::c_int) -> io::Result<libc::c_int> {
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc)
    }
}

fn set_size(pty: RawFd, rows: u16, cols: u16) -> io::Result<()> {
    let size = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: size is a live winsize for TIOCSWINSZ to read.
    checked(unsafe { libc::ioctl(pty, libc::TIOCSWINSZ, &raw const size) }).map(drop)
}

/// A new pseudo-terminal of `rows` by `cols`, its master non-blocking.
fn open_pty(rows: u16, cols: u16) -> io::Result<Pty> {
    let flags = libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC;
    // SAFETY: posix_openpt takes flags and returns a new fd or -1.
    let master = checked(unsafe { libc::posix_openpt(flags | libc::O_NONBLOCK) })?;
    // SAFETY: master is a freshly opened fd nothing else owns.
    let master = unsafe { OwnedFd::from_raw_fd(master) };
    let mut name = [0 as libc::c_char; 64];
    // SAFETY: master is a live PTY master, and name is writable for name.len() bytes.
    unsafe {
        checked(libc::grantpt(master.as_raw_fd()))?;
        checked(libc::unlockpt(master.as_raw_fd()))?;
        // ptsname_r returns its error instead of setting errno.
        let rc = libc::ptsname_r(master.as_raw_fd(), name.as_mut_ptr(), name.len());
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
    }
    // SAFETY: ptsname_r wrote a NUL-terminated path into name, which open reads.
    let slave = checked(unsafe { libc::open(name.as_ptr(), flags) })?;
    // SAFETY: slave is a freshly opened fd nothing else owns.
    let slave = unsafe { OwnedFd::from_raw_fd(slave) };
    set_size(master.as_raw_fd(), rows, cols)?;
    // The host's terminal sends UTF-8, so the line editor erases a whole
    // character at a time. A terminal without the flag still works.
    // SAFETY: an all-zero termios is valid for tcgetattr to fill, and tcsetattr reads it.
    unsafe {
        let mut termios: libc::termios = std::mem::zeroed();
        if libc::tcgetattr(slave.as_raw_fd(), &raw mut termios) == 0 {
            termios.c_iflag |= libc::IUTF8;
            libc::tcsetattr(slave.as_raw_fd(), libc::TCSANOW, &raw const termios);
        }
    }
    Ok(Pty { master, slave })
}

/// `/bin/sh -c line` on `slave`, in a session of its own with `slave` as its
/// controlling terminal: closing the master then hangs the session up, and its
/// shell has job control.
fn shell_on(slave: &OwnedFd, line: &[u8]) -> io::Result<Command> {
    let mut command = Command::new("/bin/sh");
    command
        .arg("-c")
        .arg(OsStr::from_bytes(line))
        .stdin(Stdio::from(slave.try_clone()?))
        .stdout(Stdio::from(slave.try_clone()?))
        .stderr(Stdio::from(slave.try_clone()?));
    // SAFETY: the closure makes only async-signal-safe syscalls. It runs once
    // the child's stdin is the slave.
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() < 0 || libc::ioctl(libc::STDIN_FILENO, libc::TIOCSCTTY, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(command)
}

fn spawn_shell(req: &TermRequest, slave: &OwnedFd) -> Result<Child, String> {
    let user = User::lookup(&req.user)?;
    let groups = user.groups();
    let (uid, gid) = (user.uid, user.gid);
    let cwd = if req.cwd.is_empty() {
        user.start_dir()
    } else {
        Path::new(OsStr::from_bytes(&req.cwd))
    };
    if !cwd.is_dir() {
        return Err(format!("no directory {}", cwd.display()));
    }
    // The terminal is its user's, as a login's is, so `tty`-checking tools
    // and tmux can open it; the group stays the one devpts gave it.
    // SAFETY: fchown on a live fd; a gid of -1 leaves the group as it is.
    checked(unsafe { libc::fchown(slave.as_raw_fd(), uid, libc::gid_t::MAX) })
        .map_err(|err| format!("cannot give the terminal to {:?}: {err}", user.name))?;
    let line = if req.command.is_empty() {
        LOGIN_SHELL
    } else {
        &req.command
    };
    let mut command =
        shell_on(slave, line).map_err(|err| format!("cannot set up the terminal: {err}"))?;
    command.current_dir(cwd);
    user.set_env(&mut command, &req.env);
    // SAFETY: the closure makes only async-signal-safe syscalls on memory captured before fork.
    unsafe {
        command.pre_exec(move || {
            if libc::setgroups(groups.len(), groups.as_ptr()) != 0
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
        .map_err(|err| format!("cannot start a shell as {:?}: {err}", user.name))
}

/// Open the terminal a TERM_OPEN `payload` asks for and relay it until it
/// ends, taking the host's frames from `inbuf` and the port. A terminal that
/// cannot start is reported in an EXIT frame.
fn run(port: &Port, payload: &[u8], inbuf: &mut Vec<u8>) -> Result<(), Hangup> {
    let started = TermRequest::parse(payload)
        .ok_or_else(|| "malformed terminal request".to_owned())
        .and_then(|req| {
            let pty = open_pty(req.rows, req.cols)
                .map_err(|err| format!("cannot open a terminal: {err}"))?;
            // The slave closes here: only the shell and what it starts hold it.
            Ok((spawn_shell(&req, &pty.slave)?, pty.master))
        });
    match started {
        Ok((child, master)) => Relay::new(port, child, master, inbuf).run(),
        Err(message) => port.write_all(
            &exit_frame(EXIT_FAILED, 0, &message),
            Instant::now() + FLUSH_TIMEOUT,
        ),
    }
}

/// One terminal being relayed between its PTY and the host.
struct Relay<'a> {
    port: &'a Port,
    /// The PTY, until nothing more is read from it.
    master: Option<OwnedFd>,
    /// The shell, which leads its own session and process group.
    child: Child,
    pidfd: Option<OwnedFd>,
    status: Option<ExitStatus>,
    /// What the host sent, not yet split into frames.
    inbuf: &'a mut Vec<u8>,
    /// What the host typed, not yet written to the PTY.
    input: Vec<u8>,
    /// Frames the host has not taken yet.
    pending: Vec<u8>,
    chunk: Vec<u8>,
    /// Once the shell has exited: when the PTY, silent since, is closed on
    /// whatever the shell left running.
    quiet_until: Option<Instant>,
    /// Once the shell has exited: when the PTY is closed whatever it still holds.
    cutoff: Option<Instant>,
}

const PORT: usize = 0;
const MASTER: usize = 1;
const PIDFD: usize = 2;

impl<'a> Relay<'a> {
    fn new(port: &'a Port, child: Child, master: OwnedFd, inbuf: &'a mut Vec<u8>) -> Self {
        Self {
            port,
            master: Some(master),
            pidfd: pidfd_open(child.id()),
            child,
            status: None,
            inbuf,
            input: Vec::new(),
            pending: Vec::with_capacity(PENDING_LIMIT + MAX_CHUNK + 16),
            chunk: vec![0u8; MAX_CHUNK],
            quiet_until: None,
            cutoff: None,
        }
    }

    /// Relay until the shell has exited and its output is sent, ending with
    /// its EXIT frame, or until the host has gone, which ends the shell.
    fn run(mut self) -> Result<(), Hangup> {
        let relayed = self.relay();
        if relayed.is_err() {
            self.end_shell();
            return relayed;
        }
        let frame = match self.status {
            Some(status) => exit_frame_of(status),
            None => {
                self.end_shell();
                exit_frame(EXIT_FAILED, 0, "lost track of the shell")
            }
        };
        self.pending.extend_from_slice(&frame);
        self.port
            .write_all(&self.pending, Instant::now() + FLUSH_TIMEOUT)
    }

    fn relay(&mut self) -> Result<(), Hangup> {
        // What the host sent behind its request.
        self.take_frames()?;
        loop {
            let now = Instant::now();
            if self.pending.len() >= PENDING_LIMIT && self.quiet_until.is_some() {
                // Waiting on the host, not on the PTY: its silence does not count.
                self.quiet_until = Some(now + QUIET_AFTER_EXIT);
            }
            let closing = [self.quiet_until, self.cutoff].into_iter().flatten().min();
            if closing.is_some_and(|at| now >= at) {
                self.master = None;
            }
            if self.status.is_some() && self.master.is_none() {
                return Ok(());
            }
            let Some(ready) = self.poll(closing) else {
                return Ok(());
            };
            if ready[PORT] & (libc::POLLHUP | libc::POLLERR) != 0 {
                return Err(Hangup);
            }
            if ready[PORT] & libc::POLLOUT != 0 {
                let written = self.port.write_some(&self.pending)?;
                self.pending.drain(..written);
            }
            if ready[PORT] & libc::POLLIN != 0 {
                match read_fd(self.port.raw(), &mut self.chunk) {
                    Ok(Some(0)) | Err(_) => return Err(Hangup),
                    Ok(Some(n)) => self.inbuf.extend_from_slice(&self.chunk[..n]),
                    Ok(None) => {}
                }
                self.take_frames()?;
            }
            if ready[MASTER] != 0 {
                self.relay_pty(ready[MASTER]);
            }
            if self.status.is_none()
                && (ready[PIDFD] != 0 || self.pidfd.is_none())
                && let Ok(Some(exited)) = self.child.try_wait()
            {
                self.status = Some(exited);
                // The shell reads no more.
                self.input.clear();
                let now = Instant::now();
                self.quiet_until = Some(now + QUIET_AFTER_EXIT);
                self.cutoff = Some(now + DRAIN_AFTER_EXIT);
            }
        }
    }

    /// Wait for the port, the PTY or the shell, no later than `closing`, and
    /// give what each is ready for; `None` when the wait itself failed.
    fn poll(&self, closing: Option<Instant>) -> Option<[libc::c_short; 3]> {
        let mut fds = [libc::pollfd {
            fd: -1,
            events: 0,
            revents: 0,
        }; 3];
        // The port is always watched, for the host going.
        fds[PORT].fd = self.port.raw();
        if self.input.len() < INPUT_LIMIT {
            fds[PORT].events |= libc::POLLIN;
        }
        if !self.pending.is_empty() {
            fds[PORT].events |= libc::POLLOUT;
        }
        if let Some(master) = &self.master {
            let mut events = 0;
            if self.pending.len() < PENDING_LIMIT {
                events |= libc::POLLIN;
            }
            if !self.input.is_empty() {
                events |= libc::POLLOUT;
            }
            // Watched only for what it can do now: a PTY whose shell has gone
            // polls as hung up until it is read.
            if events != 0 {
                fds[MASTER].fd = master.as_raw_fd();
                fds[MASTER].events = events;
            }
        }
        if let (Some(pidfd), None) = (&self.pidfd, self.status) {
            fds[PIDFD].fd = pidfd.as_raw_fd();
            fds[PIDFD].events = libc::POLLIN;
        }
        let mut timeout = closing.map_or(-1, ms_until);
        if self.pidfd.is_none() && self.status.is_none() {
            // No pidfd to wake on: the shell's exit is looked for instead.
            timeout = if timeout < 0 { 50 } else { timeout.min(50) };
        }
        // SAFETY: fds is a valid array of pollfd of the given length.
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout) };
        if ready < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return None;
        }
        Some(if ready < 0 {
            [0; 3]
        } else {
            [fds[PORT].revents, fds[MASTER].revents, fds[PIDFD].revents]
        })
    }

    /// Act on each whole frame the host has sent. A greeting is left where it
    /// is: it is another host's, the one this terminal was for having gone
    /// unseen, and whoever serves the port answers it.
    fn take_frames(&mut self) -> Result<(), Hangup> {
        loop {
            if self.inbuf.first() == Some(&HELLO) {
                return Err(Hangup);
            }
            match take_frame_of(self.inbuf, TERM_REQUEST_KINDS, MAX_CHUNK) {
                None => return Ok(()),
                Some(Ok((TERM_IN, typed))) => {
                    if self.status.is_none() {
                        self.input.extend_from_slice(&typed);
                    }
                }
                Some(Ok((TERM_RESIZE, size))) => {
                    if let (Some(master), Some((rows, cols))) = (&self.master, parse_size(&size)) {
                        let _ = set_size(master.as_raw_fd(), rows, cols);
                    }
                }
                Some(_) => {
                    self.inbuf.clear();
                    return Err(Hangup);
                }
            }
        }
    }

    /// Write what the PTY takes of the host's input, and frame what it printed.
    fn relay_pty(&mut self, revents: libc::c_short) {
        let Some(master) = &self.master else {
            return;
        };
        let fd = master.as_raw_fd();
        if revents & libc::POLLOUT != 0 && !self.input.is_empty() {
            // SAFETY: input is valid for reads of input.len() bytes.
            let written = unsafe { libc::write(fd, self.input.as_ptr().cast(), self.input.len()) };
            match usize::try_from(written) {
                Ok(written) => drop(self.input.drain(..written)),
                Err(_) => {
                    let kind = io::Error::last_os_error().kind();
                    if !matches!(kind, io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) {
                        // Nothing holds the terminal open to read it.
                        self.input.clear();
                    }
                }
            }
        }
        if revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) == 0 {
            return;
        }
        match read_fd(fd, &mut self.chunk) {
            // A PTY nothing holds open any more reads as an error.
            Ok(Some(0)) | Err(_) => self.master = None,
            Ok(Some(n)) => {
                push_frame(&mut self.pending, TERM_OUT, &self.chunk[..n]);
                if self.status.is_some() {
                    self.quiet_until = Some(Instant::now() + QUIET_AFTER_EXIT);
                }
            }
            Ok(None) => {}
        }
    }

    /// Close the PTY, which hangs up the shell's session, give its process
    /// group [`HANGUP_GRACE`] to end, and kill what is left of it.
    fn end_shell(&mut self) {
        self.master = None;
        if self.status.is_some() {
            return;
        }
        let deadline = Instant::now() + HANGUP_GRACE;
        while Instant::now() < deadline {
            // The shell is not reaped here: its process group's id stays its
            // own until it is, so the kill below reaches no other group.
            let exited = match &self.pidfd {
                Some(pidfd) => {
                    poll_one(pidfd.as_raw_fd(), libc::POLLIN, ms_until(deadline)).unwrap_or(0) != 0
                }
                None => {
                    thread::sleep(Duration::from_millis(50));
                    false
                }
            };
            if exited {
                break;
            }
        }
        kill_group(&self.child);
        self.status = self.child.wait().ok();
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::os::unix::net::UnixStream;

    use super::*;
    use crate::proto::{EXIT, EXIT_CODE, MAX_REPLY, TERM_REPLY_KINDS, encode_size};

    /// The host's end of a terminal running `line`, relayed on a thread as the agent does.
    struct Terminal {
        host: UnixStream,
        received: Vec<u8>,
        /// What the terminal has printed so far.
        printed: Vec<u8>,
        exit: Option<Vec<u8>>,
        shell: libc::pid_t,
        relay: thread::JoinHandle<Result<(), Hangup>>,
    }

    impl Terminal {
        fn open(line: &str, rows: u16, cols: u16) -> Self {
            let (agent_end, host) = UnixStream::pair().unwrap();
            agent_end.set_nonblocking(true).unwrap();
            host.set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let pty = open_pty(rows, cols).unwrap();
            let child = shell_on(&pty.slave, line.as_bytes())
                .unwrap()
                .spawn()
                .unwrap();
            let shell = child.id() as libc::pid_t;
            let master = pty.master;
            drop(pty.slave);
            let relay = thread::spawn(move || {
                let port = Port::without_signals(OwnedFd::from(agent_end)).unwrap();
                let mut inbuf = Vec::new();
                Relay::new(&port, child, master, &mut inbuf).run()
            });
            Self {
                host,
                received: Vec::new(),
                printed: Vec::new(),
                exit: None,
                shell,
                relay,
            }
        }

        fn send(&mut self, kind: u8, payload: &[u8]) {
            let mut frame = Vec::new();
            push_frame(&mut frame, kind, payload);
            self.host.write_all(&frame).unwrap();
        }

        /// Read until the terminal has printed `expected` or ended.
        fn wait_for(&mut self, expected: &str) {
            let mut chunk = [0u8; 4096];
            while !String::from_utf8_lossy(&self.printed).contains(expected) {
                assert!(
                    self.exit.is_none(),
                    "ended without {expected:?}: {:?}",
                    String::from_utf8_lossy(&self.printed)
                );
                let read = self.host.read(&mut chunk).unwrap();
                assert!(read > 0, "the agent closed the port");
                self.received.extend_from_slice(&chunk[..read]);
                while let Some(frame) =
                    take_frame_of(&mut self.received, TERM_REPLY_KINDS, MAX_REPLY)
                {
                    match frame.unwrap() {
                        (EXIT, payload) => self.exit = Some(payload),
                        (_, payload) => self.printed.extend(payload),
                    }
                }
            }
        }

        /// Read until the EXIT frame, and return it.
        fn wait_for_exit(mut self) -> Vec<u8> {
            let mut rest = Vec::new();
            self.host.read_to_end(&mut rest).unwrap();
            self.received.extend(rest);
            while let Some(frame) = take_frame_of(&mut self.received, TERM_REPLY_KINDS, MAX_REPLY) {
                if let (EXIT, payload) = frame.unwrap() {
                    self.exit = Some(payload);
                }
            }
            assert!(self.relay.join().unwrap().is_ok());
            self.exit.expect("no EXIT frame")
        }
    }

    #[test]
    fn what_the_host_types_runs_in_a_shell_sized_as_asked_and_its_status_comes_back() {
        let mut terminal = Terminal::open("exec sh", 24, 80);
        // The arithmetic tells the command's output from the echo of what was typed.
        terminal.send(TERM_IN, b"echo typed-$((6 * 7)); stty size\n");
        terminal.wait_for("typed-42");
        terminal.wait_for("24 80");

        terminal.send(TERM_RESIZE, &encode_size(33, 111));
        terminal.send(TERM_IN, b"stty size\n");
        terminal.wait_for("33 111");

        terminal.send(TERM_IN, b"exit 7\n");
        let mut expected = vec![EXIT_CODE];
        expected.extend_from_slice(&7_i32.to_be_bytes());
        assert_eq!(terminal.wait_for_exit(), expected);
    }

    #[test]
    fn the_host_closing_the_port_ends_a_shell_that_ignores_the_hangup() {
        let mut terminal = Terminal::open("trap '' HUP; echo ready; sleep 600", 24, 80);
        terminal.wait_for("ready");
        let Terminal {
            host, shell, relay, ..
        } = terminal;
        drop(host);
        assert!(relay.join().unwrap().is_err());
        // The relay reaps the shell alone. The sleep it left is killed with
        // it, and the group lasts until whatever adopted the sleep reaps it.
        let deadline = Instant::now() + Duration::from_secs(10);
        // SAFETY: signal 0 only asks whether the group exists.
        while unsafe { libc::killpg(shell, 0) } == 0 {
            assert!(
                Instant::now() < deadline,
                "process group {shell} is still there"
            );
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::ESRCH));
    }

    #[test]
    fn a_greeting_in_a_terminal_ends_it_and_is_left_for_the_port() {
        let (agent_end, mut host) = UnixStream::pair().unwrap();
        agent_end.set_nonblocking(true).unwrap();
        let port = Port::without_signals(OwnedFd::from(agent_end)).unwrap();
        let pty = open_pty(24, 80).unwrap();
        let child = shell_on(&pty.slave, b"exec sleep 600")
            .unwrap()
            .spawn()
            .unwrap();
        let shell = child.id() as libc::pid_t;
        let mut greeting = Vec::new();
        push_frame(&mut greeting, HELLO, b"next host");
        host.write_all(&greeting).unwrap();

        let mut inbuf = Vec::new();
        let master = pty.master;
        drop(pty.slave);
        assert!(Relay::new(&port, child, master, &mut inbuf).run().is_err());
        assert_eq!(inbuf, greeting);
        // SAFETY: signal 0 only asks whether the group exists.
        assert_eq!(unsafe { libc::killpg(shell, 0) }, -1);
    }

    #[test]
    fn a_terminal_for_a_user_the_image_lacks_says_so() {
        let (agent_end, mut host) = UnixStream::pair().unwrap();
        agent_end.set_nonblocking(true).unwrap();
        let port = Port::without_signals(OwnedFd::from(agent_end)).unwrap();
        let request = TermRequest {
            rows: 24,
            cols: 80,
            user: b"no-such-user-here".to_vec(),
            ..Default::default()
        };
        run(&port, &request.encode(), &mut Vec::new()).unwrap();
        drop(port);
        let mut received = Vec::new();
        host.read_to_end(&mut received).unwrap();
        let (kind, payload) = take_frame_of(&mut received, TERM_REPLY_KINDS, MAX_REPLY)
            .unwrap()
            .unwrap();
        assert_eq!((kind, payload[0]), (EXIT, EXIT_FAILED));
        assert_eq!(
            String::from_utf8_lossy(&payload[5..]),
            "unknown user \"no-such-user-here\""
        );
    }
}
