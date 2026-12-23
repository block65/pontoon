//! `pontoon console` against a fake console.sock: bytes both ways, Ctrl-], the
//! filter, piped input, and the terminal put back however the session ends.

use std::fs;
use std::io::{Read as _, Write as _};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::{Child, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

/// Long enough for any step here; a session that needs more has hung.
const DEADLINE: Duration = Duration::from_secs(10);

/// A project `demo` with one VM `vm`, its runtime directory under a private `XDG_RUNTIME_DIR`.
struct Fixture {
    dir: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::Builder::new()
            .prefix("con-")
            .tempdir_in("/tmp")
            .unwrap();
        fs::write(
            dir.path().join("pontoon.yml"),
            "networks:\n  net: {subnet: 10.10.0.0/24}\nservices:\n  vm:\n    layers: [base]\n    networks: {net: {ipv4_address: 10.10.0.10}}\n",
        )
        .unwrap();
        fs::create_dir_all(dir.path().join("run/pontoon/demo/vm")).unwrap();
        Self { dir }
    }

    fn console_sock(&self) -> PathBuf {
        self.dir.path().join("run/pontoon/demo/vm/console.sock")
    }

    fn listen(&self) -> UnixListener {
        UnixListener::bind(self.console_sock()).unwrap()
    }

    fn pontoon(&self, stdin: Stdio) -> Child {
        Command::new(env!("CARGO_BIN_EXE_pontoon"))
            .args(["-p", "demo", "console", "vm"])
            .current_dir(self.dir.path())
            .env_remove("PONTOON_PROJECT_NAME")
            .env("XDG_RUNTIME_DIR", self.dir.path().join("run"))
            .env("XDG_STATE_HOME", self.dir.path().join("state"))
            .env("XDG_CONFIG_HOME", self.dir.path().join("config"))
            .stdin(stdin)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    }
}

fn accept(listener: &UnixListener) -> UnixStream {
    listener.set_nonblocking(true).unwrap();
    let start = Instant::now();
    loop {
        match listener.accept() {
            Ok((conn, _)) => {
                conn.set_nonblocking(false).unwrap();
                conn.set_read_timeout(Some(DEADLINE)).unwrap();
                return conn;
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(start.elapsed() < DEADLINE, "pontoon never connected");
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("accept: {error}"),
        }
    }
}

/// Read from the guest side until `expected` has arrived, failing on anything else.
fn expect_from_pontoon(conn: &mut UnixStream, expected: &[u8]) {
    let mut got = vec![0; expected.len()];
    conn.read_exact(&mut got).unwrap();
    assert_eq!(
        got,
        expected,
        "guest received {:?}",
        String::from_utf8_lossy(&got)
    );
}

/// The rest of the guest side's stream once pontoon has let go of it.
fn rest_until_closed(conn: &mut UnixStream) -> Vec<u8> {
    let mut rest = Vec::new();
    conn.read_to_end(&mut rest).unwrap();
    rest
}

/// pontoon's stdout, chunk by chunk, read on a thread so a hung pontoon fails the test rather than hanging it.
struct Output(mpsc::Receiver<Vec<u8>>, Vec<u8>);

impl Output {
    fn of(stdout: ChildStdout) -> Self {
        let (send, receive) = mpsc::channel();
        thread::spawn(move || {
            let mut stdout = stdout;
            let mut buf = [0; 4096];
            while let Ok(read @ 1..) = stdout.read(&mut buf) {
                if send.send(buf[..read].to_vec()).is_err() {
                    break;
                }
            }
        });
        Self(receive, Vec::new())
    }

    /// Wait until pontoon has written `expected` in all, and return it.
    fn wait_for(&mut self, expected: &[u8]) -> Vec<u8> {
        let start = Instant::now();
        while self.1.len() < expected.len() {
            let left = DEADLINE.saturating_sub(start.elapsed());
            match self.0.recv_timeout(left) {
                Ok(chunk) => self.1.extend(chunk),
                Err(_) => break,
            }
        }
        assert_eq!(
            self.1,
            expected,
            "stdout {:?}",
            String::from_utf8_lossy(&self.1)
        );
        std::mem::take(&mut self.1)
    }

    /// Everything else pontoon writes before it exits.
    fn rest(mut self) -> Vec<u8> {
        while let Ok(chunk) = self.0.recv_timeout(DEADLINE) {
            self.1.extend(chunk);
        }
        self.1
    }
}

fn wait(child: &mut Child) -> ExitStatus {
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        if start.elapsed() > DEADLINE {
            child.kill().unwrap();
            panic!("pontoon console did not exit");
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn stderr(child: &mut Child) -> String {
    let mut text = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut text)
        .unwrap();
    text
}

#[test]
fn piped_input_reaches_the_guest_as_it_is_and_filtered_output_comes_back() {
    let fixture = Fixture::new();
    let listener = fixture.listen();
    let mut child = fixture.pontoon(Stdio::piped());
    let mut stdin = child.stdin.take().unwrap();
    let mut output = Output::of(child.stdout.take().unwrap());
    let mut guest = accept(&listener);

    // No terminal: nothing is sent on connecting, and input goes as it is.
    stdin.write_all(b"echo hi\r\x00\xff\x1b[A").unwrap();
    expect_from_pontoon(&mut guest, b"echo hi\r\x00\xff\x1b[A");

    // A title string is dropped, split across writes; CSI, colour and a cursor query pass.
    guest.write_all(b"hi\x1b]0;pwn").unwrap();
    guest.flush().unwrap();
    thread::sleep(Duration::from_millis(50));
    guest
        .write_all(b"ed\x07\r\n\x1b[1;31mred\x1b[0m\x1b[6n# ")
        .unwrap();
    output.wait_for(b"hi\r\n\x1b[1;31mred\x1b[0m\x1b[6n# ");

    // Only a terminal's Ctrl-] detaches: in piped input the byte is the guest's.
    stdin.write_all(b"ls\x1dreboot\n").unwrap();
    expect_from_pontoon(&mut guest, b"ls\x1dreboot\n");
    drop(stdin);
    assert_eq!(rest_until_closed(&mut guest), b"");
    let status = wait(&mut child);
    let messages = stderr(&mut child);
    assert!(status.success(), "{status} {messages}");
    assert!(messages.contains("detached"), "{messages}");
    assert_eq!(output.rest(), b"");
}

#[test]
fn ended_input_waits_for_the_guest_to_go_quiet() {
    let fixture = Fixture::new();
    let listener = fixture.listen();
    let mut child = fixture.pontoon(Stdio::piped());
    let mut output = Output::of(child.stdout.take().unwrap());
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(b"uname\n").unwrap();
    drop(stdin);
    let mut guest = accept(&listener);
    expect_from_pontoon(&mut guest, b"uname\n");

    // Output slower than one read after the input ended still arrives.
    thread::sleep(Duration::from_millis(300));
    guest.write_all(b"Linux\r\n").unwrap();
    assert_eq!(output.wait_for(b"Linux\r\n"), b"Linux\r\n");
    assert_eq!(rest_until_closed(&mut guest), b"");
    let status = wait(&mut child);
    assert!(status.success(), "{status}");
    assert_eq!(output.rest(), b"");
}

#[test]
fn the_vm_closing_its_console_ends_the_session() {
    let fixture = Fixture::new();
    let listener = fixture.listen();
    let mut child = fixture.pontoon(Stdio::piped());
    let _stdin = child.stdin.take();
    let output = Output::of(child.stdout.take().unwrap());
    let mut guest = accept(&listener);
    guest.write_all(b"reboot: Power down\r\n").unwrap();
    drop(guest);
    let status = wait(&mut child);
    assert!(status.success(), "{status}");
    assert_eq!(output.rest(), b"reboot: Power down\r\n");
    assert!(stderr(&mut child).contains("closed its console"));
}

#[test]
fn a_vm_that_is_not_running_is_refused() {
    let fixture = Fixture::new();
    let mut child = fixture.pontoon(Stdio::null());
    assert_eq!(wait(&mut child).code(), Some(1));
    assert_eq!(stderr(&mut child), "error: VM 'vm' is not started\n");

    // A socket left behind by a QEMU that has gone.
    drop(fixture.listen());
    assert!(fixture.console_sock().exists());
    let mut child = fixture.pontoon(Stdio::null());
    assert_eq!(wait(&mut child).code(), Some(1));
    assert_eq!(stderr(&mut child), "error: VM 'vm' is not started\n");
}

#[test]
fn an_unknown_vm_is_refused() {
    let fixture = Fixture::new();
    let output = Command::new(env!("CARGO_BIN_EXE_pontoon"))
        .args(["-p", "demo", "console", "nope"])
        .current_dir(fixture.dir.path())
        .env("XDG_RUNTIME_DIR", fixture.dir.path().join("run"))
        .env("XDG_CONFIG_HOME", fixture.dir.path().join("config"))
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "error: unknown VM 'nope'\n"
    );
}

/// A pseudo-terminal: the master end the test types on, and the slave end pontoon reads as its stdin.
struct Pty {
    master: OwnedFd,
    slave: OwnedFd,
}

impl Pty {
    fn open() -> Self {
        let (mut master, mut slave) = (0, 0);
        // SAFETY: both pointers are valid; null name, termios and winsize are allowed.
        let opened = unsafe {
            libc::openpty(
                &raw mut master,
                &raw mut slave,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        assert_eq!(opened, 0, "openpty: {}", std::io::Error::last_os_error());
        // SAFETY: openpty opened both and nothing else owns them.
        unsafe {
            Self {
                master: OwnedFd::from_raw_fd(master),
                slave: OwnedFd::from_raw_fd(slave),
            }
        }
    }

    fn lflag(&self) -> libc::tcflag_t {
        // SAFETY: an all-zero termios is valid for tcgetattr to fill.
        let mut termios: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: termios is valid to write to.
        assert_eq!(
            unsafe { libc::tcgetattr(self.slave.as_raw_fd(), &raw mut termios) },
            0
        );
        termios.c_lflag
    }

    fn type_in(&self, data: &[u8]) {
        // SAFETY: data is valid for data.len() bytes.
        let written =
            unsafe { libc::write(self.master.as_raw_fd(), data.as_ptr().cast(), data.len()) };
        assert_eq!(usize::try_from(written).ok(), Some(data.len()));
    }
}

const COOKED: libc::tcflag_t = libc::ICANON | libc::ECHO | libc::ISIG;

/// pontoon attached on a terminal, with the terminal shown raw once it has connected.
fn attach_on_a_terminal(fixture: &Fixture, pty: &Pty) -> (Child, UnixStream) {
    let listener = fixture.listen();
    let cooked = pty.lflag();
    assert_eq!(cooked & COOKED, COOKED, "the pty starts cooked");
    let child = fixture.pontoon(Stdio::from(pty.slave.try_clone().unwrap()));
    let guest = accept(&listener);
    // Nothing is sent on attaching, so the terminal turning raw is the sign pontoon is ready.
    let start = Instant::now();
    while pty.lflag() & COOKED != 0 {
        assert!(start.elapsed() < DEADLINE, "the terminal never went raw");
        thread::sleep(Duration::from_millis(10));
    }
    (child, guest)
}

#[test]
fn ctrl_bracket_on_a_terminal_detaches_and_restores_it() {
    let fixture = Fixture::new();
    let pty = Pty::open();
    let before = pty.lflag();
    let (mut child, mut guest) = attach_on_a_terminal(&fixture, &pty);
    // Raw, and nothing typed for the guest before this: Ctrl-C and Ctrl-D are bytes for the guest, not signals or EOF.
    pty.type_in(b"\x03\x04x");
    expect_from_pontoon(&mut guest, b"\x03\x04x");
    pty.type_in(b"\x1d");
    assert_eq!(rest_until_closed(&mut guest), b"");
    assert!(wait(&mut child).success());
    assert_eq!(pty.lflag(), before);
}

#[test]
fn signals_end_the_session_and_restore_the_terminal() {
    for signal in [libc::SIGTERM, libc::SIGHUP, libc::SIGINT] {
        let fixture = Fixture::new();
        let pty = Pty::open();
        let before = pty.lflag();
        let (mut child, mut guest) = attach_on_a_terminal(&fixture, &pty);
        let pid = libc::pid_t::try_from(child.id()).unwrap();
        // SAFETY: kill sends a signal to the child this test started.
        assert_eq!(unsafe { libc::kill(pid, signal) }, 0);
        assert_eq!(rest_until_closed(&mut guest), b"");
        let status = wait(&mut child);
        assert_eq!(status.code(), Some(128 + signal), "signal {signal}");
        assert_eq!(pty.lflag(), before, "signal {signal}");
    }
}
