//! `pontoon shell` on a pseudo-terminal against a fake terminal port: what it
//! asks the guest for, what it relays, and the status and terminal it leaves.

#[path = "support/fake_agent.rs"]
mod fake_agent;

use std::fs;
use std::io::{Read as _, Write as _};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use fake_agent::{FakeTerminal, TermScript, exit, frame, read_frame};
use pontoon::agent_proto::{
    EXIT_CODE, EXIT_FAILED, EXIT_SIGNAL, TERM_IN, TERM_OUT, TERM_RESIZE, TermRequest,
};

/// Long enough for any step here; a session that needs more has hung.
const DEADLINE: Duration = Duration::from_secs(10);

const COOKED: libc::tcflag_t = libc::ICANON | libc::ECHO | libc::ISIG;

/// A project `demo` whose VM `dev` has a `console:` and whose VM `plain` has
/// none, their runtime directories under a private `XDG_RUNTIME_DIR`.
struct Fixture {
    dir: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::Builder::new()
            .prefix("sh-")
            .tempdir_in("/tmp")
            .unwrap();
        fs::write(
            dir.path().join("pontoon.yml"),
            "networks:\n  net: {subnet: 10.10.0.0/24}\nservices:\n  dev:\n    layers: [base]\n    console: {user: dev, workdir: /srv/app}\n    networks: {net: {ipv4_address: 10.10.0.10}}\n  plain:\n    layers: [base]\n    networks: {net: {ipv4_address: 10.10.0.11}}\n",
        )
        .unwrap();
        for vm in ["dev", "plain"] {
            fs::create_dir_all(dir.path().join("run/pontoon/demo").join(vm)).unwrap();
        }
        Self { dir }
    }

    fn term_sock(&self, vm: &str) -> PathBuf {
        self.dir
            .path()
            .join(format!("run/pontoon/demo/{vm}/term0.sock"))
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_pontoon"));
        command
            .args(["-p", "demo", "shell"])
            .args(args)
            .current_dir(self.dir.path())
            .env_remove("PONTOON_PROJECT_NAME")
            .env("TERM", "tmux-256color")
            .env("XDG_RUNTIME_DIR", self.dir.path().join("run"))
            .env("XDG_STATE_HOME", self.dir.path().join("state"))
            .env("XDG_CONFIG_HOME", self.dir.path().join("config"))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    /// `pontoon shell ARGS` with `pty` as its stdin.
    fn shell(&self, pty: &Pty, args: &[&str]) -> Child {
        self.command(args)
            .stdin(Stdio::from(pty.slave.try_clone().unwrap()))
            .spawn()
            .unwrap()
    }
}

/// A pseudo-terminal: the master end the test types on, and the slave end pontoon reads as its stdin.
struct Pty {
    master: OwnedFd,
    slave: OwnedFd,
}

impl Pty {
    fn open(rows: u16, cols: u16) -> Self {
        let (mut master, mut slave) = (0, 0);
        let size = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: the descriptor pointers and size are valid; a null name and termios are allowed.
        let opened = unsafe {
            libc::openpty(
                &raw mut master,
                &raw mut slave,
                std::ptr::null_mut(),
                std::ptr::null(),
                &raw const size,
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

    fn resize(&self, rows: u16, cols: u16) {
        let size = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: size is a live winsize for TIOCSWINSZ to read.
        let set =
            unsafe { libc::ioctl(self.master.as_raw_fd(), libc::TIOCSWINSZ, &raw const size) };
        assert_eq!(set, 0);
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

    /// Wait for pontoon to have put the terminal in raw mode, which it does once the guest's terminal is open.
    fn wait_until_raw(&self) {
        let start = Instant::now();
        while self.lflag() & COOKED != 0 {
            assert!(start.elapsed() < DEADLINE, "the terminal never went raw");
            thread::sleep(Duration::from_millis(10));
        }
    }
}

/// The child's exit and what it wrote, failing a child that never exits.
fn finish(mut child: Child) -> Output {
    let start = Instant::now();
    while child.try_wait().unwrap().is_none() {
        if start.elapsed() > DEADLINE {
            child.kill().unwrap();
            panic!("pontoon shell did not exit");
        }
        thread::sleep(Duration::from_millis(10));
    }
    child.wait_with_output().unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// A terminal that prints `printed` and exits with `status` once the host has typed anything.
fn exits_after_input(printed: &'static [u8], status: i32) -> TermScript {
    Box::new(move |conn, _, _| {
        let _ = read_frame(conn);
        let mut reply = frame(TERM_OUT, printed);
        reply.extend(exit(EXIT_CODE, status, b""));
        conn.write_all(&reply).unwrap();
    })
}

#[test]
fn a_shell_is_the_console_users_in_its_workdir_sized_as_the_terminal_and_exits_with_its_status() {
    let fixture = Fixture::new();
    let terminal =
        FakeTerminal::start(&fixture.term_sock("dev"), exits_after_input(b"bye\r\n", 42));
    let pty = Pty::open(31, 97);
    let before = pty.lflag();
    assert_eq!(before & COOKED, COOKED, "the pty starts cooked");
    let child = fixture.shell(&pty, &["dev"]);
    pty.wait_until_raw();
    pty.type_in(b"x");
    let output = finish(child);
    assert_eq!(output.status.code(), Some(42), "{}", stderr(&output));
    assert_eq!(output.stdout, b"bye\r\n");
    assert_eq!(pty.lflag(), before);
    assert_eq!(
        *terminal.requests.lock().unwrap(),
        [TermRequest {
            rows: 31,
            cols: 97,
            user: b"dev".to_vec(),
            cwd: b"/srv/app".to_vec(),
            command: Vec::new(),
            env: vec![
                b"TERM=tmux-256color".to_vec(),
                b"ENV=/etc/profile.d/pontoon-prompt.sh".to_vec()
            ],
        }]
    );
}

#[test]
fn options_and_a_command_replace_the_defaults_and_a_vm_without_a_console_gets_roots() {
    let fixture = Fixture::new();
    let asked_for = |vm: &str, args: &[&str], term: &str| {
        let _ = fs::remove_file(fixture.term_sock(vm));
        let terminal = FakeTerminal::start(
            &fixture.term_sock(vm),
            Box::new(|conn, _, _| conn.write_all(&exit(EXIT_CODE, 0, b"")).unwrap()),
        );
        let pty = Pty::open(24, 80);
        let child = fixture
            .command(args)
            .env("TERM", term)
            .stdin(Stdio::from(pty.slave.try_clone().unwrap()))
            .spawn()
            .unwrap();
        let output = finish(child);
        assert!(output.status.success(), "{}", stderr(&output));
        let mut requests = terminal.requests.lock().unwrap();
        requests.pop().unwrap()
    };

    let request = asked_for(
        "dev",
        &["-u", "root", "-w", "/tmp", "dev", "--", "ls", "a b"],
        "xterm",
    );
    assert_eq!(request.user, b"root");
    assert_eq!(request.cwd, b"/tmp");
    assert_eq!(request.command, b"ls 'a b'");

    // No `console:`, and a TERM that is no plain name.
    let request = asked_for("plain", &["plain", "--", "echo $HOME"], "x;reboot");
    assert_eq!(request.user, b"root");
    assert_eq!(request.cwd, b"");
    assert_eq!(request.command, b"echo $HOME");
    assert_eq!(request.env[0], b"TERM=xterm-256color");
}

#[test]
fn every_key_reaches_the_guest_and_a_resize_follows_the_terminal() {
    let fixture = Fixture::new();
    let (seen, frames) = mpsc::channel();
    let _terminal = FakeTerminal::start(
        &fixture.term_sock("dev"),
        Box::new(move |conn, _, _| {
            let mut typed = Vec::new();
            while let Ok((kind, payload)) = read_frame(conn) {
                match kind {
                    TERM_IN => typed.extend(payload),
                    _ => seen.send((kind, payload)).unwrap(),
                }
                if typed.ends_with(b"done") {
                    seen.send((TERM_IN, std::mem::take(&mut typed))).unwrap();
                    conn.write_all(&exit(EXIT_SIGNAL, 9, b"")).unwrap();
                    return;
                }
            }
        }),
    );
    let pty = Pty::open(24, 80);
    let child = fixture.shell(&pty, &["dev"]);
    pty.wait_until_raw();

    pty.resize(40, 120);
    // The pty is not pontoon's controlling terminal, so the kernel's signal is sent by hand.
    // SAFETY: kill sends a signal to the child this test started.
    assert_eq!(
        unsafe { libc::kill(libc::pid_t::try_from(child.id()).unwrap(), libc::SIGWINCH) },
        0
    );
    assert_eq!(
        frames.recv_timeout(DEADLINE).unwrap(),
        (TERM_RESIZE, vec![0, 40, 0, 120])
    );

    // Ctrl-C, Ctrl-D and the console's detach key are bytes for the guest.
    pty.type_in(b"\x03\x04\x1dstill here, done");
    assert_eq!(
        frames.recv_timeout(DEADLINE).unwrap(),
        (TERM_IN, b"\x03\x04\x1dstill here, done".to_vec())
    );
    // The shell was killed by signal 9.
    assert_eq!(finish(child).status.code(), Some(137));
}

#[test]
fn leaving_resets_the_modes_the_guest_set_and_stays_on_the_main_screen() {
    let fixture = Fixture::new();
    let _terminal = FakeTerminal::start(
        &fixture.term_sock("dev"),
        Box::new(|conn, _, _| {
            // Mouse tracking on, the cursor hidden, and a title, which is dropped.
            let mut reply = frame(TERM_OUT, b"\x1b[?1000h\x1b[?25l\x1b]0;pwned\x07out");
            reply.extend(exit(EXIT_CODE, 0, b""));
            conn.write_all(&reply).unwrap();
        }),
    );
    let pty = Pty::open(24, 80);
    let child = fixture
        .command(&["dev"])
        .stdin(Stdio::from(pty.slave.try_clone().unwrap()))
        .stdout(Stdio::from(pty.slave.try_clone().unwrap()))
        .spawn()
        .unwrap();
    let output = finish(child);
    assert!(output.status.success(), "{}", stderr(&output));

    let mut master = fs::File::from(pty.master.try_clone().unwrap());
    let mut shown = vec![0; 4096];
    let read = master.read(&mut shown).unwrap();
    let shown = String::from_utf8_lossy(&shown[..read]).into_owned();
    assert!(
        shown.starts_with("\x1b[?1000h\x1b[?25lout\x1b[?1000l"),
        "{shown:?}"
    );
    assert!(shown.contains("\x1b[?25h"), "{shown:?}");
    assert!(!shown.contains("1049"), "{shown:?}");
    assert!(!shown.contains("pwned"), "{shown:?}");
}

#[test]
fn a_signal_ends_the_shell_and_restores_the_terminal() {
    let fixture = Fixture::new();
    let (closed, host_closed) = mpsc::channel();
    let _terminal = FakeTerminal::start(
        &fixture.term_sock("dev"),
        Box::new(move |conn, _, _| {
            // Reading fails once pontoon has closed the port.
            while read_frame(conn).is_ok() {}
            closed.send(()).unwrap();
        }),
    );
    let pty = Pty::open(24, 80);
    let before = pty.lflag();
    let child = fixture.shell(&pty, &["dev"]);
    pty.wait_until_raw();
    // SAFETY: kill sends a signal to the child this test started.
    assert_eq!(
        unsafe { libc::kill(libc::pid_t::try_from(child.id()).unwrap(), libc::SIGTERM) },
        0
    );
    assert_eq!(finish(child).status.code(), Some(128 + libc::SIGTERM));
    assert_eq!(pty.lflag(), before);
    host_closed.recv_timeout(DEADLINE).unwrap();
}

#[test]
fn a_console_user_the_image_lacks_fails_naming_the_root_shell() {
    let fixture = Fixture::new();
    let _terminal = FakeTerminal::start(
        &fixture.term_sock("dev"),
        Box::new(|conn, _, _| {
            conn.write_all(&exit(EXIT_FAILED, 0, b"unknown user \"dev\""))
                .unwrap();
        }),
    );
    let pty = Pty::open(24, 80);
    let before = pty.lflag();
    let output = finish(fixture.shell(&pty, &["dev"]));
    assert_eq!(output.status.code(), Some(255));
    assert_eq!(
        stderr(&output),
        "error: terminal in dev: unknown user \"dev\" in its image; `pontoon shell -u root dev` opens root's\n"
    );
    assert_eq!(pty.lflag(), before);
}

#[test]
fn without_a_terminal_or_a_started_vm_it_refuses() {
    let fixture = Fixture::new();
    let output = fixture
        .command(&["dev"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(255));
    assert_eq!(
        stderr(&output),
        "error: stdin is not a terminal; `pontoon exec VM COMMAND` runs a command without one\n"
    );

    let pty = Pty::open(24, 80);
    let output = finish(fixture.shell(&pty, &["plain"]));
    assert_eq!(output.status.code(), Some(255));
    assert_eq!(stderr(&output), "error: plain is not started\n");

    let output = finish(fixture.shell(&pty, &["nope"]));
    assert_eq!(output.status.code(), Some(255));
    assert_eq!(stderr(&output), "error: unknown VM 'nope'\n");

    let output = finish(fixture.shell(&pty, &["dev", "ls"]));
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("a command goes after `--`"));
    assert!(stderr(&output).starts_with("usage: pontoon shell"));
}
