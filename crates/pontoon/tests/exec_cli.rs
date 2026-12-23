//! `pontoon exec` and `pontoon cp` as a user runs them: arguments, exit statuses, and what reaches stdout and stderr.

#[path = "support/fake_agent.rs"]
mod fake_agent;

use std::fs;
use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;

use fake_agent::{FakeAgent, exit, frame};
use pontoon::agent_proto::{EXIT_CODE, EXIT_FAILED, STDERR, STDOUT};

/// A project `demo` with one VM `vm`, its runtime directory under a private `XDG_RUNTIME_DIR`.
struct Fixture {
    dir: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::Builder::new()
            .prefix("ex-")
            .tempdir_in("/tmp")
            .unwrap();
        fs::write(
            dir.path().join("pontoon.yml"),
            "networks:\n  net: {subnet: 10.10.0.0/24}\nservices:\n  vm:\n    layers: [base]\n    networks: {net: {ipv4_address: 10.10.0.10}}\n",
        )
        .unwrap();
        fs::create_dir_all(dir.path().join("run/pontoon/demo/vm/share")).unwrap();
        Self { dir }
    }

    fn vm_dir(&self) -> PathBuf {
        self.dir.path().join("run/pontoon/demo/vm")
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_pontoon"));
        command
            .args(["-p", "demo"])
            .args(args)
            .current_dir(self.dir.path())
            .env_remove("PONTOON_PROJECT_NAME")
            .env("XDG_RUNTIME_DIR", self.dir.path().join("run"))
            .env("XDG_STATE_HOME", self.dir.path().join("state"))
            .env("XDG_CONFIG_HOME", self.dir.path().join("config"));
        command
    }

    fn pontoon(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn exec_exits_with_the_guest_status_and_keeps_raw_stdout_and_stderr_apart() {
    let fixture = Fixture::new();
    let agent = FakeAgent::start(
        &fixture.vm_dir().join("agent.sock"),
        Box::new(|conn, _, _| {
            let mut reply = frame(STDOUT, b"bin\xff\x00\x1b[2J\r\n");
            reply.extend(frame(STDERR, b"warn\n"));
            reply.extend(frame(STDOUT, b"no newline"));
            reply.extend(exit(EXIT_CODE, 42, b""));
            conn.write_all(&reply).unwrap();
        }),
    );
    let output = fixture.pontoon(&[
        "exec",
        "-u",
        "root",
        "--timeout",
        "9",
        "vm",
        "printf",
        "%s",
        "a b",
    ]);
    assert_eq!(output.status.code(), Some(42), "{}", stderr(&output));
    assert_eq!(output.stdout, b"bin\xff\x00\x1b[2J\r\nno newline");
    assert_eq!(output.stderr, b"warn\n");
    let requests = agent.requests.lock().unwrap();
    assert_eq!(requests[0].command, b"printf %s 'a b'");
    assert_eq!(requests[0].user, b"root");
    assert_eq!(requests[0].timeout_ms, 9000);
}

#[test]
fn exec_fails_with_255_when_the_command_cannot_run() {
    let fixture = Fixture::new();
    let output = fixture.pontoon(&["exec", "vm", "true"]);
    assert_eq!(output.status.code(), Some(255));
    assert!(
        stderr(&output).contains("no agent port at"),
        "{}",
        stderr(&output)
    );

    let _agent = FakeAgent::start(
        &fixture.vm_dir().join("agent.sock"),
        Box::new(|conn, _, _| {
            conn.write_all(&exit(EXIT_FAILED, 0, b"unknown user nobody"))
                .unwrap();
        }),
    );
    let output = fixture.pontoon(&["exec", "-u", "nobody", "vm", "true"]);
    assert_eq!(output.status.code(), Some(255));
    assert_eq!(
        stderr(&output),
        "error: exec in vm: command did not start: unknown user nobody\n"
    );

    let output = fixture.pontoon(&["exec", "nope", "true"]);
    assert_eq!(output.status.code(), Some(255));
    assert!(
        stderr(&output).contains("unknown VM 'nope'"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn exec_ends_quietly_when_its_output_is_no_longer_read() {
    let fixture = Fixture::new();
    let (closed, reader_closed) = mpsc::channel::<()>();
    let _agent = FakeAgent::start(
        &fixture.vm_dir().join("agent.sock"),
        Box::new(move |conn, _, _| {
            reader_closed.recv().unwrap();
            // pontoon stops reading at its first failed write.
            let _ = conn.write_all(&frame(STDOUT, b"line\n").repeat(1000));
            let _ = conn.write_all(&exit(EXIT_CODE, 0, b""));
        }),
    );
    let mut child = fixture
        .command(&["exec", "vm", "yes"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // As `pontoon exec vm yes | head` once head has what it wants.
    drop(child.stdout.take());
    closed.send(()).unwrap();
    let output = child.wait_with_output().unwrap();
    assert_eq!(
        (output.status.code(), stderr(&output).as_str()),
        (Some(0), "")
    );
}

#[test]
fn exec_without_a_command_is_a_usage_error() {
    let output = Fixture::new().pontoon(&["exec", "vm"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("usage: pontoon exec"));
}

#[test]
fn cp_needs_exactly_one_vm_side_a_known_vm_and_a_running_vm() {
    let fixture = Fixture::new();
    for (args, message) in [
        (["cp", "a", "b"], "exactly one of SRC and DEST"),
        (["cp", "vm:/a", "vm:/b"], "exactly one of SRC and DEST"),
        (["cp", "nope:/a", "b"], "unknown VM 'nope'"),
        (["cp", "vm:/etc/hosts", "b"], "vm is not started"),
    ] {
        let output = fixture.pontoon(&args);
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert!(
            stderr(&output).contains(message),
            "{args:?}: {}",
            stderr(&output)
        );
    }
    let output = fixture.pontoon(&["cp", "only-one"]);
    assert_eq!(output.status.code(), Some(2));
}
