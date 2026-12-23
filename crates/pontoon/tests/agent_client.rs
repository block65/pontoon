//! Host side of the guest exec agent: framing, hostile replies, deadlines and the port lock.

#[path = "support/fake_agent.rs"]
mod fake_agent;

use std::io::{self, Write as _};
use std::time::{Duration, Instant};

use fake_agent::{FakeAgent, Greeting, exit, frame};
use pontoon::agent_client::{CappedOutput, OutputSink, Stream};
use pontoon::agent_proto::{EXIT_CODE, EXIT_FAILED, EXIT_SIGNAL, EXIT_TIMEOUT, STDERR, STDOUT};
use pontoon::guest::{
    ChannelLock, Command, EXEC_OUTPUT_HEAD_BYTES, EXEC_OUTPUT_TAIL_BYTES, Guest, Timeouts,
};

/// A VM runtime directory short enough for a socket path.
fn guest() -> (tempfile::TempDir, Guest) {
    let dir = tempfile::Builder::new()
        .prefix("ag-")
        .tempdir_in("/tmp")
        .unwrap();
    let guest = Guest {
        name: "vm".to_owned(),
        dir: dir.path().to_path_buf(),
    };
    (dir, guest)
}

fn quick() -> Timeouts {
    Timeouts {
        lock: Duration::from_millis(300),
        connect: Duration::from_secs(1),
        hello: Duration::from_millis(300),
        report_grace: Duration::from_millis(200),
    }
}

fn command(line: &str, timeout_s: u64) -> Command<'_> {
    Command {
        line: line.as_bytes(),
        user: b"root",
        timeout: Duration::from_secs(timeout_s),
    }
}

#[derive(Default)]
struct Recorded {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

impl OutputSink for Recorded {
    fn add(&mut self, stream: Stream, data: &[u8]) -> io::Result<()> {
        match stream {
            Stream::Stdout => self.stdout.extend_from_slice(data),
            Stream::Stderr => self.stderr.extend_from_slice(data),
        }
        Ok(())
    }
}

fn exec_error(guest: &Guest, line: &str) -> String {
    let error = guest
        .exec(&command(line, 5), &mut Recorded::default(), &quick())
        .unwrap_err();
    format!("{error:#}")
}

#[test]
fn exec_streams_each_output_apart_and_returns_the_exit_code() {
    let (_dir, guest) = guest();
    let agent = FakeAgent::start(
        &guest.agent_sock(),
        Box::new(|conn, _, _| {
            let mut reply = frame(STDOUT, b"out\n\xff");
            reply.extend(frame(STDERR, b"err\n"));
            reply.extend(exit(EXIT_CODE, 3, b""));
            conn.write_all(&reply).unwrap();
        }),
    );
    let mut out = Recorded::default();
    let cmd = Command {
        line: b"do it",
        user: b"pontoon",
        timeout: Duration::from_secs(7),
    };
    assert_eq!(guest.exec(&cmd, &mut out, &quick()).unwrap(), 3);
    assert_eq!(out.stdout, b"out\n\xff");
    assert_eq!(out.stderr, b"err\n");
    let requests = agent.requests.lock().unwrap();
    let [request] = requests.as_slice() else {
        panic!("{requests:?}")
    };
    assert_eq!(request.command, b"do it");
    assert_eq!(request.user, b"pontoon");
    assert_eq!(request.timeout_ms, 7000);
    assert!(request.env.contains(&b"PAGER=cat".to_vec()));
}

#[test]
fn greeting_is_found_after_bytes_an_earlier_connection_left_queued() {
    let (_dir, guest) = guest();
    let mut preamble = frame(STDOUT, b"from before");
    preamble.extend_from_slice(b"\x05\x00partial");
    let _agent = FakeAgent::start_with(
        &guest.agent_sock(),
        Greeting {
            preamble,
            ..Greeting::default()
        },
        Box::new(|conn, _, _| conn.write_all(&exit(EXIT_CODE, 0, b"")).unwrap()),
    );
    let mut out = Recorded::default();
    assert_eq!(
        guest.exec(&command("true", 5), &mut out, &quick()).unwrap(),
        0
    );
    assert!(out.stdout.is_empty() && out.stderr.is_empty());
}

#[test]
fn signal_maps_to_the_shell_status_and_timeout_and_failure_are_errors() {
    let (_dir, guest) = guest();
    let mut replies = vec![
        exit(EXIT_FAILED, 0, b"unknown user"),
        exit(EXIT_TIMEOUT, 0, b""),
        exit(EXIT_SIGNAL, 9, b""),
    ];
    let _agent = FakeAgent::start(
        &guest.agent_sock(),
        Box::new(move |conn, _, _| conn.write_all(&replies.pop().unwrap()).unwrap()),
    );
    let mut out = Recorded::default();
    assert_eq!(
        guest.exec(&command("x", 5), &mut out, &quick()).unwrap(),
        137
    );
    let killed = exec_error(&guest, "x");
    assert!(killed.contains("killed at its 5s timeout"), "{killed}");
    let failed = exec_error(&guest, "x");
    assert!(failed.contains("did not start: unknown user"), "{failed}");
    assert!(failed.starts_with("exec in vm"), "{failed}");
}

#[test]
fn a_failure_reason_from_the_guest_cannot_drive_the_terminal() {
    let (_dir, guest) = guest();
    let _agent = FakeAgent::start(
        &guest.agent_sock(),
        Box::new(|conn, _, _| {
            conn.write_all(&exit(EXIT_FAILED, 0, b"no\x1b]0;t\x07 \xff\rsh"))
                .unwrap();
        }),
    );
    assert_eq!(
        exec_error(&guest, "x"),
        "exec in vm: command did not start: no\\x1b]0;t\\x07 \\xff\\x0dsh"
    );
}

#[test]
fn oversized_frame_is_refused_not_buffered() {
    let (_dir, guest) = guest();
    let _agent = FakeAgent::start(
        &guest.agent_sock(),
        Box::new(|conn, _, _| {
            let mut header = vec![STDOUT];
            header.extend_from_slice(&u32::MAX.to_be_bytes());
            conn.write_all(&header).unwrap();
        }),
    );
    let error = exec_error(&guest, "x");
    assert!(error.contains("malformed frame"), "{error}");
}

#[test]
fn silent_agent_times_out_on_the_host_deadline() {
    let (_dir, guest) = guest();
    let _agent = FakeAgent::start(
        &guest.agent_sock(),
        Box::new(|_, _, stop| {
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(5));
            }
        }),
    );
    let start = Instant::now();
    let error = guest
        .exec(&command("x", 1), &mut Recorded::default(), &quick())
        .unwrap_err();
    assert!(
        format!("{error:#}").contains("agent did not report"),
        "{error:#}"
    );
    assert!(start.elapsed() < Duration::from_secs(3));
}

#[test]
fn capped_output_keeps_a_head_and_tail_of_a_long_stream() {
    let (_dir, guest) = guest();
    let total = 20 * 1024 * 1024;
    let _agent = FakeAgent::start(
        &guest.agent_sock(),
        Box::new(move |conn, _, _| {
            let chunk = frame(STDOUT, &b"0123456789abcde\n".repeat(1024));
            for _ in 0..total / (16 * 1024) {
                conn.write_all(&chunk).unwrap();
            }
            conn.write_all(&exit(EXIT_CODE, 0, b"")).unwrap();
        }),
    );
    let mut out = CappedOutput::new(EXEC_OUTPUT_HEAD_BYTES, EXEC_OUTPUT_TAIL_BYTES);
    assert_eq!(
        guest.exec(&command("x", 30), &mut out, &quick()).unwrap(),
        0
    );
    let kept = EXEC_OUTPUT_HEAD_BYTES + EXEC_OUTPUT_TAIL_BYTES;
    assert_eq!(out.dropped(), total - kept);
    let text = out.bytes();
    assert!(text.len() < kept + 64);
    let marker = format!("[pontoon: {} bytes of output truncated]", total - kept);
    assert!(
        text.windows(marker.len())
            .any(|window| window == marker.as_bytes())
    );
}

#[test]
fn an_agent_that_never_greets_fails_without_sending_the_command() {
    let (_dir, guest) = guest();
    let agent = FakeAgent::start_with(
        &guest.agent_sock(),
        Greeting {
            silent: true,
            ..Greeting::default()
        },
        Box::new(|_, _, _| {}),
    );
    let start = Instant::now();
    let error = exec_error(&guest, "x");
    assert!(
        error.contains("agent did not answer within 0.3s"),
        "{error}"
    );
    assert!(start.elapsed() < Duration::from_secs(2));
    assert!(agent.requests.lock().unwrap().is_empty());
}

#[test]
fn a_port_that_never_stops_talking_is_not_scanned_forever() {
    let (_dir, guest) = guest();
    let _agent = FakeAgent::start_with(
        &guest.agent_sock(),
        Greeting {
            preamble: vec![b'x'; 1024 * 1024],
            ..Greeting::default()
        },
        Box::new(|_, _, _| {}),
    );
    let error = exec_error(&guest, "x");
    assert!(error.contains("no agent greeting"), "{error}");
}

#[test]
fn a_missing_agent_port_is_an_error_naming_it() {
    let (_dir, guest) = guest();
    let error = exec_error(&guest, "x");
    assert!(error.contains("no agent port at"), "{error}");
}

#[test]
fn a_held_port_lock_refuses_with_its_holder() {
    let (_dir, guest) = guest();
    let _agent = FakeAgent::start(&guest.agent_sock(), Box::new(|_, _, _| {}));
    // A second open file description of the lock file contends like another process.
    let _held = ChannelLock::take(&guest.agent_sock(), Duration::ZERO).unwrap();
    let error = exec_error(&guest, "x");
    assert!(
        error.contains(&format!("agent busy: pid {}", std::process::id())),
        "{error}"
    );
}
