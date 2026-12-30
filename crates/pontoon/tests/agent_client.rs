//! Host side of the guest exec agent: framing, hostile replies, deadlines and the port lock.

#[path = "support/fake_agent.rs"]
mod fake_agent;

use std::io::{self, Write as _};
use std::os::fd::AsFd as _;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use fake_agent::{FakeAgent, FakeTerminal, Greeting, exit, frame, read_frame};
use pontoon::agent_client::{AgentExit, CappedOutput, OutputSink, Stream};
use pontoon::agent_proto::{
    EXIT_CODE, EXIT_FAILED, EXIT_SIGNAL, EXIT_TIMEOUT, MAX_REPLY, STDERR, STDOUT, TERM_IN,
    TERM_OUT, TERM_PORTS, TermRequest,
};
use pontoon::guest::{
    ChannelLock, Command, EXEC_OUTPUT_HEAD_BYTES, EXEC_OUTPUT_TAIL_BYTES, Guest, Timeouts,
};
use pontoon::terminal::{Ended, relay};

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

fn term_request() -> TermRequest {
    TermRequest {
        rows: 24,
        cols: 80,
        user: b"root".to_vec(),
        ..TermRequest::default()
    }
}

/// Relay a terminal opened in `guest` with `typed` as all its input, the
/// input staying open, and give how it ended and what reached the host's output.
fn relay_terminal(guest: &Guest, typed: &[u8]) -> (anyhow::Result<Ended>, Vec<u8>) {
    let mut conn = guest.open_terminal(&term_request(), &quick()).unwrap();
    let (mut keyboard, input) = UnixStream::pair().unwrap();
    keyboard.write_all(typed).unwrap();
    let mut shown = Vec::new();
    let ended = relay(&mut conn, input.as_fd(), None, &mut shown);
    (ended, shown)
}

#[test]
fn a_terminal_carries_input_to_the_guest_and_ends_with_its_shells_status() {
    let (_dir, guest) = guest();
    let terminal = FakeTerminal::start(
        &guest.term_sock(0),
        Box::new(|conn, _, _| {
            let (kind, typed) = read_frame(conn).unwrap();
            assert_eq!((kind, typed.as_slice()), (TERM_IN, &b"exit 3\r"[..]));
            let mut reply = frame(TERM_OUT, b"exit 3\r\n");
            reply.extend(exit(EXIT_CODE, 3, b""));
            conn.write_all(&reply).unwrap();
        }),
    );
    let (ended, shown) = relay_terminal(&guest, b"exit 3\r");
    assert_eq!(ended.unwrap(), Ended::Exited(AgentExit::Code(3)));
    assert_eq!(shown, b"exit 3\r\n");
    assert_eq!(*terminal.requests.lock().unwrap(), [term_request()]);
}

#[test]
fn control_strings_a_terminal_prints_never_reach_the_host() {
    let (_dir, guest) = guest();
    let _terminal = FakeTerminal::start(
        &guest.term_sock(0),
        Box::new(|conn, _, _| {
            // A clipboard write split across frames, a title, and a C1 device control string.
            let mut reply = frame(TERM_OUT, b"a\x1b]52;c;cHdu");
            reply.extend(frame(TERM_OUT, b"ZWQ=\x07b\x1b]0;title\x1b\\c"));
            reply.extend(frame(TERM_OUT, b"\xc2\x90q\xc2\x9cd\x1b[1mbold\x1b[0m"));
            reply.extend(exit(EXIT_CODE, 0, b""));
            conn.write_all(&reply).unwrap();
        }),
    );
    let (ended, shown) = relay_terminal(&guest, b"");
    assert_eq!(ended.unwrap(), Ended::Exited(AgentExit::Code(0)));
    assert_eq!(shown, b"abcd\x1b[1mbold\x1b[0m");
}

#[test]
fn an_oversized_terminal_frame_is_refused_before_it_is_read() {
    let (_dir, guest) = guest();
    let _terminal = FakeTerminal::start(
        &guest.term_sock(0),
        Box::new(|conn, _, _| {
            let mut reply = frame(TERM_OUT, b"before");
            reply.push(TERM_OUT);
            reply.extend_from_slice(&u32::try_from(MAX_REPLY + 1).unwrap().to_be_bytes());
            conn.write_all(&reply).unwrap();
            // Held open: only the header can have refused it.
            let _ = read_frame(conn);
        }),
    );
    let (ended, shown) = relay_terminal(&guest, b"");
    let error = format!("{:#}", ended.unwrap_err());
    assert!(
        error.contains(&format!(
            "malformed frame (kind 9, {} bytes)",
            MAX_REPLY + 1
        )),
        "{error}"
    );
    assert_eq!(shown, b"before");
}

#[test]
fn an_exec_reply_on_a_terminal_port_is_refused() {
    let (_dir, guest) = guest();
    let _terminal = FakeTerminal::start(
        &guest.term_sock(0),
        Box::new(|conn, _, _| conn.write_all(&frame(STDOUT, b"x")).unwrap()),
    );
    let (ended, _) = relay_terminal(&guest, b"");
    let error = format!("{:#}", ended.unwrap_err());
    assert!(error.contains("malformed frame (kind 3"), "{error}");
}

#[test]
fn a_vm_that_stops_ends_its_terminals_with_an_error() {
    let (_dir, guest) = guest();
    let _terminal = FakeTerminal::start(&guest.term_sock(0), Box::new(|_, _, _| {}));
    let (ended, _) = relay_terminal(&guest, b"");
    let error = format!("{:#}", ended.unwrap_err());
    assert!(error.contains("the VM closed the terminal"), "{error}");
}

#[test]
fn each_terminal_takes_the_next_free_port_until_none_is_left() {
    let (_dir, guest) = guest();
    let _ports: Vec<FakeTerminal> = (0..TERM_PORTS)
        .map(|index| {
            FakeTerminal::start(
                &guest.term_sock(index),
                Box::new(|conn, _, _| {
                    // Open until the host closes it.
                    let _ = read_frame(conn);
                }),
            )
        })
        .collect();
    let open: Vec<_> = (0..TERM_PORTS)
        .map(|_| guest.open_terminal(&term_request(), &quick()).unwrap())
        .collect();
    let error = format!(
        "{:#}",
        guest.open_terminal(&term_request(), &quick()).unwrap_err()
    );
    assert_eq!(
        error,
        "8 terminals are open in vm, the most a VM has; close one first"
    );
    drop(open);
    guest.open_terminal(&term_request(), &quick()).unwrap();
}

#[test]
fn a_vm_without_terminal_ports_or_an_agent_on_them_says_what_to_do() {
    let (_dir, guest) = guest();
    let error = |guest: &Guest| {
        format!(
            "{:#}",
            guest.open_terminal(&term_request(), &quick()).unwrap_err()
        )
    };
    assert_eq!(error(&guest), "vm is not started");

    let _agent = FakeAgent::start(&guest.agent_sock(), Box::new(|_, _, _| {}));
    let started_by_an_older_pontoon = error(&guest);
    assert!(
        started_by_an_older_pontoon.contains("pontoon restart vm"),
        "{started_by_an_older_pontoon}"
    );

    // A port nothing answers on, as under an init that runs no agent.
    let silent = std::os::unix::net::UnixListener::bind(guest.term_sock(0)).unwrap();
    let no_agent = error(&guest);
    assert!(no_agent.contains("pontoon console vm"), "{no_agent}");
    assert!(no_agent.contains("agent did not answer"), "{no_agent}");

    // A socket left behind by a QEMU that has gone.
    drop(silent);
    assert_eq!(error(&guest), "vm is not started");
}
