//! An egress switch under a bulk download toward a guest that reads more
//! slowly than passt sends, with DNS lookups throughout: no frames dropped
//! for overflow, no flow stalled, every lookup answered.
//!
//! passt here is a model of the real one's flow control, read from its
//! source (Debian 13's 587980c and upstream alike): it sends TCP up to the
//! guest's advertised window as fast as the stream takes it; one duplicate
//! ACK rewinds it to the ACK point and it resends the window (tcp.c); a
//! write that fails with EAGAIN keeps TCP data, which it only peeked, and
//! loses a UDP reply, which it had already dequeued (tap.c, udp.c). The
//! test binary plays it: the `passt` on the switch's PATH re-executes this
//! test binary's `fake_passt` test, which does that only when told to.

use std::collections::HashMap;
use std::io::{Read as _, Write as _};
use std::os::fd::{FromRawFd as _, RawFd};
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const GATEWAY_MAC: [u8; 6] = [0x9a, 0x55, 0x9a, 0x55, 0x9a, 0x55];
const GATEWAY_IP: [u8; 4] = [10, 30, 0, 254];
const SERVER_IP: [u8; 4] = [1, 1, 1, 1];
const PAYLOAD: usize = 1400;
/// Bytes each flow carries.
const FLOW_BYTES: u32 = 4 << 20;

/// An IPv4 frame from `source` to `destination` of `protocol`, its L4
/// header `l4` and `payload` after it.
fn ipv4(
    macs: ([u8; 6], [u8; 6]),
    addresses: ([u8; 4], [u8; 4]),
    protocol: u8,
    l4: &[u8],
    payload: usize,
) -> Vec<u8> {
    let total = u16::try_from(20 + l4.len() + payload).unwrap();
    let mut frame = Vec::with_capacity(14 + usize::from(total));
    frame.extend(macs.1);
    frame.extend(macs.0);
    frame.extend([0x08, 0x00, 0x45, 0]);
    frame.extend(total.to_be_bytes());
    frame.extend([0, 0, 0x40, 0, 64, protocol, 0, 0]);
    frame.extend(addresses.0);
    frame.extend(addresses.1);
    frame.extend(l4);
    frame.resize(14 + usize::from(total), 0x5a);
    frame
}

/// A TCP header: ports, sequence and acknowledgement numbers, and window.
fn tcp(ports: (u16, u16), seq: u32, ack: u32, window: u16) -> Vec<u8> {
    let mut header = Vec::with_capacity(20);
    header.extend(ports.0.to_be_bytes());
    header.extend(ports.1.to_be_bytes());
    header.extend(seq.to_be_bytes());
    header.extend(ack.to_be_bytes());
    header.extend([0x50, 0x10]);
    header.extend(window.to_be_bytes());
    header.extend([0, 0, 0, 0]);
    header
}

fn udp(ports: (u16, u16), id: u16) -> Vec<u8> {
    let mut header = Vec::with_capacity(10);
    header.extend(ports.0.to_be_bytes());
    header.extend(ports.1.to_be_bytes());
    header.extend(10_u16.to_be_bytes());
    header.extend([0, 0]);
    header.extend(id.to_be_bytes());
    header
}

/// What a frame is, for the fake guest and the fake passt.
#[derive(Debug, PartialEq, Eq)]
enum Parsed {
    /// TCP: the port the guest uses, sequence and ack numbers, window
    /// (scaled by 64 KiB units here), payload length.
    Tcp {
        guest_port: u16,
        seq: u32,
        ack: u32,
        window: u32,
        len: usize,
    },
    /// UDP: the guest's port and the query id.
    Udp {
        guest_port: u16,
        id: u16,
    },
    Other,
}

/// Parse `frame`; `from_guest` says which end the guest's port is.
fn parse(frame: &[u8], from_guest: bool) -> Parsed {
    if frame.len() < 34 || frame[12..14] != [0x08, 0x00] {
        return Parsed::Other;
    }
    let total = usize::from(u16::from_be_bytes([frame[16], frame[17]]));
    let l4 = &frame[34..];
    let port = |at: usize| u16::from_be_bytes([l4[at], l4[at + 1]]);
    let guest_port = if from_guest { port(0) } else { port(2) };
    match frame[23] {
        6 if l4.len() >= 20 => Parsed::Tcp {
            guest_port,
            seq: u32::from_be_bytes(l4[4..8].try_into().unwrap()),
            ack: u32::from_be_bytes(l4[8..12].try_into().unwrap()),
            window: u32::from(port(14)) << 16,
            len: total.saturating_sub(40),
        },
        17 if l4.len() >= 10 => Parsed::Udp {
            guest_port,
            id: port(8),
        },
        _ => Parsed::Other,
    }
}

// ---- the fake passt ------------------------------------------------------

#[derive(Default)]
struct Flow {
    guest_ip: [u8; 4],
    guest_mac: [u8; 6],
    /// Sent, acknowledged, and the window the guest last advertised.
    sent: u32,
    acked: u32,
    window: u32,
    /// When the retransmission timer was last set: on each send, and on
    /// each ACK of new data, as 587980c re-arms it (`tcp_buf.c:418`,
    /// `tcp.c:614-621`).
    acked_at: Option<Instant>,
}

struct FakePasst {
    stream: UnixStream,
    received: Vec<u8>,
    flows: HashMap<u16, Flow>,
    /// The order flows are served in: as epoll's level-triggered ready
    /// list, a socket just served goes to the back.
    order: std::collections::VecDeque<u16>,
    tcp: bool,
    udp: bool,
    eagain: u64,
    udp_lost: u64,
    rewinds: u64,
    /// Frames split by a short write and finished blocking.
    partial: u64,
}

impl FakePasst {
    /// Send `frame` as passt does: whole, or not at all on EAGAIN; a short
    /// write is finished blocking.
    fn send(&mut self, frame: &[u8]) -> bool {
        let mut message = u32::try_from(frame.len()).unwrap().to_be_bytes().to_vec();
        message.extend(frame);
        self.stream.set_nonblocking(true).unwrap();
        match self.stream.write(&message) {
            Ok(written) if written == message.len() => true,
            Ok(written) => {
                self.stream.set_nonblocking(false).unwrap();
                if self.stream.write_all(&message[written..]).is_err() {
                    std::process::exit(0);
                }
                true
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                self.eagain += 1;
                false
            }
            // The switch went: so does passt.
            Err(_) => std::process::exit(0),
        }
    }

    fn take_from_guest(&mut self, frame: &[u8]) {
        let guest_mac: [u8; 6] = frame[6..12].try_into().unwrap();
        let guest_ip: [u8; 4] = frame[26..30].try_into().unwrap();
        match parse(frame, true) {
            Parsed::Tcp {
                guest_port,
                ack,
                window,
                ..
            } if self.tcp => {
                if !self.flows.contains_key(&guest_port) {
                    self.order.push_back(guest_port);
                }
                let flow = self.flows.entry(guest_port).or_insert_with(|| Flow {
                    guest_ip,
                    guest_mac,
                    ..Flow::default()
                });
                if ack == flow.acked && window == flow.window && flow.sent > flow.acked {
                    // One duplicate ACK: back to the ACK point.
                    flow.sent = flow.acked;
                    self.rewinds += 1;
                } else if ack > flow.acked {
                    flow.acked = ack;
                    flow.acked_at = Some(Instant::now());
                }
                flow.window = window;
            }
            Parsed::Udp { guest_port, id } if self.udp => {
                let reply = ipv4(
                    (GATEWAY_MAC, guest_mac),
                    (GATEWAY_IP, guest_ip),
                    17,
                    &udp((53, guest_port), id),
                    40,
                );
                if !self.send(&reply) {
                    // Dequeued from the host socket already: gone.
                    self.udp_lost += 1;
                }
            }
            _ => {}
        }
    }

    /// Send what each flow's window allows, until the stream is full. Data
    /// unacknowledged 2 s after the timer was last set is sent again from
    /// the ACK point, as 587980c's fixed retransmission timer does.
    fn push(&mut self) {
        for flow in self.flows.values_mut() {
            let since = flow.acked_at.get_or_insert_with(Instant::now);
            if flow.sent > flow.acked && since.elapsed() >= Duration::from_secs(2) {
                flow.sent = flow.acked;
                flow.acked_at = Some(Instant::now());
                self.rewinds += 1;
            }
        }
        // As passt's tap_send_frames: up to 128 frames in one non-blocking
        // write; a frame it splits is finished blocking (`tap.c:477-488`,
        // `util.c:650-666`), and the frames after it, only peeked from
        // their sockets, are taken back (`tcp_buf.c:141-144`).
        loop {
            let mut bytes = Vec::new();
            // Each frame's flow, sequence number, and end in `bytes`.
            let mut batch: Vec<(u16, u32, usize)> = Vec::new();
            'fill: for _ in 0..self.order.len() {
                let Some(port) = self.order.pop_front() else {
                    break;
                };
                self.order.push_back(port);
                loop {
                    let flow = self.flows.get_mut(&port).unwrap();
                    if flow.sent >= FLOW_BYTES
                        || flow.sent >= flow.acked.saturating_add(flow.window)
                    {
                        break;
                    }
                    if batch.len() >= 128 {
                        break 'fill;
                    }
                    let len = PAYLOAD.min(usize::try_from(FLOW_BYTES - flow.sent).unwrap());
                    let frame = ipv4(
                        (GATEWAY_MAC, flow.guest_mac),
                        (SERVER_IP, flow.guest_ip),
                        6,
                        &tcp((443, port), flow.sent, 0, 0),
                        len,
                    );
                    bytes.extend(u32::try_from(frame.len()).unwrap().to_be_bytes());
                    bytes.extend(&frame);
                    batch.push((port, flow.sent, bytes.len()));
                    flow.sent += u32::try_from(len).unwrap();
                    flow.acked_at = Some(Instant::now());
                }
            }
            if batch.is_empty() {
                return;
            }
            let written = self.write_some(&bytes);
            let mut sent = batch.iter().take_while(|(.., end)| *end <= written).count();
            if let Some(&(.., end)) = batch.get(sent)
                && written > 0
                && batch.get(sent.wrapping_sub(1)).map_or(0, |(.., end)| *end) < written
            {
                self.partial += 1;
                self.stream.set_nonblocking(false).unwrap();
                if self.stream.write_all(&bytes[written..end]).is_err() {
                    std::process::exit(0);
                }
                sent += 1;
            }
            for &(port, seq, _) in &batch[sent..] {
                let flow = self.flows.get_mut(&port).unwrap();
                flow.sent = flow.sent.min(seq);
            }
            if sent < batch.len() {
                self.eagain += 1;
                return;
            }
        }
    }

    /// Write what the stream takes of `bytes` without blocking.
    fn write_some(&mut self, bytes: &[u8]) -> usize {
        self.stream.set_nonblocking(true).unwrap();
        match self.stream.write(bytes) {
            Ok(written) => written,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => 0,
            Err(_) => std::process::exit(0),
        }
    }

    fn run(mut self, report: &Path) {
        let mut buffer = vec![0_u8; 1 << 20];
        let started = Instant::now();
        loop {
            self.stream.set_nonblocking(true).unwrap();
            match self.stream.read(&mut buffer) {
                Ok(0) => break,
                Ok(count) => self.received.extend_from_slice(&buffer[..count]),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => break,
            }
            while self.received.len() >= 4 {
                let len = u32::from_be_bytes(self.received[..4].try_into().unwrap()) as usize;
                if self.received.len() < 4 + len {
                    break;
                }
                let frame: Vec<u8> = self.received[4..4 + len].to_vec();
                self.received.drain(..4 + len);
                self.take_from_guest(&frame);
            }
            self.push();
            std::fs::write(
                report,
                format!(
                    "eagain {} udp_lost {} rewinds {} partial {}\n",
                    self.eagain, self.udp_lost, self.rewinds, self.partial
                ),
            )
            .unwrap();
            if started.elapsed() > Duration::from_mins(2) {
                break;
            }
            std::thread::sleep(Duration::from_micros(200));
        }
    }
}

/// The fake passt, when this test binary runs as one: its stream is fd 3.
#[test]
fn fake_passt() {
    let (Some(args), Some(dir)) = (
        std::env::var_os("FAKE_PASST_ARGS"),
        std::env::var_os("FAKE_PASST_DIR"),
    ) else {
        return;
    };
    let args = args.to_string_lossy().into_owned();
    // SAFETY: the switch hands passt its end of the stream as fd 3, which
    // nothing else in this process owns.
    let stream = unsafe { UnixStream::from_raw_fd(3 as RawFd) };
    let passt = FakePasst {
        stream,
        received: Vec::new(),
        flows: HashMap::new(),
        order: std::collections::VecDeque::new(),
        tcp: !args.contains("--no-tcp"),
        udp: !args.contains("--no-udp"),
        eagain: 0,
        udp_lost: 0,
        rewinds: 0,
        partial: 0,
    };
    let report = Path::new(&dir).join(format!("passt-{}", std::process::id()));
    passt.run(&report);
    std::process::exit(0);
}

// ---- the switch and the fake guest ---------------------------------------

/// The fake passts' counts, summed.
fn passt_counts(dir: &Path) -> HashMap<String, u64> {
    let mut counts = HashMap::new();
    for entry in std::fs::read_dir(dir).unwrap().filter_map(Result::ok) {
        if !entry.file_name().to_string_lossy().starts_with("passt-") {
            continue;
        }
        let text = std::fs::read_to_string(entry.path()).unwrap_or_default();
        let words: Vec<&str> = text.split_whitespace().collect();
        for pair in words.chunks(2) {
            if let [name, value] = pair {
                *counts.entry((*name).to_owned()).or_default() += value.parse::<u64>().unwrap_or(0);
            }
        }
    }
    counts
}

fn start_switch(dir: &Path, ports: &[&str]) -> Child {
    let shim = dir.join("bin");
    std::fs::create_dir_all(&shim).unwrap();
    let passt = shim.join("passt");
    std::fs::write(
        &passt,
        "#!/bin/sh\nFAKE_PASST_ARGS=\"$*\" exec \"$FAKE_PASST_EXE\" fake_passt --exact --nocapture --test-threads=1 -q\n",
    )
    .unwrap();
    std::fs::set_permissions(&passt, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_pontoon"))
        .args(["__switch", "test", "wan"])
        .arg(dir)
        .args(["--egress", "10.30.0.0/24", "--passt", "--"])
        .args(ports.iter().map(|name| dir.join(name)))
        .env("PONTOON_PASST", &passt)
        .env("FAKE_PASST_EXE", std::env::current_exe().unwrap())
        .env("FAKE_PASST_DIR", dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let pidfile = dir.join("wan.pid");
    let deadline = Instant::now() + Duration::from_secs(10);
    while std::fs::read_to_string(&pidfile).map_or(true, |text| text.trim().is_empty()) {
        assert!(Instant::now() < deadline, "the switch never started");
        std::thread::sleep(Duration::from_millis(20));
    }
    child
}

/// What one fake guest saw.
#[derive(Debug, Default)]
struct Guest {
    delivered: Vec<u32>,
    frames: u64,
    queries: u16,
    answers: u16,
    /// The longest any unfinished flow went without progress.
    longest_stall: Duration,
    finished: Option<Duration>,
}

/// A guest at `ip` on port `name` that opens `flows` downloads, takes
/// `per_tick` frames each millisecond (`None`: never reads), ACKs as Linux
/// does, duplicate ACKs on a gap and on old data, and sends a DNS query
/// every 50 ms; until its flows are done or `limit`.
fn run_guest(
    dir: &Path,
    name: &str,
    ip: [u8; 4],
    flows: u16,
    window: u32,
    per_tick: Option<usize>,
    limit: Duration,
) -> Guest {
    let mac = [2, 0, 0, 0, 0, ip[3]];
    let socket = UnixDatagram::bind(dir.join(name)).unwrap();
    socket.set_nonblocking(true).unwrap();
    let switch = dir.join("wan.sock");
    let window_field = u16::try_from(window >> 16).unwrap();
    let ack = |port: u16, ack: u32| {
        ipv4(
            (mac, GATEWAY_MAC),
            (ip, SERVER_IP),
            6,
            &tcp((port, 443), 0, ack, window_field),
            0,
        )
    };
    let ports: Vec<u16> = (0..flows).map(|i| 40_000 + i).collect();
    for &port in &ports {
        socket.send_to(&ack(port, 0), &switch).unwrap();
    }
    let mut expected: HashMap<u16, u32> = ports.iter().map(|&port| (port, 0)).collect();
    let mut since_ack: HashMap<u16, u32> = HashMap::new();
    let mut progress: HashMap<u16, Instant> =
        ports.iter().map(|&port| (port, Instant::now())).collect();
    let mut guest = Guest::default();
    let started = Instant::now();
    let mut last_query = started
        .checked_sub(Duration::from_secs(1))
        .unwrap_or(started);
    let mut buffer = vec![0_u8; 70_000];
    while started.elapsed() < limit {
        let now = Instant::now();
        if guest.finished.is_none() && now.duration_since(last_query) >= Duration::from_millis(50) {
            last_query = now;
            guest.queries += 1;
            let query = ipv4(
                (mac, GATEWAY_MAC),
                (ip, GATEWAY_IP),
                17,
                &udp((50_000, 53), guest.queries),
                30,
            );
            socket.send_to(&query, &switch).unwrap();
        }
        let budget = per_tick.unwrap_or(0);
        for _ in 0..budget {
            let Ok(length) = socket.recv(&mut buffer) else {
                break;
            };
            guest.frames += 1;
            match parse(&buffer[..length], false) {
                Parsed::Tcp {
                    guest_port,
                    seq,
                    len,
                    ..
                } => {
                    let Some(next) = expected.get_mut(&guest_port) else {
                        continue;
                    };
                    let len = u32::try_from(len).unwrap();
                    if seq == *next {
                        *next += len;
                        progress.insert(guest_port, Instant::now());
                        let count = since_ack.entry(guest_port).or_default();
                        *count += 1;
                        if *count >= 2 || *next >= FLOW_BYTES {
                            *count = 0;
                            socket.send_to(&ack(guest_port, *next), &switch).ok();
                        }
                    } else {
                        // A gap, or data it holds: an immediate duplicate ACK.
                        socket.send_to(&ack(guest_port, *next), &switch).ok();
                    }
                }
                Parsed::Udp {
                    guest_port: 50_000, ..
                } => guest.answers += 1,
                Parsed::Udp { .. } | Parsed::Other => {}
            }
        }
        for (&port, &next) in &expected {
            if next < FLOW_BYTES {
                guest.longest_stall = guest.longest_stall.max(progress[&port].elapsed());
            }
        }
        if per_tick.is_some()
            && guest.finished.is_none()
            && expected.values().all(|&next| next >= FLOW_BYTES)
        {
            guest.finished = Some(started.elapsed());
        }
        // Once done, a last moment for answers queued behind the downloads.
        if guest
            .finished
            .is_some_and(|at| started.elapsed() > at + Duration::from_secs(1))
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    guest.delivered = ports.iter().map(|port| expected[port]).collect();
    guest
}

/// The switch's last count of drops toward VMs for `why`.
fn dropped(log: &str, why: &str) -> u64 {
    log.lines()
        .rev()
        .find_map(|line| {
            let (before, _) = line.split_once(&format!(" ({why})"))?;
            before.rsplit(' ').next()?.parse().ok()
        })
        .unwrap_or(0)
}

fn stop(dir: &Path, mut child: Child) -> String {
    std::fs::remove_file(dir.join("wan.sock")).unwrap();
    let mut log = String::new();
    child
        .stderr
        .as_mut()
        .unwrap()
        .read_to_string(&mut log)
        .unwrap();
    child.wait().unwrap();
    log
}

/// The repro from hyper0: six downloads, each window far more than the
/// guest takes at once, toward a guest that reads about 20 MB/s, and DNS
/// lookups throughout.
#[test]
fn a_bulk_download_toward_a_slow_guest_drops_nothing_and_answers_every_lookup() {
    let dir = tempfile::Builder::new()
        .prefix("pf")
        .tempdir_in("/tmp")
        .unwrap();
    let child = start_switch(dir.path(), &["a.sock"]);
    let guest = run_guest(
        dir.path(),
        "a.sock",
        [10, 30, 0, 2],
        6,
        6 << 20,
        Some(16),
        Duration::from_secs(60),
    );
    let log = stop(dir.path(), child);
    let passt = passt_counts(dir.path());
    let needed = 6 * u64::from(FLOW_BYTES).div_ceil(PAYLOAD as u64);
    eprintln!("{guest:?} {passt:?}\n{log}");
    assert!(
        guest.finished.is_some(),
        "the downloads never finished: {:?}",
        guest.delivered
    );
    assert_eq!(dropped(&log, "queue over its bound"), 0, "{log}");
    assert_eq!(
        passt.get("udp_lost").copied().unwrap_or(0),
        0,
        "passt lost DNS replies"
    );
    assert!(
        guest.answers == guest.queries,
        "{} of {} lookups answered",
        guest.answers,
        guest.queries
    );
    assert!(
        guest.longest_stall < Duration::from_secs(3),
        "a flow stalled {:?}",
        guest.longest_stall
    );
    assert!(
        guest.frames <= needed * 101 / 100 + u64::from(guest.answers),
        "the guest took {} frames for {needed}",
        guest.frames
    );
    // The switch met frames split across reads, with passt blocked
    // finishing them, while it held passt back.
    assert!(
        passt.get("partial").copied().unwrap_or(0) > 0,
        "passt never split a frame: {passt:?}"
    );
}

/// Thirty downloads at once, each at the window the guest init sets
/// (512 KiB), 15 MiB in all, past what the port queues: still nothing
/// dropped, nothing resent, and every lookup answered. Which connection a
/// paused passt serves when it may write again is passt's choice, not the
/// switch's, so one of thirty can wait a few seconds for its turn.
#[test]
fn many_full_windows_at_once_still_drop_nothing() {
    let dir = tempfile::Builder::new()
        .prefix("pf")
        .tempdir_in("/tmp")
        .unwrap();
    let child = start_switch(dir.path(), &["a.sock"]);
    let guest = run_guest(
        dir.path(),
        "a.sock",
        [10, 30, 0, 2],
        30,
        512 << 10,
        Some(16),
        Duration::from_secs(90),
    );
    let log = stop(dir.path(), child);
    let passt = passt_counts(dir.path());
    eprintln!("{guest:?} {passt:?}\n{log}");
    assert!(
        guest.finished.is_some(),
        "the downloads never finished: {:?}",
        guest.delivered
    );
    assert_eq!(dropped(&log, "queue over its bound"), 0, "{log}");
    assert_eq!(
        passt.get("udp_lost").copied().unwrap_or(0),
        0,
        "passt lost DNS replies"
    );
    assert!(
        guest.answers == guest.queries,
        "{} of {} lookups answered",
        guest.answers,
        guest.queries
    );
    assert!(
        guest.longest_stall < Duration::from_secs(5),
        "a flow stalled {:?}",
        guest.longest_stall
    );
    let needed = 30 * u64::from(FLOW_BYTES).div_ceil(PAYLOAD as u64);
    assert!(
        guest.frames <= needed * 101 / 100 + u64::from(guest.answers),
        "the guest took {} frames for {needed}: passt resent",
        guest.frames
    );
}

/// One VM that stops reading holds up no other: the second downloads and
/// resolves as if alone.
#[test]
fn a_vm_that_stops_reading_holds_up_no_other() {
    let dir = tempfile::Builder::new()
        .prefix("pf")
        .tempdir_in("/tmp")
        .unwrap();
    let child = start_switch(dir.path(), &["a.sock", "b.sock"]);
    let stuck_dir = dir.path().to_owned();
    let stuck = std::thread::spawn(move || {
        run_guest(
            &stuck_dir,
            "b.sock",
            [10, 30, 0, 3],
            6,
            6 << 20,
            None,
            Duration::from_secs(8),
        )
    });
    std::thread::sleep(Duration::from_millis(500));
    let guest = run_guest(
        dir.path(),
        "a.sock",
        [10, 30, 0, 2],
        6,
        6 << 20,
        Some(16),
        Duration::from_secs(60),
    );
    let stuck = stuck.join().unwrap();
    let log = stop(dir.path(), child);
    let passt = passt_counts(dir.path());
    eprintln!("{guest:?} {stuck:?} {passt:?}\n{log}");
    assert!(
        guest.finished.is_some(),
        "a's downloads never finished: {:?}",
        guest.delivered
    );
    assert!(
        guest.longest_stall < Duration::from_secs(3),
        "a's flow stalled {:?}",
        guest.longest_stall
    );
    assert!(
        guest.answers == guest.queries,
        "{} of {} lookups answered",
        guest.answers,
        guest.queries
    );
    assert_eq!(stuck.frames, 0);
    assert!(
        log.contains("TCP gateways paused") && !log.contains("TCP gateways paused 0 times"),
        "b's TCP passt was never held back:\n{log}"
    );
}

/// Traffic between VMs that a guest reads too slowly fills its port's queue
/// too, but only its TCP from passt holds its passt back: a guest sent UDP
/// by another VM at 1.5 times the rate it reads still downloads.
#[test]
fn udp_from_another_vm_past_what_a_guest_reads_does_not_hold_back_its_downloads() {
    let dir = tempfile::Builder::new()
        .prefix("pf")
        .tempdir_in("/tmp")
        .unwrap();
    let child = start_switch(dir.path(), &["a.sock", "b.sock"]);
    let sender_dir = dir.path().to_owned();
    let stop_sender = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stopping = stop_sender.clone();
    let sender = std::thread::spawn(move || {
        let socket = UnixDatagram::bind(sender_dir.join("b.sock")).unwrap();
        socket.set_nonblocking(true).unwrap();
        let switch = sender_dir.join("wan.sock");
        let frame = ipv4(
            ([2, 0, 0, 0, 0, 3], [2, 0, 0, 0, 0, 2]),
            ([10, 30, 0, 3], [10, 30, 0, 2]),
            17,
            &udp((7000, 60_000), 0),
            PAYLOAD,
        );
        let mut sent = 0_u64;
        while !stopping.load(std::sync::atomic::Ordering::Relaxed) {
            // About 1.5 times what a takes.
            for _ in 0..24 {
                if socket.send_to(&frame, &switch).is_ok() {
                    sent += 1;
                }
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        sent
    });
    let guest = run_guest(
        dir.path(),
        "a.sock",
        [10, 30, 0, 2],
        6,
        512 << 10,
        Some(16),
        Duration::from_secs(60),
    );
    stop_sender.store(true, std::sync::atomic::Ordering::Relaxed);
    let sent = sender.join().unwrap();
    let log = stop(dir.path(), child);
    eprintln!("{guest:?} udp sent {sent}\n{log}");
    assert!(
        guest.finished.is_some(),
        "a's downloads never finished beside the UDP: {:?}",
        guest.delivered
    );
}
