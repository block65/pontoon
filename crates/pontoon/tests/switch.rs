//! `pontoon __switch` as a process: frames between the Unix datagram sockets
//! of its ports, nothing from a stranger, and an exit once its socket goes.

use std::os::unix::net::UnixDatagram;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const WAIT: Duration = Duration::from_secs(5);

fn frame(destination: [u8; 6], source: [u8; 6], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(destination);
    out.extend(source);
    out.extend([0x08, 0x06]);
    out.extend(payload);
    out
}

fn port(dir: &Path, name: &str) -> UnixDatagram {
    let socket = UnixDatagram::bind(dir.join(name)).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    socket
}

fn received(socket: &UnixDatagram) -> Option<Vec<u8>> {
    let mut buffer = [0_u8; 2048];
    let length = socket.recv(&mut buffer).ok()?;
    Some(buffer[..length].to_vec())
}

fn start(dir: &Path, ports: &[&str]) -> Child {
    let mut command = Command::new(env!("CARGO_BIN_EXE_pontoon"));
    command
        .args(["__switch", "test", "lan"])
        .arg(dir)
        .arg("--")
        .args(ports.iter().map(|name| dir.join(name)))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let child = command.spawn().unwrap();
    let deadline = Instant::now() + WAIT;
    while !dir.join("lan.sock").exists() {
        assert!(
            Instant::now() < deadline,
            "the switch never bound its socket"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    child
}

#[test]
fn frames_flood_until_learned_then_go_to_one_port_and_strangers_are_ignored() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b, c) = (
        port(dir.path(), "a.sock"),
        port(dir.path(), "b.sock"),
        port(dir.path(), "c.sock"),
    );
    let stranger = port(dir.path(), "x.sock");
    let mut child = start(dir.path(), &["a.sock", "b.sock", "c.sock"]);
    let switch = dir.path().join("lan.sock");
    let (mac_a, mac_b) = ([2, 0, 0, 0, 0, 0xa], [2, 0, 0, 0, 0, 0xb]);

    let hello = frame([0xff; 6], mac_a, b"from a");
    a.send_to(&hello, &switch).unwrap();
    assert_eq!(received(&b).as_deref(), Some(&hello[..]));
    assert_eq!(received(&c).as_deref(), Some(&hello[..]));
    assert_eq!(received(&a), None, "a frame never returns to its port");

    let reply = frame(mac_a, mac_b, b"from b");
    b.send_to(&reply, &switch).unwrap();
    assert_eq!(received(&a).as_deref(), Some(&reply[..]));
    assert_eq!(received(&c), None, "a learned destination is not flooded");

    stranger
        .send_to(&frame([0xff; 6], [2, 0, 0, 0, 0, 0xc], b"x"), &switch)
        .unwrap();
    assert_eq!(received(&a), None, "a socket that is no port is ignored");

    child.kill().unwrap();
    child.wait().unwrap();
}

const GATEWAY_MAC: [u8; 6] = [0x9a, 0x55, 0x9a, 0x55, 0x9a, 0x55];
const GATEWAY_IP: [u8; 4] = [10, 30, 0, 254];

fn arp_request(sender: ([u8; 6], [u8; 4]), target: [u8; 4]) -> Vec<u8> {
    let mut payload = vec![0, 1, 8, 0, 6, 4, 0, 1];
    payload.extend(sender.0);
    payload.extend(sender.1);
    payload.extend([0; 6]);
    payload.extend(target);
    frame([0xff; 6], sender.0, &payload)
}

/// A UDP datagram from `source`'s port 40053 to `destination`, for the gateway to carry.
fn udp(mac: [u8; 6], source: [u8; 4], destination: ([u8; 4], u16), payload: &[u8]) -> Vec<u8> {
    let udp_length = u16::try_from(8 + payload.len()).unwrap();
    let mut ip = vec![0x45, 0];
    ip.extend((20 + udp_length).to_be_bytes());
    ip.extend([0, 1, 0x40, 0, 64, 17, 0, 0]);
    ip.extend(source);
    ip.extend(destination.0);
    let sum = ip
        .chunks(2)
        .map(|pair| u32::from(u16::from_be_bytes([pair[0], pair[1]])))
        .sum::<u32>();
    let folded = (sum & 0xffff) + (sum >> 16);
    let checksum = !u16::try_from((folded & 0xffff) + (folded >> 16)).unwrap();
    ip[10..12].copy_from_slice(&checksum.to_be_bytes());
    ip.extend(40053_u16.to_be_bytes());
    ip.extend(destination.1.to_be_bytes());
    ip.extend(udp_length.to_be_bytes());
    ip.extend([0, 0]);
    ip.extend(payload);
    let mut out = Vec::new();
    out.extend(GATEWAY_MAC);
    out.extend(mac);
    out.extend([0x08, 0x00]);
    out.extend(ip);
    out
}

/// A UDP DNS query for `localhost.` from `source` to the gateway's port 53.
fn dns_query(mac: [u8; 6], source: [u8; 4], id: u16) -> Vec<u8> {
    let mut dns = id.to_be_bytes().to_vec();
    dns.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    dns.extend(b"\x09localhost\x00");
    dns.extend([0, 1, 0, 1]);
    udp(mac, source, (GATEWAY_IP, 53), &dns)
}

/// The frames `socket` receives within `within`.
fn all_received(socket: &UnixDatagram, within: Duration) -> Vec<Vec<u8>> {
    let deadline = Instant::now() + within;
    let mut frames = Vec::new();
    while Instant::now() < deadline {
        if let Some(frame) = received(socket) {
            frames.push(frame);
        }
    }
    frames
}

/// The pids of the processes whose parent is `parent`.
fn children(parent: u32) -> Vec<u32> {
    std::fs::read_dir("/proc")
        .unwrap()
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse::<u32>().ok())
        .filter(|pid| {
            std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| {
                stat.rsplit_once(") ")
                    .and_then(|(_, rest)| rest.split_whitespace().nth(1)?.parse::<u32>().ok())
                    == Some(parent)
            })
        })
        .collect()
}

/// An egress switch of two ports, `a.sock` and `b.sock`, in `dir`.
fn start_egress(dir: &Path) -> Child {
    let mut child = Command::new(env!("CARGO_BIN_EXE_pontoon"))
        .args(["__switch", "test", "wan"])
        .arg(dir)
        .args(["--egress", "10.30.0.0/24"])
        .arg("--")
        .args([dir.join("a.sock"), dir.join("b.sock")])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // The pidfile is written once the gateway has started.
    let pidfile = dir.join("wan.pid");
    let deadline = Instant::now() + WAIT;
    while std::fs::read_to_string(&pidfile).map_or(true, |text| text.trim().is_empty()) {
        if let Some(status) = child.try_wait().unwrap() {
            let mut error = String::new();
            std::io::Read::read_to_string(child.stderr.as_mut().unwrap(), &mut error).unwrap();
            panic!("the switch exited with {status}: {error}");
        }
        assert!(Instant::now() < deadline, "the switch never started");
        std::thread::sleep(Duration::from_millis(20));
    }
    child
}

const MAC_A: [u8; 6] = [2, 0, 0, 0, 0, 0xa];
const IP_A: [u8; 4] = [10, 30, 0, 2];
const IP_B: [u8; 4] = [10, 30, 0, 3];

/// What a VM sees of either gateway: `.254` answers ARP for itself alone,
/// and DNS sent to it comes back from the host's resolver, to the asker.
fn assert_gateway_is_254(dir: &Path, a: &UnixDatagram, b: &UnixDatagram) {
    let switch = dir.join("wan.sock");
    a.send_to(&arp_request((MAC_A, IP_A), GATEWAY_IP), &switch)
        .unwrap();
    let reply = all_received(a, Duration::from_millis(500));
    assert!(
        reply.iter().any(|frame| frame[0..6] == MAC_A
            && frame[6..12] == GATEWAY_MAC
            && frame[20..22] == [0, 2]
            && frame[28..32] == GATEWAY_IP),
        "the gateway answers ARP for .254: {reply:02x?}"
    );
    assert!(
        received(b).is_some(),
        "the broadcast request also floods to the other VM"
    );

    a.send_to(&arp_request((MAC_A, IP_A), IP_B), &switch)
        .unwrap();
    assert!(
        all_received(a, Duration::from_millis(500))
            .iter()
            .all(|frame| frame[6..12] != GATEWAY_MAC),
        "the gateway never answers for another VM's address"
    );
    while received(b).is_some() {}

    a.send_to(&dns_query(MAC_A, IP_A, 0x5a5a), &switch).unwrap();
    let answers = all_received(a, Duration::from_secs(3));
    assert!(
        answers.iter().any(|frame| frame.len() > 44
            && frame[0..6] == MAC_A
            && frame[23] == 17
            && frame[26..30] == GATEWAY_IP
            && frame[34..36] == 53_u16.to_be_bytes()
            && frame[42..44] == 0x5a5a_u16.to_be_bytes()),
        "DNS to .254 is answered through the host's resolver: {answers:02x?}"
    );
    assert_eq!(received(b), None, "the answer goes to the asker alone");
}

/// Whether `frame` is ICMP destination unreachable of `code` from the gateway to VM A.
fn is_unreachable(frame: &[u8], code: u8) -> bool {
    frame.len() > 36
        && frame[0..6] == MAC_A
        && frame[23] == 1
        && frame[26..30] == GATEWAY_IP
        && frame[34..36] == [3, code]
}

#[test]
fn an_egress_switch_is_its_own_gateway_at_254_and_answers_what_it_does_not_carry() {
    if std::fs::read_to_string("/etc/resolv.conf").map_or(true, |text| !text.contains("nameserver"))
    {
        println!("skipped: needs a nameserver on the host");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (port(dir.path(), "a.sock"), port(dir.path(), "b.sock"));
    let mut child = start_egress(dir.path());
    assert_eq!(
        children(child.id()),
        [] as [u32; 0],
        "the gateway is no other process"
    );
    assert_gateway_is_254(dir.path(), &a, &b);

    let switch = dir.path().join("wan.sock");
    // Another VM's address through the gateway, a private network and the
    // link-local metadata address: each denied, and said so.
    for denied in [IP_B, [192, 168, 250, 1], [169, 254, 169, 254]] {
        a.send_to(&udp(MAC_A, IP_A, (denied, 9), b"denied"), &switch)
            .unwrap();
        let answers = all_received(&a, Duration::from_millis(500));
        assert!(
            answers.iter().any(|frame| is_unreachable(frame, 13)),
            "{denied:?} is answered as administratively prohibited: {answers:02x?}"
        );
    }
    a.send_to(&udp(MAC_A, IP_A, (GATEWAY_IP, 123), b"not dns"), &switch)
        .unwrap();
    let answers = all_received(&a, Duration::from_millis(500));
    assert!(
        answers.iter().any(|frame| is_unreachable(frame, 3)),
        ".254 serves DNS and nothing else: {answers:02x?}"
    );
    assert_eq!(received(&b), None, "none of it reached the other VM");

    child.kill().unwrap();
    child.wait().unwrap();
}

#[test]
fn a_switch_exits_once_its_socket_is_removed_and_a_second_one_fails() {
    let dir = tempfile::tempdir().unwrap();
    let mut first = start(dir.path(), &["a.sock"]);
    let mut second = Command::new(env!("CARGO_BIN_EXE_pontoon"))
        .args(["__switch", "test", "lan"])
        .arg(dir.path())
        .args(["--", "/nowhere.sock"])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let status = second.wait().unwrap();
    assert!(
        !status.success(),
        "a second switch fails rather than replace the running one"
    );
    assert!(dir.path().join("lan.sock").exists());

    std::fs::remove_file(dir.path().join("lan.sock")).unwrap();
    let deadline = Instant::now() + WAIT;
    loop {
        if let Some(status) = first.try_wait().unwrap() {
            assert!(status.success(), "{status}");
            break;
        }
        assert!(Instant::now() < deadline, "the switch outlived its socket");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A full-size frame from `source` to `destination` of `flow`'s kind,
/// numbered `seq`: flow 0 is one non-IP flow, any other an IPv4 UDP flow of
/// its own.
fn numbered(destination: [u8; 6], source: [u8; 6], flow: u16, seq: u32, size: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(size);
    out.extend(destination);
    out.extend(source);
    if flow == 0 {
        out.extend([0x88, 0xb5]);
    } else {
        out.extend([0x08, 0x00]);
        // IPv4, no options; UDP from 10.30.0.254:53 to 10.30.0.2:flow.
        let total = u16::try_from(size - 14).unwrap();
        out.extend([0x45, 0]);
        out.extend(total.to_be_bytes());
        out.extend([0, 0, 0x40, 0, 64, 17, 0, 0, 10, 30, 0, 254, 10, 30, 0, 2]);
        out.extend(53_u16.to_be_bytes());
        out.extend(flow.to_be_bytes());
        out.extend((total - 20).to_be_bytes());
        out.extend([0, 0]);
    }
    out.extend(flow.to_be_bytes());
    out.extend(seq.to_be_bytes());
    out.resize(size, 0x5a);
    out
}

/// The flow and number [`numbered`] gave a frame.
fn number(frame: &[u8]) -> (u16, u32) {
    let at = if frame[12..14] == [0x88, 0xb5] {
        14
    } else {
        42
    };
    (
        u16::from_be_bytes(frame[at..at + 2].try_into().unwrap()),
        u32::from_be_bytes(frame[at + 2..at + 6].try_into().unwrap()),
    )
}

/// A switch with its log captured, for [`stop`].
fn start_logged(dir: &Path, ports: &[&str]) -> Child {
    let mut command = Command::new(env!("CARGO_BIN_EXE_pontoon"));
    command
        .args(["__switch", "test", "lan"])
        .arg(dir)
        .arg("--")
        .args(ports.iter().map(|name| dir.join(name)))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let child = command.spawn().unwrap();
    let deadline = Instant::now() + WAIT;
    while !dir.join("lan.sock").exists() {
        assert!(
            Instant::now() < deadline,
            "the switch never bound its socket"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    child
}

/// Remove the switch's socket, so it reports its drops and exits, and
/// return its log.
fn stop(dir: &Path, mut child: Child) -> String {
    std::fs::remove_file(dir.join("lan.sock")).unwrap();
    let mut log = String::new();
    std::io::Read::read_to_string(child.stderr.as_mut().unwrap(), &mut log).unwrap();
    assert!(child.wait().unwrap().success(), "{log}");
    log
}

/// The switch's last count of drops toward VMs for `why`, from its `log`.
fn dropped(log: &str, why: &str) -> u64 {
    log.lines()
        .rev()
        .find_map(|line| {
            let (before, _) = line.split_once(&format!(" ({why})"))?;
            before.rsplit(' ').next()?.parse().ok()
        })
        .unwrap_or(0)
}

/// Every frame `socket` holds now, waiting for more up to `idle`.
fn drain(socket: &UnixDatagram, idle: Duration) -> Vec<Vec<u8>> {
    socket.set_read_timeout(Some(idle)).unwrap();
    let mut buffer = vec![0_u8; 2048];
    let mut frames = Vec::new();
    while let Ok(length) = socket.recv(&mut buffer) {
        frames.push(buffer[..length].to_vec());
    }
    frames
}

/// Two ports, `b`'s address learned, so `a`'s frames to it go to it alone.
fn pair(dir: &Path, switch: &Path) -> (UnixDatagram, UnixDatagram) {
    let (a, b) = (port(dir, "a.sock"), port(dir, "b.sock"));
    b.send_to(&frame([0xff; 6], MAC_B, b"hello"), switch)
        .unwrap();
    assert!(received(&a).is_some());
    (a, b)
}

const MAC_B: [u8; 6] = [2, 0, 0, 0, 0, 0xb];
const MAC_C: [u8; 6] = [2, 0, 0, 0, 0, 0xc];

/// The bug this guards against: a burst toward a guest that is not reading
/// for a moment. A Unix datagram socket fits about 93 full-size frames in
/// flight; the switch used to drop the rest, and with them DNS replies
/// the gateway sent among a download's frames.
#[test]
fn a_burst_toward_a_port_that_reads_late_arrives_whole_and_in_order() {
    let dir = tempfile::tempdir().unwrap();
    let child = start_logged(dir.path(), &["a.sock", "b.sock"]);
    let switch = dir.path().join("lan.sock");
    let (a, b) = pair(dir.path(), &switch);

    // 3 MB at once, while b reads nothing.
    let sent = 2000;
    for seq in 0..sent {
        a.send_to(&numbered(MAC_B, MAC_A, 0, seq, 1514), &switch)
            .unwrap();
    }
    std::thread::sleep(Duration::from_millis(300));
    let frames = drain(&b, Duration::from_millis(500));
    let numbers: Vec<u32> = frames.iter().map(|frame| number(frame).1).collect();
    assert_eq!(
        numbers.len(),
        2000,
        "b got {} of {sent} frames",
        numbers.len()
    );
    assert!(numbers.iter().copied().eq(0..sent), "out of order");
    let log = stop(dir.path(), child);
    assert!(!log.contains("dropped"), "{log}");
}

/// Past its bound a port's queue gives up frames from its longest flow,
/// counted, while a small flow behind it, such as DNS, loses nothing.
#[test]
fn an_overflowing_port_drops_from_its_longest_flow_and_counts_it() {
    let dir = tempfile::tempdir().unwrap();
    let child = start_logged(dir.path(), &["a.sock", "b.sock"]);
    let switch = dir.path().join("lan.sock");
    let (a, b) = pair(dir.path(), &switch);

    // About 12 MB of one flow, past the 8 MiB bound, with 40 small
    // datagrams of flows of their own among it, while b reads nothing.
    let bulk = 8000;
    for seq in 0..bulk {
        a.send_to(&numbered(MAC_B, MAC_A, 0, seq, 1514), &switch)
            .unwrap();
        if seq % 200 == 0 {
            let flow = u16::try_from(1000 + seq / 200).unwrap();
            a.send_to(&numbered(MAC_B, MAC_A, flow, seq, 90), &switch)
                .unwrap();
        }
    }
    std::thread::sleep(Duration::from_millis(300));
    let frames = drain(&b, Duration::from_millis(500));
    let small = frames.iter().filter(|frame| number(frame).0 != 0).count();
    let big = frames.len() - small;
    assert_eq!(small, 40, "every small flow's datagram arrives");
    let log = stop(dir.path(), child);
    let over = dropped(&log, "queue over its bound");
    assert!(over > 0, "{log}");
    assert_eq!(
        big as u64 + over,
        u64::from(bulk),
        "every bulk frame arrived or was counted: {log}"
    );
}

/// A port that takes nothing holds up no other: c gets everything a sends
/// it while b never reads, and what b could not take is counted.
#[test]
fn a_stuck_port_stalls_no_other_and_its_drops_are_counted() {
    let dir = tempfile::tempdir().unwrap();
    let child = start_logged(dir.path(), &["a.sock", "b.sock", "c.sock"]);
    let switch = dir.path().join("lan.sock");
    // Before b's hello, which floods to c too: bound after it, c may or may
    // not be sent it.
    let c = port(dir.path(), "c.sock");
    let (a, b) = pair(dir.path(), &switch);
    c.send_to(&frame([0xff; 6], MAC_C, b"hello"), &switch)
        .unwrap();
    for socket in [&a, &b, &c] {
        while received(socket).is_some() {}
    }

    let reader = std::thread::spawn(move || {
        let mut got = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut buffer = vec![0_u8; 2048];
        c.set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        while got.len() < 4000 && Instant::now() < deadline {
            if let Ok(length) = c.recv(&mut buffer) {
                got.push(number(&buffer[..length]).1);
            }
        }
        got
    });
    for seq in 0..4000 {
        a.send_to(&numbered(MAC_B, MAC_A, 0, seq, 1514), &switch)
            .unwrap();
        a.send_to(&numbered(MAC_C, MAC_A, 0, seq, 1514), &switch)
            .unwrap();
        if seq == 2000 {
            // Past the stall, b's frames are dropped on arrival.
            std::thread::sleep(Duration::from_millis(1500));
        }
    }
    let got = reader.join().unwrap();
    assert!(
        got.iter().copied().eq(0..4000),
        "c got {} frames",
        got.len()
    );
    let log = stop(dir.path(), child);
    assert!(dropped(&log, "stalled") > 0, "{log}");
    drop(b);
}

#[test]
fn a_running_switch_is_found_though_an_allowed_name_no_longer_resolves() {
    let runtime = tempfile::tempdir().unwrap();
    let config = tempfile::tempdir().unwrap();
    let path = config.path().join("pontoon.yml");
    std::fs::write(
        &path,
        "networks:\n  lan: {subnet: 10.30.0.0/24, allow: ['gone.invalid:443']}\n\
         services:\n  a:\n    layers: [base]\n    networks: {lan: {}}\n",
    )
    .unwrap();
    let mut env = pontoon::environ::Environ::default();
    env.set("XDG_RUNTIME_DIR", runtime.path().to_str().unwrap());
    let compose = pontoon::compose::Compose::load(&path, &env, &mut Vec::new()).unwrap();
    let project = pontoon::project::Project::new(compose, Some("test"), &env).unwrap();
    assert!(
        project.switch_options("lan").is_err(),
        "the name must not resolve for this test to mean anything"
    );
    let dir = project.net_dir().unwrap();
    std::fs::create_dir_all(&dir).unwrap();
    let mut child = start(&dir, &["a.sock"]);
    let deadline = Instant::now() + WAIT;
    while std::fs::read_to_string(dir.join("lan.pid")).map_or(true, |text| text.trim().is_empty()) {
        assert!(Instant::now() < deadline, "the switch never took its lock");
        std::thread::sleep(Duration::from_millis(20));
    }

    let found = project.switch_pid("lan");

    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(found, i32::try_from(child.id()).ok());
}

#[test]
fn a_segment_s_switch_takes_a_hangup_from_the_moment_it_holds_its_lock() {
    use std::io::BufRead as _;

    // A few times, for a switch that is slow to reach its lock. Each takes
    // up to the switch's tick: a hangup that arrives before the switch
    // waits is seen when that wait ends.
    for round in 0..3 {
        let dir = tempfile::tempdir().unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_pontoon"))
            .args(["__switch", "test", "seg"])
            .arg(dir.path())
            .arg("--segment")
            .arg(dir.path().join("registry"))
            .args(["web", "10.40.0.1:80", "52:54:00:00:00:01", "--"])
            .arg(dir.path().join("proxy.sock"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let pid = i32::try_from(child.id()).unwrap();
        let pidfile = dir.path().join("seg.pid");
        let deadline = Instant::now() + WAIT;
        // As an attach finds the switch to tell it of a new port.
        while pontoon::vmstate::lock_holder(&pidfile) != Some(pid) {
            assert!(Instant::now() < deadline, "the switch never took its lock");
            std::hint::spin_loop();
        }
        // SAFETY: kill takes plain integers; the process is this test's child.
        assert_eq!(unsafe { libc::kill(pid, libc::SIGHUP) }, 0);

        let reloaded = std::io::BufReader::new(child.stderr.take().unwrap())
            .lines()
            .map_while(Result::ok)
            .any(|line| line.ends_with(" attachments"));

        child.kill().ok();
        let status = child.wait().unwrap();
        assert!(
            reloaded,
            "round {round}: the hangup ended the switch ({status}) instead of reloading it"
        );
    }
}
