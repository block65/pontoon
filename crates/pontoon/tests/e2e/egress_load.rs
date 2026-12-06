//! Load on the built-in egress gateway, with real VMs: slow readers, a
//! stopped VM, a thousand connections, a flood, and one fast flow. The
//! VMs reach a server on the host's loopback ([`Server`]) through the
//! gateway's redirect hook, so no test needs the internet.
//!
//! Each test is ignored in the ordinary run: `just e2e-load` runs them.
//! Each prints its figures on lines that start `egress-load`.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::thread;
use std::time::{Duration, Instant};

use pontoon::switch::GATEWAY_MAC;

use crate::harness::{Range, UP_TIMEOUT};
use crate::load_server::Server;
use crate::pcap::{self, Sent};

const EXAMPLE: &str = "egress-load";
const SLOW: &str = "slow";
const OTHER: &str = "other";
const HALTED: &str = "halted";
const NETWORK: &str = "uplink";
/// A public address nothing answers at (TEST-NET-2), which the redirect
/// hook, or passt's own mapping, connects to the server on the host.
const SERVER: &str = "198.51.100.9";
/// The server's port on the host's loopback, when a free one will not do.
const ENV_PORT: &str = "PONTOON_E2E_LOAD_PORT";
/// The megabytes of one L1 to L3 download, in place of 64: a shorter run
/// while a test is being worked on.
const ENV_MEGABYTES: &str = "PONTOON_E2E_LOAD_MB";

/// A directory the captures the tests read are copied to, for a look at a
/// failure: the range's own are removed with it.
const ENV_KEEP: &str = "PONTOON_E2E_LOAD_KEEP";

/// `0` turns GRO off on the slow reader's interface, which a guest has on
/// by default: its drop counts are then of segments, not of GRO packets,
/// and the resend check also holds resends to [`RESENDS_A_DROP`].
const ENV_GRO: &str = "PONTOON_E2E_LOAD_GRO";
/// `passt` runs a test's load behind passt in place of the built-in
/// gateway, for a comparison: its figures are passt's, and the checks of
/// the built-in gateway's counters mean nothing then.
const ENV_GATEWAY: &str = "PONTOON_E2E_LOAD_GATEWAY";

const MIB: usize = 1 << 20;
/// What the slow reader reads at, over all its flows: 2 MB/s.
const SLOW_RATE: usize = 2_000_000;
/// L4's downloads.
const SMALL: usize = 4 * MIB;
/// The most times the data at one acknowledgement may be resent while the
/// acknowledgement stands: the replay when a window reopens, and a
/// retransmission timer that doubles from a second, which reaches its
/// seventh firing in two minutes. A sender that resends into every
/// reopened window of a guest short of memory was seen at thousands.
const REPEATS: u64 = 8;
/// Of a hundred resends, how many the guest may have held already: a
/// retransmission timer now and then fires on data whose acknowledgement
/// is on its way (1 in 9,769 in one run).
const UNNEEDED_PERCENT: u64 = 1;
/// With GRO off: resent segments allowed for each segment the guest counted as dropped.
const RESENDS_A_DROP: u64 = 3;
/// A lookup must be answered within this.
const LOOKUP_MS: f64 = 1000.0;
/// L2: the longest a download may be idle with its window open.
const IDLE: f64 = 5.0;
/// L3: the most frames the switch may give up for the stopped VM. The
/// stream gate lets 64 KiB of the gateway's segments queue for a port, 44
/// frames, and the runs gave 44 to 46; without the gate it was 994.
const STOPPED_DROPS: u64 = 100;
/// L3: when the VM is stopped, and for how long.
const STOP_AFTER: Duration = Duration::from_secs(30);
const STOPPED_FOR: Duration = Duration::from_secs(30);
/// L5's connections, how long they are held, and how long nothing is open
/// before the switch's memory is read again.
const CONNECTIONS: usize = 1000;
const HOLD: u64 = 20;
const SETTLE: Duration = Duration::from_secs(30);
const L5_PEAK_KB: u64 = 96 * 1024;
const L5_DRIFT_KB: u64 = 2 * 1024;
/// The memory one switch's connections may hold in buffers: `MEMORY` in
/// the gateway. L5's variant with data in every ring is bounded by it.
const ACCOUNT_KB: u64 = 128 * 1024;
/// L6 and L8: one unthrottled download.
const FAST: usize = 1024 * MIB;
/// L8: the buffer sizes whose throughput is recorded beside the default's.
const BUFFERS: [usize; 2] = [32 << 10, 256 << 10];

/// The range, its server, and where the VMs find the server.
struct Load {
    range: Range,
    server: Server,
    redirect: String,
    /// Where the passt wrapper is, when the load runs behind passt.
    _passt: Option<tempfile::TempDir>,
}

impl Load {
    /// The example up behind the built-in gateway, with the server
    /// reachable; `None` on a host that cannot run VMs.
    fn up() -> Option<Self> {
        let port = std::env::var(ENV_PORT)
            .ok()
            .map_or(0, |port| port.parse().expect("a port number"));
        let server = Server::start(port);
        let redirect = format!("{SERVER}:{0}=127.0.0.1:{0}", server.port);
        let passt = std::env::var(ENV_GATEWAY)
            .is_ok_and(|gateway| gateway == "passt")
            .then(|| tempfile::tempdir().expect("a directory for the passt wrapper"));
        let wrapper = passt
            .as_ref()
            .map(|dir| passt_with_the_server_mapped(dir.path()));
        let env: Vec<(&str, &str)> = match &wrapper {
            Some(wrapper) => vec![
                ("PONTOON_GATEWAY", "passt"),
                ("PONTOON_PASST", wrapper.to_str().expect("a path")),
            ],
            None => vec![("PONTOON_EGRESS_REDIRECT", &redirect)],
        };
        let range = Range::up_with(EXAMPLE, &env)?;
        if !gro() {
            range.exec(SLOW, "python3 /opt/load/gro_off.py eth0");
        }
        println!(
            "egress-load: {SLOW} has GRO {}, tcp_mem {}",
            if gro() { "on" } else { "off" },
            range.exec(SLOW, "cat /proc/sys/net/ipv4/tcp_mem")
        );
        Some(Self {
            range,
            server,
            redirect,
            _passt: passt,
        })
    }

    fn url(&self, kind: &str, length: usize) -> String {
        format!("http://{SERVER}:{}/{kind}/{length}", self.server.port)
    }
}

/// Whether the slow reader keeps GRO, as a guest has it.
fn gro() -> bool {
    std::env::var(ENV_GRO).map_or(true, |gro| gro != "0")
}

/// Megabytes of one download of L1 to L3.
fn megabytes() -> usize {
    std::env::var(ENV_MEGABYTES)
        .ok()
        .map_or(64, |megabytes| megabytes.parse().expect("megabytes"))
}

/// `key=`'s value in a line of `key=value` words.
fn field<T: std::str::FromStr>(line: &str, key: &str) -> Option<T> {
    line.split_whitespace()
        .find_map(|word| word.strip_prefix(key)?.strip_prefix('='))
        .and_then(|value| value.parse().ok())
}

/// One download as `dl.sh` reports it.
#[derive(Debug)]
struct Download {
    exit: i32,
    size: usize,
    sha256: String,
}

/// A command running detached in a VM: the agent runs one `pontoon exec`
/// at a time for each VM, so what runs for long runs beside it.
struct Job<'a> {
    r: &'a Range,
    vm: &'a str,
    name: &'static str,
}

/// Start `command` in `vm` and return at once.
fn start<'a>(r: &'a Range, vm: &'a str, name: &'static str, command: &str) -> Job<'a> {
    r.exec(
        vm,
        &format!(
            "cat > /tmp/{name}.sh <<'END_OF_JOB'\n{command}\nEND_OF_JOB\nrm -f /tmp/{name}.rc\n\
             setsid sh -c 'sh /tmp/{name}.sh > /tmp/{name}.out 2>&1; echo $? > /tmp/{name}.rc' \
             > /dev/null 2>&1 < /dev/null &"
        ),
    );
    Job { r, vm, name }
}

impl Job<'_> {
    fn done(&self) -> bool {
        self.r
            .exec_status(self.vm, &format!("test -f /tmp/{}.rc", self.name))
            .0
            == 0
    }

    /// What the command printed, once it has ended, which it has `seconds` to do.
    fn wait(self, seconds: u64) -> String {
        let started = Instant::now();
        while !self.done() {
            assert!(
                started.elapsed().as_secs() < seconds,
                "{} on {} still runs after {seconds} s",
                self.name,
                self.vm
            );
            thread::sleep(Duration::from_secs(2));
        }
        self.r.exec(self.vm, &format!("cat /tmp/{}.out", self.name))
    }
}

/// Start `flows` parallel downloads of `url` in `vm`, each reading `rate`
/// bytes a second (0: as fast as it can), given `seconds` to finish.
fn start_downloads<'a>(
    r: &'a Range,
    vm: &'a str,
    flows: usize,
    rate: usize,
    url: &str,
    seconds: u64,
) -> Job<'a> {
    start(
        r,
        vm,
        "dl",
        &format!("sh /opt/load/dl.sh dl {flows} {rate} {url} {seconds}"),
    )
}

/// The downloads `dl.sh` reported in `out`.
fn downloads(vm: &str, out: &str) -> Vec<Download> {
    for error in out.lines().filter(|line| line.starts_with("error:")) {
        println!("egress-load {vm}: curl {error}");
    }
    out.lines()
        .filter(|line| line.starts_with("flow="))
        .map(|line| Download {
            exit: field(line, "exit").unwrap_or(-1),
            size: field(line, "size").unwrap_or(0),
            sha256: field(line, "sha256").unwrap_or_default(),
        })
        .collect()
}

/// Every one of `flows` downloads ended cleanly with the whole body.
fn assert_whole(downloads: &[Download], flows: usize, length: usize, sha256: &str) {
    let bad: Vec<&Download> = downloads
        .iter()
        .filter(|download| {
            download.exit != 0 || download.size != length || download.sha256 != sha256
        })
        .collect();
    assert!(
        downloads.len() == flows && bad.is_empty(),
        "{} of {flows} downloads reported, {} not whole (want exit 0, {length} bytes, {sha256}): {bad:?}",
        downloads.len(),
        bad.len()
    );
}

/// The seconds `flows` downloads of `length` bytes get at `rate` bytes a
/// second each: half as long again, and a minute.
fn budget(length: usize, rate: usize) -> u64 {
    (length / rate * 3 / 2 + 60) as u64
}

/// What `probe.py` saw.
#[derive(Debug, Clone, Copy)]
struct Lookups {
    sent: u64,
    answered: u64,
    slow: u64,
    worst_ms: f64,
}

const PROBE_STOP: &str = "/tmp/probe-stop";

/// Start a lookup a second from `vm`, until [`stop_lookups`] or for `seconds` at most.
fn start_lookups<'a>(load: &'a Load, vm: &'a str, seconds: u64) -> Job<'a> {
    start(
        &load.range,
        vm,
        "probe",
        &format!(
            "rm -f {PROBE_STOP}; python3 /opt/load/probe.py {SERVER} {} {PROBE_STOP} {seconds}",
            load.server.port
        ),
    )
}

/// What `vm`'s probe printed in `out`.
fn lookups(vm: &str, out: &str) -> Lookups {
    let summary = out.lines().last().unwrap_or_default();
    let lost: Vec<&str> = out.lines().filter(|line| line.ends_with("lost")).collect();
    if !lost.is_empty() {
        println!("egress-load {vm}: lookups lost: {lost:?}");
    }
    Lookups {
        sent: field(summary, "lookups").unwrap_or_else(|| panic!("{vm}'s probe: {out}")),
        answered: field(summary, "answered").expect("answered"),
        slow: field(summary, "over_1s").expect("over_1s"),
        worst_ms: field(summary, "max_ms").expect("max_ms"),
    }
}

fn stop_lookups(r: &Range, vms: &[&str]) {
    for vm in vms {
        r.exec(vm, &format!("touch {PROBE_STOP}"));
    }
}

/// Every lookup of `vm` was answered within a second, and there were some.
fn assert_answered(vm: &str, seen: Lookups) {
    assert!(
        seen.sent > 0 && seen.answered == seen.sent && seen.slow == 0 && seen.worst_ms <= LOOKUP_MS,
        "{vm}: {} of {} lookups answered, {} after more than 1 s, the slowest in {} ms",
        seen.answered,
        seen.sent,
        seen.slow,
        seen.worst_ms
    );
}

/// Segments `vm`'s TCP has dropped on receipt since boot: `TCPRcvQDrop`,
/// and with it what the guest dropped for its other reasons (out of order
/// past its queue, at a zero window, at its backlog).
#[derive(Debug, Clone, Copy, Default)]
struct GuestDrops {
    receive_queue: u64,
    all: u64,
    /// Times its TCP came under memory pressure, and what it pruned for it.
    pressures: u64,
    prunes: u64,
    pruned: u64,
}

fn guest_drops(r: &Range, vm: &str) -> GuestDrops {
    let netstat = r.exec(vm, "cat /proc/net/netstat");
    let mut lines = netstat.lines().filter(|line| line.starts_with("TcpExt:"));
    let (names, values) = (
        lines.next().expect("TcpExt names"),
        lines.next().expect("TcpExt values"),
    );
    let of = |name: &str| -> u64 {
        names
            .split_whitespace()
            .zip(values.split_whitespace())
            .find_map(|(key, value)| (key == name).then(|| value.parse().expect("a count")))
            .unwrap_or(0)
    };
    let receive_queue = of("TCPRcvQDrop");
    GuestDrops {
        receive_queue,
        all: receive_queue + of("TCPOFODrop") + of("TCPZeroWindowDrop") + of("TCPBacklogDrop"),
        pressures: of("TCPMemoryPressures"),
        prunes: of("PruneCalled"),
        pruned: of("RcvPruned"),
    }
}

impl GuestDrops {
    fn since(self, before: Self) -> Self {
        Self {
            receive_queue: self.receive_queue - before.receive_queue,
            all: self.all - before.all,
            pressures: self.pressures - before.pressures,
            prunes: self.prunes - before.prunes,
            pruned: self.pruned - before.pruned,
        }
    }
}

/// What the gateway sent `vm`, from the VM's capture, which is copied to
/// [`ENV_KEEP`]'s directory when that is set.
fn sent_to(r: &Range, vm: &str) -> Sent {
    let capture = r.capture(vm, NETWORK);
    if let Some(keep) = std::env::var_os(ENV_KEEP).filter(|keep| !keep.is_empty()) {
        let kept = std::path::Path::new(&keep).join(format!("{vm}-{NETWORK}.pcap"));
        fs::copy(&capture, &kept).unwrap_or_else(|error| panic!("{}: {error}", kept.display()));
    }
    pcap::sent_by(&capture, GATEWAY_MAC)
}

/// The pcap check: every resent segment carried data the guest was given,
/// inside a window it had advertised, and did not keep. None had its first
/// copy lost on the way, at most [`UNNEEDED_PERCENT`] in a hundred were of
/// data the guest said it held, nothing was sent past the guest's windows,
/// the same data was not resent more than [`REPEATS`] times with no
/// acknowledgement between, and a guest that counted no drop saw no resend. With GRO off the guest counts segments, and the resends are
/// also held to [`RESENDS_A_DROP`] for each.
fn assert_resends(test: &str, vm: &str, sent: &Sent, drops: GuestDrops) {
    let needed = sent.resent_segments - sent.lost - sent.unneeded;
    println!(
        "egress-load {test}: {vm} was sent {} segments, {} bytes on {} flows; resent {} segments, \
         {} bytes ({:.3} % of bytes sent): {needed} of data the guest dropped, {} lost on the way, \
         {} the guest already held; {} past its window; most repeats at one acknowledgement {}; \
         {} repeated window probes; guest drops {} \
         (TCPRcvQDrop {}), TCPMemoryPressures {}, PruneCalled {}, RcvPruned {}",
        sent.segments,
        sent.bytes,
        sent.flows,
        sent.resent_segments,
        sent.resent_bytes,
        sent.resent_share(),
        sent.lost,
        sent.unneeded,
        sent.beyond,
        sent.most_repeats,
        sent.probes,
        drops.all,
        drops.receive_queue,
        drops.pressures,
        drops.prunes,
        drops.pruned,
    );
    assert!(
        sent.flows > 0,
        "{vm}'s capture holds no data from the gateway"
    );
    assert_eq!(
        (sent.lost, sent.beyond),
        (0, 0),
        "{vm}: segments resent whose first copy never reached it, and segments sent past its window"
    );
    assert!(
        sent.unneeded * 100 <= sent.resent_segments * UNNEEDED_PERCENT,
        "{vm}: {} of {} resent segments were of data it already held",
        sent.unneeded,
        sent.resent_segments
    );
    assert!(
        sent.most_repeats <= REPEATS,
        "{vm}: the data at one acknowledgement was resent {} times while it stood",
        sent.most_repeats
    );
    assert!(
        needed == 0 || drops.all > 0,
        "{vm}: {needed} segments resent, and the guest counted no drop"
    );
    if !gro() {
        assert!(
            sent.resent_segments <= RESENDS_A_DROP * drops.all,
            "{vm}: {} segments resent for {} the guest dropped: more than {RESENDS_A_DROP} a drop",
            sent.resent_segments,
            drops.all
        );
    }
}

/// What the switch counted, from its log.
#[derive(Debug, Default)]
struct Counted {
    overflow: u64,
    stalled: u64,
    over_budget: u64,
    held: u64,
    answers_dropped: u64,
}

/// The number that ends just before `phrase` in the last line of `log` holding it; 0 with no such line.
fn before(log: &str, phrase: &str) -> u64 {
    log.lines()
        .rev()
        .find_map(|line| line.split(phrase).next().filter(|_| line.contains(phrase)))
        .and_then(|head| {
            head.rsplit(|c: char| !c.is_ascii_digit())
                .next()?
                .parse()
                .ok()
        })
        .unwrap_or(0)
}

/// Take the range down, which makes the switch write its counts, and read them.
fn counted(r: &Range) -> Counted {
    r.pontoon(&["down"]);
    let log = fs::read_to_string(r.state_dir.join(".net/uplink.log")).expect("the switch's log");
    for line in log
        .lines()
        .filter(|line| line.contains("dropped") || line.contains("did not carry"))
    {
        println!("egress-load {line}");
    }
    Counted {
        overflow: before(&log, " (queue over its bound)"),
        stalled: before(&log, " (stalled)"),
        over_budget: before(&log, " (over a budget)"),
        held: before(&log, " frames a VM had no room for"),
        answers_dropped: before(&log, " answers;"),
    }
}

/// L1's and L2's load: `flows` downloads into the slow reader at 2 MB/s
/// in all, with a lookup a second from it and from another VM.
struct SlowReader {
    downloads: Vec<Download>,
    slow: Lookups,
    other: Lookups,
    drops: GuestDrops,
}

fn slow_reader(load: &Load, flows: usize, length: usize) -> SlowReader {
    let r = &load.range;
    let rate = SLOW_RATE / flows;
    let seconds = budget(length, rate);
    let before = guest_drops(r, SLOW);
    let slow = start_lookups(load, SLOW, seconds);
    let other = start_lookups(load, OTHER, seconds);
    let out =
        start_downloads(r, SLOW, flows, rate, &load.url("len", length), seconds).wait(seconds + 30);
    stop_lookups(r, &[SLOW, OTHER]);
    SlowReader {
        downloads: downloads(SLOW, &out),
        slow: lookups(SLOW, &slow.wait(30)),
        other: lookups(OTHER, &other.wait(30)),
        drops: guest_drops(r, SLOW).since(before),
    }
}

/// L1 and L2: `flows` parallel 64 MB downloads to a VM reading at 2 MB/s,
/// a lookup each second from that VM and from a second one.
fn slow_reader_test(test: &'static str, flows: usize, idle: Option<f64>) {
    let Some(mut load) = Load::up() else {
        return;
    };
    let length = megabytes() * MIB;
    let (_, sha256) = load.server.body(length);
    let started = Instant::now();
    let ran = slow_reader(&load, flows, length);
    println!(
        "egress-load {test}: {flows} downloads of {length} bytes in {:.0} s; lookups {SLOW} {}/{} \
         (slowest {:.1} ms), {OTHER} {}/{} (slowest {:.1} ms)",
        started.elapsed().as_secs_f64(),
        ran.slow.answered,
        ran.slow.sent,
        ran.slow.worst_ms,
        ran.other.answered,
        ran.other.sent,
        ran.other.worst_ms,
    );
    let counted = counted(&load.range);
    let sent = sent_to(&load.range, SLOW);
    println!(
        "egress-load {test}: longest idle with the window open {:.3} s; dead flows {}; {counted:?}",
        sent.longest_idle, sent.dead
    );
    let range = &mut load.range;
    range.check("every lookup is answered within 1 s", |_| {
        assert_answered(SLOW, ran.slow);
        assert_answered(OTHER, ran.other);
    });
    range.check("every download is byte-exact", |_| {
        assert_whole(&ran.downloads, flows, length, &sha256);
    });
    range.check("the overflow, stall and refusal counters are zero", |_| {
        assert_eq!(
            (
                counted.overflow,
                counted.stalled,
                counted.over_budget,
                counted.held,
                counted.answers_dropped
            ),
            (0, 0, 0, 0, 0),
            "{counted:?}"
        );
    });
    range.check("no resends beyond the guest's drops", |_| {
        assert_resends(test, SLOW, &sent, ran.drops);
    });
    if let Some(idle) = idle {
        range.check("no download is idle for more than 5 s", |_| {
            assert_eq!(sent.dead, 0, "flows idle until the capture ended");
            assert!(
                sent.longest_idle <= idle,
                "a download was idle {:.3} s with its window open",
                sent.longest_idle
            );
        });
    }
    load.range.finish();
}

#[test]
#[ignore = "a load test: just e2e-load"]
fn l1_six_downloads_to_a_slow_reader() {
    slow_reader_test("L1", 6, None);
}

#[test]
#[ignore = "a load test: just e2e-load"]
fn l2_thirty_downloads_to_a_slow_reader() {
    slow_reader_test("L2", 30, Some(IDLE));
}

/// A stopped process, continued when this is dropped whatever happened since.
struct Stopped(i32);

impl Stopped {
    fn stop(pid: i32) -> Self {
        // SAFETY: kill(2) on the pid of this range's QEMU, read from its pidfile.
        assert_eq!(
            unsafe { libc::kill(pid, libc::SIGSTOP) },
            0,
            "SIGSTOP to {pid}"
        );
        Self(pid)
    }
}

impl Drop for Stopped {
    fn drop(&mut self) {
        // SAFETY: as in `stop`.
        unsafe {
            libc::kill(self.0, libc::SIGCONT);
        }
    }
}

/// L3: a third VM is stopped mid-download for 30 s and continued; the
/// other two meet L1 throughout, and the stopped VM's downloads finish
/// byte-exact with none of its flows reset.
#[test]
#[ignore = "a load test: just e2e-load"]
fn l3_a_stopped_vm_holds_no_one_else_back() {
    const FLOWS: usize = 6;
    // The stopped VM's downloads are slow at the server's end, not the
    // VM's: its windows are open when it stops, so data keeps arriving for
    // it and the switch has frames to give up. A VM that reads slowly has
    // its windows shut, and what is on its way when it stops waits in its
    // socket. 1 MB/s a flow and 64 MiB, whatever the others download, so
    // the stop falls in the middle.
    const HALTED_RATE: usize = 1_000_000;
    const HALTED_LENGTH: usize = 64 * MIB;
    let Some(mut load) = Load::up() else {
        return;
    };
    let length = megabytes() * MIB;
    let (_, sha256) = load.server.body(length);
    let (_, halted_sha256) = load.server.body(HALTED_LENGTH);
    let seconds = budget(HALTED_LENGTH, HALTED_RATE) + STOPPED_FOR.as_secs();
    let url = format!("{}/{HALTED_RATE}", load.url("paced", HALTED_LENGTH));
    let pid = load.range.pid(HALTED);
    let halted = start_downloads(&load.range, HALTED, FLOWS, 0, &url, seconds);
    // The stop and the continue, beside the running VMs' load.
    let stopper = thread::spawn(move || {
        thread::sleep(STOP_AFTER);
        let stopped = Stopped::stop(pid);
        println!("egress-load L3: {HALTED} stopped");
        thread::sleep(STOPPED_FOR);
        drop(stopped);
        println!("egress-load L3: {HALTED} continued");
    });
    let ran = slow_reader(&load, 6, length);
    stopper.join().expect("the stop and the continue");
    let halted = downloads(HALTED, &halted.wait(seconds + 30));
    println!(
        "egress-load L3: lookups {SLOW} {}/{} (slowest {:.1} ms), {OTHER} {}/{} (slowest {:.1} ms); \
         {HALTED} finished {} of {FLOWS} downloads",
        ran.slow.answered,
        ran.slow.sent,
        ran.slow.worst_ms,
        ran.other.answered,
        ran.other.sent,
        ran.other.worst_ms,
        halted.iter().filter(|download| download.exit == 0).count(),
    );
    let counted = counted(&load.range);
    let sent = sent_to(&load.range, SLOW);
    let sent_halted = sent_to(&load.range, HALTED);
    println!(
        "egress-load L3: {HALTED}: {} flows reset, {} dead, {} segments resent; {counted:?}",
        sent_halted.reset, sent_halted.dead, sent_halted.resent_segments
    );
    let range = &mut load.range;
    range.check("the running VMs' lookups are answered within 1 s", |_| {
        assert_answered(SLOW, ran.slow);
        assert_answered(OTHER, ran.other);
    });
    range.check("the running VM's downloads are byte-exact", |_| {
        assert_whole(&ran.downloads, 6, length, &sha256);
    });
    range.check("nothing overflowed and nothing was refused", |_| {
        assert_eq!(
            (counted.overflow, counted.over_budget),
            (0, 0),
            "{counted:?}"
        );
    });
    range.check("the running VM saw no resends beyond its drops", |_| {
        assert_resends("L3", SLOW, &sent, ran.drops);
    });
    range.check("the stopped VM's downloads finish byte-exact", |_| {
        assert_whole(&halted, FLOWS, HALTED_LENGTH, &halted_sha256);
    });
    range.check("no flow of the stopped VM is reset", |_| {
        assert_eq!(sent_halted.flows, FLOWS, "flows with data in its capture");
        assert_eq!(sent_halted.reset, 0, "flows reset");
    });
    range.check(
        "the stopped VM's drops are counted, and no more than the gate lets queue",
        |_| {
            assert!(
                (1..=STOPPED_DROPS).contains(&counted.stalled),
                "{counted:?}"
            );
        },
    );
    load.range.finish();
}

/// L4: 30 parallel close-delimited downloads (HTTP/1.0, no length) to the
/// slow reader; each ends with the full body and a clean end of stream.
#[test]
#[ignore = "a load test: just e2e-load"]
fn l4_close_delimited_downloads_end_whole() {
    const FLOWS: usize = 30;
    let Some(mut load) = Load::up() else {
        return;
    };
    let (_, sha256) = load.server.body(SMALL);
    let rate = SLOW_RATE / FLOWS;
    let before = guest_drops(&load.range, SLOW);
    let seconds = budget(SMALL, rate);
    let out = start_downloads(
        &load.range,
        SLOW,
        FLOWS,
        rate,
        &load.url("close", SMALL),
        seconds,
    )
    .wait(seconds + 30);
    let downloads = downloads(SLOW, &out);
    let drops = guest_drops(&load.range, SLOW).since(before);
    load.range.pontoon(&["down"]);
    let sent = sent_to(&load.range, SLOW);
    println!(
        "egress-load L4: {} of {FLOWS} downloads ended cleanly; {} flows reset",
        downloads
            .iter()
            .filter(|download| download.exit == 0)
            .count(),
        sent.reset
    );
    let range = &mut load.range;
    range.check("each download ends with the full body", |_| {
        assert_whole(&downloads, FLOWS, SMALL, &sha256);
    });
    range.check("each stream ends cleanly", |_| {
        assert_eq!(
            (sent.flows, sent.reset, sent.dead),
            (FLOWS, 0, 0),
            "{sent:?}"
        );
    });
    range.check("no resends beyond the guest's drops", |_| {
        assert_resends("L4", SLOW, &sent, drops);
    });
    load.range.finish();
}

/// The switch's pid, from `pontoon ps`.
fn switch_pid(r: &Range) -> i32 {
    let ps = r.report(&["ps"]);
    ps.lines()
        .find_map(|line| {
            line.trim()
                .strip_prefix(&format!("[{NETWORK}] switch pid="))?
                .split_whitespace()
                .next()?
                .parse()
                .ok()
        })
        .unwrap_or_else(|| panic!("`pontoon ps` names no switch:\n{ps}"))
}

/// A process's resident memory in kB and its open descriptors.
fn held(pid: i32) -> (u64, usize) {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).expect("the switch's status");
    let rss = status
        .lines()
        .find_map(|line| {
            line.strip_prefix("VmRSS:")?
                .split_whitespace()
                .next()?
                .parse()
                .ok()
        })
        .expect("VmRSS");
    let descriptors = fs::read_dir(format!("/proc/{pid}/fd"))
        .expect("the switch's descriptors")
        .count();
    (rss, descriptors)
}

/// One cycle of L5: the guest's connections opened, held and closed, and then nothing open.
#[derive(Debug)]
struct Cycle {
    opened: usize,
    failed: usize,
    /// The most the host's server had open at once.
    served: usize,
    peak_kb: u64,
    peak_descriptors: usize,
    after_kb: u64,
    after_descriptors: usize,
}

fn cycle(load: &Load, pid: i32, request: Option<&str>) -> Cycle {
    let r = &load.range;
    load.server.take_peak();
    let command = format!(
        "python3 /opt/load/hold.py {SERVER} {} {CONNECTIONS} {HOLD} {}",
        load.server.port,
        request.unwrap_or_default()
    );
    let guest = start(r, OTHER, "hold", &command);
    let started = Instant::now();
    let (mut peak_kb, mut peak_descriptors) = (0, 0);
    let mut checked = Instant::now();
    loop {
        let (rss, descriptors) = held(pid);
        peak_kb = peak_kb.max(rss);
        peak_descriptors = peak_descriptors.max(descriptors);
        thread::sleep(Duration::from_millis(250));
        if checked.elapsed() >= Duration::from_secs(2) {
            if guest.done() {
                break;
            }
            assert!(
                started.elapsed().as_secs() < HOLD + 120,
                "the guest's connections still run"
            );
            checked = Instant::now();
        }
    }
    let out = guest.wait(10);
    let served = load.server.take_peak();
    thread::sleep(SETTLE);
    let (after_kb, after_descriptors) = held(pid);
    Cycle {
        opened: field(&out, "opened").unwrap_or_else(|| panic!("hold.py: {out}")),
        failed: field(&out, "failed").expect("failed"),
        served,
        peak_kb,
        peak_descriptors,
        after_kb,
        after_descriptors,
    }
}

/// L5: 1000 connections held open, then closed, three times against one
/// switch; then once more with data held in every ring.
#[test]
#[ignore = "a load test: just e2e-load"]
fn l5_a_thousand_connections_and_their_memory() {
    let Some(mut load) = Load::up() else {
        return;
    };
    let pid = switch_pid(&load.range);
    // One connection first, so the baseline is a switch that has carried a flow.
    load.range.exec(
        OTHER,
        &format!("curl -sS -o /dev/null {}", load.url("len", 1)),
    );
    thread::sleep(Duration::from_secs(2));
    let (before_kb, before_descriptors) = held(pid);
    println!("egress-load L5: before: {before_kb} kB, {before_descriptors} descriptors");
    let cycles: Vec<Cycle> = (1..=3)
        .map(|number| {
            let cycle = cycle(&load, pid, None);
            println!("egress-load L5: cycle {number}: {cycle:?}");
            cycle
        })
        .collect();
    // REASON: kilobyte counts are far below 2^52.
    #[allow(clippy::cast_precision_loss)]
    let returned = (cycles[0].peak_kb - cycles[0].after_kb.min(cycles[0].peak_kb)) as f64 * 100.0
        / (cycles[0].peak_kb - before_kb.min(cycles[0].peak_kb)).max(1) as f64;
    println!(
        "egress-load L5: growth returned after the first close {returned:.1} %; after the third \
         close {} kB against {} kB after the first",
        cycles[2].after_kb, cycles[0].after_kb
    );
    let full = cycle(&load, pid, Some(&format!("/len/{MIB}")));
    println!("egress-load L5: with data held in every ring: {full:?}");
    let range = &mut load.range;
    range.check("every connection opens, in every cycle", |_| {
        for cycle in cycles.iter().chain([&full]) {
            assert_eq!(
                (cycle.opened, cycle.failed, cycle.served),
                (CONNECTIONS, 0, CONNECTIONS),
                "{cycle:?}"
            );
        }
    });
    range.check("the switch stays under 96 MiB while they are open", |_| {
        for cycle in &cycles {
            assert!(cycle.peak_kb < L5_PEAK_KB, "{cycle:?}");
        }
    });
    range.check(
        "at least 90 % of the growth is returned after close",
        |_| {
            assert!(returned >= 90.0, "{returned:.1} % of the growth returned");
        },
    );
    range.check(
        "the third cycle ends no higher than the first plus 2 MiB",
        |_| {
            assert!(
                cycles[2].after_kb <= cycles[0].after_kb + L5_DRIFT_KB,
                "{} kB after the third close, {} kB after the first",
                cycles[2].after_kb,
                cycles[0].after_kb
            );
        },
    );
    range.check("open sockets return to the starting count", |_| {
        for cycle in cycles.iter().chain([&full]) {
            assert!(
                cycle.peak_descriptors >= before_descriptors + CONNECTIONS,
                "{cycle:?}"
            );
            assert_eq!(cycle.after_descriptors, before_descriptors, "{cycle:?}");
        }
    });
    range.check(
        "with data in every ring the memory account bounds the growth",
        |_| {
            assert!(
                full.peak_kb <= before_kb + ACCOUNT_KB,
                "{} kB at the peak, {before_kb} kB before",
                full.peak_kb
            );
        },
    );
    load.range.finish();
}

/// Megabytes a second of one unthrottled download of `url`, [`FAST`] bytes, into `vm`.
fn fast(r: &Range, vm: &str, url: &str) -> f64 {
    let out = r.exec_timed(
        vm,
        "root",
        &format!(
            "curl -sS --max-time 300 -o /dev/null -w '%{{http_code}} %{{size_download}} %{{speed_download}}' {url}"
        ),
        330,
    );
    let words: Vec<&str> = out.split_whitespace().collect();
    assert!(
        words.len() == 3 && words[0] == "200" && words[1] == FAST.to_string(),
        "the download did not finish: {out}"
    );
    words[2].parse::<f64>().expect("a speed") / 1e6
}

/// L6: one VM sends frames to the gateway as fast as it can while
/// another downloads; the download keeps at least half its unloaded rate.
#[test]
#[ignore = "a load test: just e2e-load"]
fn l6_a_flood_from_one_vm_leaves_another_its_download() {
    const FLOOD_STOP: &str = "/tmp/flood-stop";
    let Some(mut load) = Load::up() else {
        return;
    };
    let before = guest_drops(&load.range, SLOW);
    let url = load.url("fast", FAST);
    let unloaded = fast(&load.range, SLOW, &url);
    let flood = start(
        &load.range,
        OTHER,
        "flood",
        &format!(
            "rm -f {FLOOD_STOP}; python3 /opt/load/flood.py {SERVER} {} {FLOOD_STOP} 400",
            load.server.port
        ),
    );
    // The flood is at its rate before the download starts.
    thread::sleep(Duration::from_secs(3));
    let loaded = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        fast(&load.range, SLOW, &url)
    }));
    load.range.exec(OTHER, &format!("touch {FLOOD_STOP}"));
    let flood = flood.wait(30);
    let drops = guest_drops(&load.range, SLOW).since(before);
    load.range.pontoon(&["down"]);
    let sent = sent_to(&load.range, SLOW);
    let frames: f64 = field(&flood, "sent").expect("the flood's count");
    let flood_seconds: f64 = field(&flood, "seconds").expect("the flood's length");
    let range = &mut load.range;
    range.check("the download keeps at least half its unloaded rate", |_| {
        let loaded = *loaded.as_ref().expect("the download under the flood");
        println!(
            "egress-load L6: {unloaded:.1} MB/s unloaded, {loaded:.1} MB/s ({:.0} %) under a flood \
             of {:.0} frames a second",
            loaded * 100.0 / unloaded,
            frames / flood_seconds
        );
        assert!(frames / flood_seconds > 1000.0, "the flood was no flood");
        assert!(
            loaded >= unloaded / 2.0,
            "{loaded:.1} MB/s under the flood, {unloaded:.1} MB/s without"
        );
    });
    range.check("no resends beyond the guest's drops", |_| {
        assert_resends("L6", SLOW, &sent, drops);
    });
    load.range.finish();
}

/// L7: 6 downloads to a VM reading at 32 KiB/s in total, lookups each
/// second; byte-exact, lookups within 1 s, and no data segment resent.
#[test]
#[ignore = "a load test: just e2e-load"]
fn l7_a_very_slow_reader_draws_no_resends() {
    const FLOWS: usize = 6;
    const LENGTH: usize = 512 << 10;
    const RATE: usize = (32 << 10) / FLOWS;
    let Some(mut load) = Load::up() else {
        return;
    };
    let (_, sha256) = load.server.body(LENGTH);
    let seconds = budget(LENGTH, RATE);
    let before = guest_drops(&load.range, SLOW);
    let url = load.url("len", LENGTH);
    let slow = start_lookups(&load, SLOW, seconds);
    let other = start_lookups(&load, OTHER, seconds);
    let out = start_downloads(&load.range, SLOW, FLOWS, RATE, &url, seconds).wait(seconds + 30);
    stop_lookups(&load.range, &[SLOW, OTHER]);
    let downloads = downloads(SLOW, &out);
    let slow = lookups(SLOW, &slow.wait(30));
    let other = lookups(OTHER, &other.wait(30));
    let drops = guest_drops(&load.range, SLOW).since(before);
    load.range.pontoon(&["down"]);
    let sent = sent_to(&load.range, SLOW);
    println!(
        "egress-load L7: lookups {SLOW} {}/{} (slowest {:.1} ms), {OTHER} {}/{} (slowest {:.1} ms)",
        slow.answered, slow.sent, slow.worst_ms, other.answered, other.sent, other.worst_ms,
    );
    let range = &mut load.range;
    range.check("every download is byte-exact", |_| {
        assert_whole(&downloads, FLOWS, LENGTH, &sha256);
    });
    range.check("every lookup is answered within 1 s", |_| {
        assert_answered(SLOW, slow);
        assert_answered(OTHER, other);
    });
    range.check(
        "no data segment is resent but for what the guest dropped",
        |_| {
            assert_resends("L7", SLOW, &sent, drops);
            // A guest with GRO drops data inside its own window here; one
            // without drops nothing, and is then resent nothing.
            if !gro() {
                assert_eq!(sent.resent_segments, 0, "segments resent");
            }
        },
    );
    load.range.finish();
}

/// The mean of three unthrottled downloads into the second VM, in MB/s.
fn throughput(r: &Range, url: &str, what: &str) -> f64 {
    let runs: Vec<f64> = (0..3).map(|_| fast(r, OTHER, url)).collect();
    let mean = runs.iter().sum::<f64>() / 3.0;
    println!("egress-load L8: {what}: {mean:.1} MB/s (runs {runs:.1?})");
    mean
}

/// The range down, and up again with `env`.
fn restart(r: &Range, env: &[(&str, &str)]) {
    r.pontoon(&["down"]);
    r.report_with(&["up"], env, UP_TIMEOUT);
}

/// A program that runs passt with [`SERVER`] as the host's loopback, where
/// pontoon's own arguments give the VMs no way to the host.
fn passt_with_the_server_mapped(dir: &std::path::Path) -> std::path::PathBuf {
    let passt = std::env::var("PONTOON_PASST").unwrap_or_else(|_| "passt".to_owned());
    let path = dir.join("passt-mapped");
    fs::write(
        &path,
        format!(
            "#!/bin/sh\nfor arg in \"$@\"; do\n  shift\n  if [ \"$arg\" = --no-map-gw ]; then set -- \"$@\" \
             --map-host-loopback {SERVER}; else set -- \"$@\" \"$arg\"; fi\ndone\nexec {passt} \"$@\"\n"
        ),
    )
    .expect("the passt wrapper");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("its mode");
    path
}

/// L8: one unthrottled flow is not limited by the ring or the loop's
/// tick: at least 90 % of passt's figure on the same host and path. The
/// figures with 32 KiB and 256 KiB buffers are recorded beside it.
#[test]
#[ignore = "a load test: just e2e-load"]
fn l8_one_unthrottled_flow_against_passt() {
    let Some(mut load) = Load::up() else {
        return;
    };
    let url = load.url("fast", FAST);
    let built_in = throughput(&load.range, &url, "built-in gateway");
    for buffer in BUFFERS {
        restart(
            &load.range,
            &[
                ("PONTOON_EGRESS_REDIRECT", &load.redirect),
                ("PONTOON_EGRESS_BUFFER", &buffer.to_string()),
            ],
        );
        throughput(
            &load.range,
            &url,
            &format!("built-in gateway, {} KiB buffers", buffer >> 10),
        );
    }
    let wrapper = tempfile::tempdir().expect("a directory for the passt wrapper");
    let passt = passt_with_the_server_mapped(wrapper.path());
    load.range.check(
        "the built-in gateway carries at least 90 % of passt's figure",
        |r| {
            restart(
                r,
                &[
                    ("PONTOON_GATEWAY", "passt"),
                    ("PONTOON_PASST", passt.to_str().expect("a path")),
                ],
            );
            let passt = throughput(r, &url, "passt");
            println!(
                "egress-load L8: built-in {built_in:.1} MB/s is {:.0} % of passt's {passt:.1} MB/s",
                built_in * 100.0 / passt
            );
            assert!(
                built_in >= 0.9 * passt,
                "{built_in:.1} MB/s against passt's {passt:.1} MB/s"
            );
        },
    );
    load.range.finish();
}
