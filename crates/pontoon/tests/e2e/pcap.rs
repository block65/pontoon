//! The pcap files pontoon's capture writes for `capture: true`: classic
//! little-endian pcap, Ethernet link type.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::{BufReader, Read as _};
use std::net::Ipv4Addr;
use std::path::Path;

const MAGIC_LE: [u8; 4] = [0xd4, 0xc3, 0xb2, 0xa1];
const LINKTYPE_ETHERNET: u32 = 1;
const GLOBAL_HEADER: usize = 24;
const RECORD_HEADER: usize = 16;
const ETH_IPV4: [u8; 2] = [0x08, 0x00];
const IPPROTO_TCP: u8 = 6;

fn u32_le(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().expect("4 bytes"))
}

/// The frames of the capture at `path`.
pub fn frames(path: &Path) -> Vec<Vec<u8>> {
    let data = fs::read(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    assert!(
        data.len() >= GLOBAL_HEADER && data[..4] == MAGIC_LE,
        "{} is not a little-endian pcap",
        path.display()
    );
    let linktype = u32_le(&data, 20);
    assert_eq!(
        linktype,
        LINKTYPE_ETHERNET,
        "{}: link type {linktype}, expected Ethernet",
        path.display()
    );
    let mut frames = Vec::new();
    let mut offset = GLOBAL_HEADER;
    while offset + RECORD_HEADER <= data.len() {
        let included = u32_le(&data, offset + 8) as usize;
        let start = offset + RECORD_HEADER;
        // A record QEMU is still writing ends the file early.
        let end = (start + included).min(data.len());
        frames.push(data[start..end].to_vec());
        offset = start + included;
    }
    frames
}

/// The frames of the capture at `path` after the first `skip`.
pub fn frames_after(path: &Path, skip: usize) -> Vec<Vec<u8>> {
    frames(path).into_iter().skip(skip).collect()
}

/// (source, destination) of an Ethernet IPv4 frame.
pub fn ipv4_hosts(frame: &[u8]) -> Option<(Ipv4Addr, Ipv4Addr)> {
    if frame.len() < 34 || frame[12..14] != ETH_IPV4 {
        return None;
    }
    let addr = |at: usize| Ipv4Addr::new(frame[at], frame[at + 1], frame[at + 2], frame[at + 3]);
    Some((addr(26), addr(30)))
}

/// The addresses and ports of an Ethernet IPv4 TCP frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flow {
    pub src_mac: String,
    pub dst_mac: String,
    pub src: Ipv4Addr,
    pub sport: u16,
    pub dst: Ipv4Addr,
    pub dport: u16,
}

fn ip_header_len(frame: &[u8]) -> usize {
    usize::from(frame[14] & 0x0f) * 4
}

pub fn tcp_flow(frame: &[u8]) -> Option<Flow> {
    let (src, dst) = ipv4_hosts(frame)?;
    if frame[23] != IPPROTO_TCP {
        return None;
    }
    let tcp = 14 + ip_header_len(frame);
    if frame.len() < tcp + 4 {
        return None;
    }
    let mac = |at: usize| {
        frame[at..at + 6]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<Vec<_>>()
            .join(":")
    };
    Some(Flow {
        src_mac: mac(6),
        dst_mac: mac(0),
        src,
        sport: u16::from_be_bytes([frame[tcp], frame[tcp + 1]]),
        dst,
        dport: u16::from_be_bytes([frame[tcp + 2], frame[tcp + 3]]),
    })
}

/// The TCP payload of an Ethernet IPv4 TCP frame, as far as the capture holds it.
pub fn tcp_payload(frame: &[u8]) -> &[u8] {
    let tcp = 14 + ip_header_len(frame);
    if frame.len() < tcp + 13 {
        return &[];
    }
    let total = usize::from(u16::from_be_bytes([frame[16], frame[17]]));
    let start = tcp + usize::from(frame[tcp + 12] >> 4) * 4;
    let end = (14 + total).min(frame.len());
    frame.get(start..end).unwrap_or_default()
}

/// The records of the capture at `path`, read one at a time: when each was
/// captured, in seconds since the epoch, and its frame. A load test's
/// capture is too large to hold whole.
pub struct Records {
    reader: BufReader<fs::File>,
}

impl Records {
    pub fn open(path: &Path) -> Self {
        let file =
            fs::File::open(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        let mut reader = BufReader::with_capacity(1 << 20, file);
        let mut header = [0_u8; GLOBAL_HEADER];
        reader
            .read_exact(&mut header)
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        assert!(
            header[..4] == MAGIC_LE && u32_le(&header, 20) == LINKTYPE_ETHERNET,
            "{} is not a little-endian Ethernet pcap",
            path.display()
        );
        Self { reader }
    }
}

impl Iterator for Records {
    type Item = (f64, Vec<u8>);

    fn next(&mut self) -> Option<Self::Item> {
        let mut header = [0_u8; RECORD_HEADER];
        self.reader.read_exact(&mut header).ok()?;
        let at = f64::from(u32_le(&header, 0)) + f64::from(u32_le(&header, 4)) / 1e6;
        let mut frame = vec![0; u32_le(&header, 8) as usize];
        // A record still being written ends the capture.
        self.reader.read_exact(&mut frame).ok()?;
        Some((at, frame))
    }
}

/// What one sender's TCP did toward its receivers in a capture, over every flow.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Sent {
    /// Flows the sender sent data on.
    pub flows: usize,
    pub segments: u64,
    pub bytes: u64,
    /// Data segments that end at or below the highest sequence the sender
    /// had already sent on their flow.
    pub resent_segments: u64,
    pub resent_bytes: u64,
    /// One-octet segments sent again: window probes, whose octet the
    /// receiver refuses while its window is zero. Not resends.
    pub probes: u64,
    /// Of the resent segments, those whose data the capture had not held
    /// before: the first copy was lost on its way to the receiver.
    pub lost: u64,
    /// Of the resent segments, those the receiver said it had already, all
    /// of each: it had acknowledged or selectively acknowledged the data
    /// when they came, or answered them with a duplicate SACK. Every other
    /// resend carried data the receiver was given and did not keep.
    pub unneeded: u64,
    /// Segments, window probes apart, that ended past every window the
    /// receiver had advertised when they came.
    pub beyond: u64,
    /// The most times one flow was resent the data at one acknowledgement
    /// while that acknowledgement stood: a sender that backs off reaches a
    /// handful, one that answers every reopened window does not stop.
    pub most_repeats: u64,
    /// The longest time a flow's sender sent no data while its receiver's
    /// window was open: of each gap between two data segments, the part
    /// after the window last opened from zero, when it is open at the end.
    pub longest_idle: f64,
    /// Flows whose sender had sent data and neither end had finished or
    /// reset by the end of the capture.
    pub dead: usize,
    /// Flows either end reset.
    pub reset: usize,
}

impl Sent {
    /// Resent bytes as a share of the bytes sent, in percent.
    pub fn resent_share(&self) -> f64 {
        if self.bytes == 0 {
            return 0.0;
        }
        // REASON: a test's byte counts are far below 2^52.
        #[allow(clippy::cast_precision_loss)]
        let share = self.resent_bytes as f64 * 100.0 / self.bytes as f64;
        share
    }
}

/// One flow, the sender's direction.
// REASON: four independent facts about a flow, not a state.
#[allow(clippy::struct_excessive_bools)]
#[derive(Default)]
struct Sending {
    /// The sender's initial sequence number, once seen.
    base: Option<u32>,
    /// The highest sequence end sent, relative to `base`.
    high: u32,
    last_data: Option<f64>,
    finished: bool,
    reset: bool,
    receiver_closed: bool,
    /// The shift the receiver's SYN gave for its window.
    scale: u8,
    /// The receiver's window as last advertised; open until known.
    window: Option<u32>,
    /// When that window last opened from zero.
    opened: Option<f64>,
    data: bool,
    longest_idle: f64,
    /// The receiver's highest acknowledgement, relative to `base`, and the
    /// furthest right edge its windows have reached.
    acked: u32,
    edge: Option<u32>,
    /// Ranges below `high` the capture has not held: lost before the receiver.
    holes: Vec<(u32, u32)>,
    /// Ranges past `acked` the receiver's SACKs say it holds.
    held: Vec<(u32, u32)>,
    /// The latest resends not yet known to be duplicates.
    resent: VecDeque<(u32, u32)>,
    /// The acknowledgement the data at it was last resent from, and how
    /// many times.
    repeated: (u32, u64),
}

/// Resends remembered for a flow, for a duplicate SACK to name.
const REMEMBERED: usize = 512;

/// The options of the TCP header in `options`: each kind and its value.
fn tcp_options(options: &[u8]) -> Vec<(u8, &[u8])> {
    let mut found = Vec::new();
    let mut at = 0;
    while let Some(&kind) = options.get(at) {
        match (kind, options.get(at + 1)) {
            (0, _) => break,
            (1, _) => at += 1,
            (_, Some(&length)) if length >= 2 => {
                let Some(value) = options.get(at + 2..at + usize::from(length)) else {
                    break;
                };
                found.push((kind, value));
                at += usize::from(length);
            }
            _ => break,
        }
    }
    found
}

impl Sending {
    /// A data segment of `start..end`, a window `probe` or not: new, or a
    /// resend whose first copy was lost, was not needed, or is yet to be judged.
    fn data(&mut self, sent: &mut Sent, start: u32, end: u32, probe: bool) {
        if end <= self.high && probe {
            sent.probes += 1;
        } else if end <= self.high {
            sent.resent_segments += 1;
            sent.resent_bytes += u64::from(end - start);
            if start == self.acked {
                self.repeated = if self.repeated.0 == start {
                    (start, self.repeated.1 + 1)
                } else {
                    (start, 1)
                };
                sent.most_repeats = sent.most_repeats.max(self.repeated.1);
            }
            let hole = self
                .holes
                .iter()
                .position(|&(from, to)| start < to && end > from);
            if let Some(hole) = hole {
                // What it leaves of the hole stays one.
                let (from, to) = self.holes.swap_remove(hole);
                if from < start {
                    self.holes.push((from, start));
                }
                if end < to {
                    self.holes.push((end, to));
                }
                sent.lost += 1;
            } else if end <= self.acked
                || self
                    .held
                    .iter()
                    .any(|&(from, to)| from <= start && end <= to)
            {
                sent.unneeded += 1;
            } else {
                self.resent.push_back((start, end));
                if self.resent.len() > REMEMBERED {
                    self.resent.pop_front();
                }
            }
        } else {
            if start > self.high {
                self.holes.push((self.high, start));
            }
            if !probe && self.edge.is_some_and(|edge| end > edge) {
                sent.beyond += 1;
            }
            self.high = end;
        }
    }

    /// The receiver's acknowledgement up to `acked` with `window` beyond
    /// it, and its SACK `blocks`.
    fn acknowledged(&mut self, sent: &mut Sent, acked: u32, window: u32, blocks: &[(u32, u32)]) {
        if acked > self.acked && acked <= self.high {
            self.acked = acked;
        }
        let edge = self.acked + window;
        self.edge = Some(self.edge.map_or(edge, |known| known.max(edge)));
        // The SACK blocks: what the receiver holds past its
        // acknowledgement, or, first, a duplicate it was sent.
        for (index, &(from, to)) in blocks.iter().enumerate() {
            let duplicate = index == 0
                && (to <= self.acked
                    || blocks
                        .get(1)
                        .is_some_and(|&(outer, end)| outer <= from && to <= end));
            if duplicate {
                let before = self.resent.len();
                // The whole of a resend: a duplicate of its first octet
                // alone is the window probe the receiver took after all.
                self.resent
                    .retain(|&(start, end)| !(from <= start && end <= to));
                sent.unneeded += (before - self.resent.len()) as u64;
            } else {
                self.held.push((from, to));
            }
        }
        let acked = self.acked;
        self.held.retain(|&(_, to)| to > acked);
    }
}

/// Count what the sender with MAC `sender` sent in the capture at `path`:
/// its resends, and how long its flows went idle with the window open.
pub fn sent_by(path: &Path, sender: [u8; 6]) -> Sent {
    let mut flows: HashMap<(Ipv4Addr, u16, Ipv4Addr, u16), Sending> = HashMap::new();
    let mut sent = Sent::default();
    for (at, frame) in Records::open(path) {
        let Some(flow) = tcp_flow(&frame) else {
            continue;
        };
        let tcp = 14 + ip_header_len(&frame);
        if frame.len() < tcp + 20 {
            continue;
        }
        let word = |offset: usize| {
            u32::from_be_bytes(frame[tcp + offset..tcp + offset + 4].try_into().expect("4"))
        };
        let (sequence, flags) = (word(4), frame[tcp + 13]);
        let (fin, syn, rst) = (flags & 1 != 0, flags & 2 != 0, flags & 4 != 0);
        let header = usize::from(frame[tcp + 12] >> 4) * 4;
        let total = usize::from(u16::from_be_bytes([frame[16], frame[17]]));
        let payload = u32::try_from((14 + total).saturating_sub(tcp + header)).expect("a length");
        if frame[6..12] == sender {
            let key = (flow.dst, flow.dport, flow.src, flow.sport);
            let sending = flows.entry(key).or_default();
            if syn {
                // A new connection on these ports starts the count again.
                let base = sequence;
                if sending.base.is_some_and(|known| known != base) {
                    close(&mut sent, sending);
                    *sending = Sending::default();
                }
                sending.base = Some(base);
                sending.high = 1;
                continue;
            }
            sending.reset |= rst;
            if payload > 0 {
                let base = *sending.base.get_or_insert(sequence.wrapping_sub(1));
                let start = sequence.wrapping_sub(base);
                let end = start + payload;
                // One octet alone is a window probe. The receiver's window
                // may read as open by the time a probe is captured: its
                // update and the probe pass each other.
                let probe = payload == 1;
                if let Some(last) = sending.last_data
                    && sending.window != Some(0)
                {
                    let idle = at - sending.opened.map_or(last, |opened| opened.max(last));
                    sending.longest_idle = sending.longest_idle.max(idle);
                }
                sent.segments += 1;
                sent.bytes += u64::from(payload);
                sending.data(&mut sent, start, end, probe);
                sending.last_data = Some(at);
                sending.data = true;
            }
            sending.finished |= fin;
        } else {
            let key = (flow.src, flow.sport, flow.dst, flow.dport);
            let sending = flows.entry(key).or_default();
            let options = tcp_options(frame.get(tcp + 20..tcp + header).unwrap_or_default());
            if syn {
                // The window scale option of the receiver's SYN.
                sending.scale = options
                    .iter()
                    .find_map(|&(kind, value)| (kind == 3).then(|| value.first().copied())?)
                    .unwrap_or(0);
                continue;
            }
            sending.reset |= rst;
            sending.receiver_closed |= fin | rst;
            if flags & 0x10 != 0 {
                let window = u32::from(u16::from_be_bytes([frame[tcp + 14], frame[tcp + 15]]))
                    << sending.scale;
                if window > 0 && sending.window == Some(0) {
                    sending.opened = Some(at);
                }
                sending.window = Some(window);
                if let Some(base) = sending.base {
                    let blocks: Vec<(u32, u32)> = options
                        .iter()
                        .filter(|&&(kind, _)| kind == 5)
                        .flat_map(|&(_, value)| value.as_chunks::<8>().0)
                        .map(|block| {
                            let edge = |at: usize| {
                                u32::from_be_bytes(block[at..at + 4].try_into().expect("4"))
                                    .wrapping_sub(base)
                            };
                            (edge(0), edge(4))
                        })
                        .collect();
                    sending.acknowledged(&mut sent, word(8).wrapping_sub(base), window, &blocks);
                }
            }
        }
    }
    for sending in flows.values() {
        close(&mut sent, sending);
    }
    sent
}

/// Add a flow that is over, or the capture's end of one, to `sent`.
fn close(sent: &mut Sent, sending: &Sending) {
    sent.reset += usize::from(sending.reset);
    if !sending.data {
        return;
    }
    sent.flows += 1;
    sent.longest_idle = sent.longest_idle.max(sending.longest_idle);
    if !sending.finished && !sending.reset && !sending.receiver_closed {
        sent.dead += 1;
    }
}

/// Whether `needle` occurs in `haystack`.
pub fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

#[test]
fn reads_a_tcp_frame_back() {
    let mut frame = vec![
        0x52, 0x54, 0, 0, 0, 1, // destination MAC
        0x52, 0x54, 0, 0, 0, 2, // source MAC
        0x08, 0x00, // IPv4
    ];
    let payload = b"hello";
    let total = u16::try_from(20 + 20 + payload.len()).unwrap();
    frame.extend([0x45, 0, 0, 0, 0, 0, 0, 0, 64, IPPROTO_TCP, 0, 0]);
    frame[16..18].copy_from_slice(&total.to_be_bytes());
    frame.extend([10, 0, 0, 1, 10, 0, 0, 2]);
    frame.extend(40000_u16.to_be_bytes());
    frame.extend(5432_u16.to_be_bytes());
    frame.extend([0; 8]);
    frame.extend([0x50, 0x18, 0, 0, 0, 0, 0, 0]);
    frame.extend(payload);
    // Ethernet padding past the IP total length is not payload.
    frame.extend([0; 4]);

    let mut pcap = MAGIC_LE.to_vec();
    pcap.extend([2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0]);
    pcap.extend(LINKTYPE_ETHERNET.to_le_bytes());
    for _ in 0..2 {
        pcap.extend([0; 8]);
        let len = u32::try_from(frame.len()).unwrap();
        pcap.extend(len.to_le_bytes());
        pcap.extend(len.to_le_bytes());
        pcap.extend(&frame);
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("lan.pcap");
    fs::write(&path, &pcap).unwrap();

    let read = frames(&path);
    assert_eq!(read, vec![frame.clone(), frame.clone()]);
    assert_eq!(frames_after(&path, 1).len(), 1);
    assert_eq!(
        tcp_flow(&read[0]),
        Some(Flow {
            src_mac: "52:54:00:00:00:02".to_owned(),
            dst_mac: "52:54:00:00:00:01".to_owned(),
            src: Ipv4Addr::new(10, 0, 0, 1),
            sport: 40000,
            dst: Ipv4Addr::new(10, 0, 0, 2),
            dport: 5432,
        })
    );
    assert_eq!(tcp_payload(&read[0]), payload);
    assert!(contains(&read[0], b"hello"));
}

#[test]
fn counts_resends_idle_and_unfinished_flows() {
    const GATEWAY: [u8; 6] = [0x9a, 0x55, 0x9a, 0x55, 0x9a, 0x55];
    const VM: [u8; 6] = [0x52, 0x54, 0, 0, 0, 1];
    const SYN: u8 = 0x02;
    const ACK: u8 = 0x10;
    const FIN: u8 = 0x01;
    // (seconds, from the gateway, guest port, sequence, flags, window, payload length)
    let segment =
        |at: f64, down: bool, port: u16, sequence: u32, flags: u8, window: u16, length: u16| {
            let (source, destination) = if down { (GATEWAY, VM) } else { (VM, GATEWAY) };
            let mut frame = destination.to_vec();
            frame.extend(source);
            frame.extend(ETH_IPV4);
            frame.extend([0x45, 0]);
            frame.extend((40 + length).to_be_bytes());
            frame.extend([0, 0, 0, 0, 64, IPPROTO_TCP, 0, 0]);
            let (server, guest) = ([198, 51, 100, 9], [10, 0, 0, 2]);
            let (from, to, sport, dport) = if down {
                (server, guest, 80, port)
            } else {
                (guest, server, port, 80)
            };
            frame.extend(from);
            frame.extend(to);
            frame.extend(sport.to_be_bytes());
            frame.extend(dport.to_be_bytes());
            frame.extend(sequence.to_be_bytes());
            frame.extend([0; 4]);
            frame.extend([0x50, flags]);
            frame.extend(window.to_be_bytes());
            frame.extend([0; 4]);
            // The capture keeps headers only, as a snaplen does.
            let mut record = Vec::new();
            // REASON: test stamps are small and whole microseconds.
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let (seconds, micros) = (at as u32, (at.fract() * 1e6).round() as u32);
            record.extend(seconds.to_le_bytes());
            record.extend(micros.to_le_bytes());
            let length = u32::try_from(frame.len()).unwrap();
            record.extend(length.to_le_bytes());
            record.extend(length.to_le_bytes());
            record.extend(frame);
            record
        };
    // The receiver's acknowledgement of everything before `sequence`.
    let acknowledged = |at: f64, port: u16, sequence: u32| {
        let mut record = segment(at, false, port, 1, ACK, 1000, 0);
        record[16 + 14 + 20 + 8..][..4].copy_from_slice(&sequence.to_be_bytes());
        record
    };
    let mut pcap = MAGIC_LE.to_vec();
    pcap.extend([2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0]);
    pcap.extend(LINKTYPE_ETHERNET.to_le_bytes());
    for record in [
        // Port 1000: two segments, the first sent again, then the end.
        segment(1.0, false, 1000, 0, SYN, 1000, 0),
        segment(1.0, true, 1000, 5000, SYN | ACK, 1000, 0),
        segment(1.1, true, 1000, 5001, ACK, 1000, 100),
        segment(1.2, true, 1000, 5101, ACK, 1000, 100),
        segment(1.3, true, 1000, 5001, ACK, 1000, 100),
        // The window closes at 1.4 and opens at 3.0; the data that follows
        // at 3.5 was idle half a second with it open, not 2.2.
        segment(1.4, false, 1000, 1, ACK, 0, 0),
        // A window probe, and the same again: not resends.
        segment(2.0, true, 1000, 5201, ACK, 1000, 1),
        segment(2.5, true, 1000, 5201, ACK, 1000, 1),
        segment(3.0, false, 1000, 1, ACK, 1000, 0),
        segment(3.5, true, 1000, 5201, ACK | FIN, 1000, 50),
        // Port 3000: the second segment never comes, the third does, and
        // the second is then sent: lost on the way, not resent for a drop.
        // The first sent again once acknowledged is not needed.
        segment(3.6, false, 3000, 0, SYN, 1000, 0),
        segment(3.6, true, 3000, 7000, SYN | ACK, 1000, 0),
        segment(3.7, true, 3000, 7001, ACK, 1000, 100),
        segment(3.7, true, 3000, 7201, ACK, 1000, 100),
        segment(3.8, true, 3000, 7101, ACK, 1000, 100),
        acknowledged(3.8, 3000, 7301),
        segment(3.9, true, 3000, 7001, ACK, 1000, 100),
        // What follows the acknowledgement, and the same twice more.
        segment(3.9, true, 3000, 7301, ACK, 1000, 100),
        segment(3.9, true, 3000, 7301, ACK, 1000, 100),
        segment(3.9, true, 3000, 7301, ACK, 1000, 100),
        // And one past the 1000 octets of window it was given.
        segment(3.9, true, 3000, 8301, ACK | FIN, 1000, 100),
        // Port 2000: data, and then nothing from either end.
        segment(4.0, false, 2000, 0, SYN, 1000, 0),
        segment(4.0, true, 2000, 9000, SYN | ACK, 1000, 0),
        segment(4.1, true, 2000, 9001, ACK, 1000, 10),
    ] {
        pcap.extend(record);
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("uplink.pcap");
    fs::write(&path, &pcap).unwrap();

    let sent = sent_by(&path, GATEWAY);
    assert_eq!((sent.flows, sent.segments, sent.bytes), (3, 15, 1162));
    assert_eq!((sent.resent_segments, sent.resent_bytes), (5, 500));
    assert_eq!(sent.probes, 1);
    assert_eq!((sent.lost, sent.unneeded, sent.beyond), (1, 1, 1));
    assert_eq!(sent.most_repeats, 2);
    assert!((sent.longest_idle - 0.5).abs() < 1e-6, "{sent:?}");
    assert_eq!((sent.dead, sent.reset), (1, 0));
    assert!((sent.resent_share() - 500.0 * 100.0 / 1162.0).abs() < 1e-9);
}
