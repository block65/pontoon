//! The pcap files pontoon's capture writes for `capture: true`: classic
//! little-endian pcap, Ethernet link type.

use std::fs;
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
