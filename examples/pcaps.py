"""Reading the pcap files QEMU's filter-dump writes for `capture: true`, for the example checks."""

from __future__ import annotations

import struct
from pathlib import Path

ETH_IPV4 = b"\x08\x00"
IPPROTO_TCP = 6


def pcap_frames(path: Path) -> list[bytes]:
    """The frames of a classic little-endian pcap file, as QEMU's filter-dump writes them."""
    data = path.read_bytes()
    assert data[:4] == b"\xd4\xc3\xb2\xa1", f"{path} is not a little-endian pcap"
    linktype = struct.unpack_from("<I", data, 20)[0]
    assert linktype == 1, f"{path}: link type {linktype}, expected Ethernet"
    frames, off = [], 24
    while off + 16 <= len(data):
        incl_len = struct.unpack_from("<I", data, off + 8)[0]
        frames.append(data[off + 16 : off + 16 + incl_len])
        off += 16 + incl_len
    return frames


def ipv4_hosts(frame: bytes) -> tuple[str, str] | None:
    """(src IP, dst IP) of an Ethernet IPv4 frame."""
    if len(frame) < 34 or frame[12:14] != ETH_IPV4:
        return None
    src, dst = (".".join(str(x) for x in frame[a : a + 4]) for a in (26, 30))
    return src, dst


def tcp_flow(frame: bytes) -> tuple[str, str, str, int, str, int] | None:
    """(src MAC, dst MAC, src IP, src port, dst IP, dst port) of an Ethernet IPv4 TCP frame."""
    hosts = ipv4_hosts(frame)
    if hosts is None or frame[23] != IPPROTO_TCP:
        return None
    ihl = (frame[14] & 0x0F) * 4
    sport, dport = struct.unpack_from("!HH", frame, 14 + ihl)
    mac = [":".join(f"{x:02x}" for x in frame[a : a + 6]) for a in (6, 0)]
    return mac[0], mac[1], hosts[0], sport, hosts[1], dport


def tcp_payload(frame: bytes) -> bytes:
    """The TCP payload of an Ethernet IPv4 TCP frame, as far as the capture holds it."""
    ihl = (frame[14] & 0x0F) * 4
    total_len = int.from_bytes(frame[16:18], "big")
    data_off = (frame[14 + ihl + 12] >> 4) * 4
    return frame[14 + ihl + data_off : 14 + total_len]
