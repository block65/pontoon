"""Rung 2: an app VM and a postgres VM on one bridge, the app started only once the database is healthy."""

from __future__ import annotations

import os
import re
import secrets
import struct
from datetime import UTC, datetime
from pathlib import Path

from pontoon.network import mac_for_vm

DB = "db"
WEB = "web"
NET = "app-db"
PG_PORT = 5432
DB_PASSWORD = "supersecret"

# Each VM must keep this much memory available with postgres serving, the
# doctor's boot headroom; less and the next allocation can OOM the guest.
MIN_AVAILABLE_KB = 15 * 1024


def _ip(r, vm: str) -> str:
    return r.cfg["services"][vm]["networks"][NET]["ipv4_address"]


def _psql(r, sql: str, host: str) -> str:
    return f'PGPASSWORD={DB_PASSWORD} psql -h {host} -U app -d production -tAc "{sql}"'


def _qemu_started_at(pid: int) -> datetime:
    """Host wall-clock time a process started, from /proc (clock-tick resolution)."""
    # The command name in field 2 may hold spaces; the fields after it do not.
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    start_ticks = int(fields[19])
    btime = next(
        int(line.split()[1]) for line in Path("/proc/stat").read_text().splitlines() if line.startswith("btime")
    )
    return datetime.fromtimestamp(btime + start_ticks / os.sysconf("SC_CLK_TCK"), UTC)


def _postgres_ready_at(r) -> datetime:
    """When postgres in db first accepted connections, by its own log (guest clock, kvmclock-synced)."""
    log = r.exec(DB, "grep -m1 'ready to accept connections' /tmp/postgres.log")
    m = re.match(r"(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{3}) UTC ", log)
    assert m, f"no UTC timestamp on postgres ready line: {log!r}"
    return datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=UTC)


def test_both_vms_running_and_healthy(pontoon_range):
    r = pontoon_range
    ps = r.pontoon("ps").stdout
    for vm in (DB, WEB):
        assert f"[{vm}] running" in ps, ps
        r.wait_healthy(vm)


def test_each_tap_is_enslaved_to_the_example_bridge(pontoon_range):
    r = pontoon_range
    bridge = r.bridge(NET)
    taps = {vm: r.tap(vm, NET) for vm in (DB, WEB)}
    assert len(set(taps.values())) == 2, taps
    for vm, tap in taps.items():
        master = Path(f"/sys/class/net/{tap}/master")
        assert master.exists(), f"{vm}'s TAP {tap} is not enslaved to any bridge"
        assert master.resolve().name == bridge, f"{vm}'s TAP {tap} is on {master.resolve().name}, not {bridge}"


def test_guest_macs_are_distinct_and_as_assigned(pontoon_range):
    r = pontoon_range
    macs = {vm: r.exec(vm, f"cat /sys/class/net/{r.iface(vm, NET)}/address").strip() for vm in (DB, WEB)}
    assert macs[DB] != macs[WEB], macs
    for vm, mac in macs.items():
        assert mac == mac_for_vm(vm, 0), f"{vm}: guest MAC {mac}, pontoon assigns {mac_for_vm(vm, 0)}"


def test_each_vm_holds_exactly_its_address(pontoon_range):
    r = pontoon_range
    for vm in (DB, WEB):
        assert r.ipv4_addrs(vm, r.iface(vm, NET)) == [r.address(vm, NET)]


def test_web_reads_a_row_written_on_db(pontoon_range):
    r = pontoon_range
    token = secrets.token_hex(16)
    # Written through db's loopback, read back over the bridge: the row can only come from db.
    r.exec(
        DB,
        _psql(r, f"CREATE TABLE IF NOT EXISTS checks (token text); INSERT INTO checks VALUES ('{token}')", "127.0.0.1"),
    )
    out = r.exec(WEB, _psql(r, f"SELECT token FROM checks WHERE token = '{token}'", _ip(r, DB)))
    assert out.strip() == token


def test_web_started_only_after_db_was_healthy(pontoon_range):
    r = pontoon_range

    # pontoon's own account: db reported healthy before web's tier launched.
    up = r.up_output
    healthy, launch = up.find(f"[{DB}] healthy"), up.find(f"launching tier ({WEB})")
    assert -1 < healthy < launch, f"expected db healthy before web launched:\n{up}"

    # Clocks: web's QEMU (host clock) began after postgres on db accepted connections (db's clock).
    ready = _postgres_ready_at(r)
    web_start = _qemu_started_at(r.pid(WEB))
    assert web_start > ready, f"web's QEMU started {web_start.isoformat()}, before postgres ready {ready.isoformat()}"
    assert _qemu_started_at(r.pid(DB)) < ready

    # web's boot made one login attempt as the app user, no retry. It succeeds
    # only if the app database already existed, which is what db's healthcheck tests.
    status = r.exec(WEB, "cat /var/www/boot-query.status").strip()
    detail = r.exec(WEB, "cat /var/www/boot-query.txt")
    assert status == "ok", f"web's boot-time query failed:\n{detail}"
    assert "web booted against PostgreSQL" in detail, detail


def _pcap_frames(path: Path) -> list[bytes]:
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


def _tcp_flow(frame: bytes) -> tuple[str, str, str, int, str, int] | None:
    """(src MAC, dst MAC, src IP, src port, dst IP, dst port) of an Ethernet IPv4 TCP frame."""
    if len(frame) < 34 or frame[12:14] != b"\x08\x00" or frame[23] != 6:
        return None
    ihl = (frame[14] & 0x0F) * 4
    sport, dport = struct.unpack_from("!HH", frame, 14 + ihl)
    mac = [":".join(f"{x:02x}" for x in frame[a : a + 6]) for a in (6, 0)]
    ip = [".".join(str(x) for x in frame[a : a + 4]) for a in (26, 30)]
    return mac[0], mac[1], ip[0], sport, ip[1], dport


def test_capture_on_db_sees_web_reach_db(pontoon_range):
    r = pontoon_range
    web_ip, db_ip = _ip(r, WEB), _ip(r, DB)
    # pontoon names the pcap QEMU writes for db's NIC; reading it needs no root.
    path = Path(r.pontoon("capture", DB, "--path").stdout.strip())
    before = len(_pcap_frames(path))
    r.exec(WEB, _psql(r, "SELECT 1", db_ip))

    flows = [_tcp_flow(f) for f in _pcap_frames(path)[before:]]
    to_db = [f for f in flows if f and f[2] == web_ip and f[4:] == (db_ip, PG_PORT)]
    assert to_db, f"no TCP from {web_ip} to {db_ip}:{PG_PORT} in {path}; saw {[f for f in flows if f]}"
    assert {f[:2] for f in to_db} == {(mac_for_vm(WEB, 0), mac_for_vm(DB, 0))}, to_db

    # The CLI decodes the same capture with tcpdump, filter and all.
    out = r.pontoon("capture", DB, f"src host {web_ip} and tcp dst port {PG_PORT}").stdout
    assert re.search(rf"\b{re.escape(web_ip)}\.\d+ > {re.escape(db_ip)}\.{PG_PORT}:", out), out


def test_doctor_passes_at_configured_memory(pontoon_range):
    out = pontoon_range.pontoon("doctor").stdout
    assert f"[ok] {DB}: 128m ram" in out, out
    assert f"[ok] {WEB}: 64m ram" in out, out


def test_memory_headroom_with_postgres_serving(pontoon_range):
    r = pontoon_range
    for vm in (DB, WEB):
        meminfo = r.exec(vm, "cat /proc/meminfo")
        available = int(re.search(r"^MemAvailable:\s+(\d+) kB", meminfo, re.M).group(1))
        assert available >= MIN_AVAILABLE_KB, f"{vm}: {available} kB available, under {MIN_AVAILABLE_KB} kB:\n{meminfo}"
