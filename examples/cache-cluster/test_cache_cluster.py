"""A redis primary and two replicas from one layer, and a client, on one bridge; the replicas started once the primary was healthy."""

from __future__ import annotations

import os
import re
import secrets
from datetime import UTC, datetime
from pathlib import Path

from pcaps import pcap_frames, tcp_flow, tcp_payload

from pontoon.network import cfg_mac
from pontoon.qemu import capture_file

PRIMARY = "cache-1"
REPLICAS = ("cache-2", "cache-3")
CACHES = (PRIMARY, *REPLICAS)
CLIENT = "client"
VMS = (*CACHES, CLIENT)
NET = "cache"
REDIS_PORT = 6379

# Each VM must keep this much memory available with its cache full, the
# doctor's boot headroom; less and the next allocation can OOM the guest.
MIN_AVAILABLE_KB = 15 * 1024

# 40,000 keys of 100 bytes, ~6 MB: more than the layer's 4 MB maxmemory.
FILL_KEYS = 40_000


def _ip(r, vm: str) -> str:
    return r.cfg["services"][vm]["networks"][NET]["ipv4_address"]


def _cli(r, vm: str, args: str, host: str | None = None) -> str:
    """redis-cli on `vm`, against `host` over the bridge or the VM's own server over loopback."""
    target = f"-h {host} " if host else ""
    return r.exec(vm, f"redis-cli {target}{args}").replace("\r", "")


def _info(r, vm: str, section: str) -> dict[str, str]:
    lines = _cli(r, vm, f"info {section}").splitlines()
    return dict(line.split(":", 1) for line in lines if ":" in line)


def _write_through_client(r) -> tuple[str, str]:
    """A fresh key and value, SET on the primary by the client and acknowledged by both replicas."""
    token = secrets.token_hex(16)
    key = f"check:{token}"
    primary = _ip(r, PRIMARY)
    assert _cli(r, CLIENT, f"set {key} {token}", host=primary) == "OK"
    acked = _cli(r, CLIENT, f"wait {len(REPLICAS)} 5000", host=primary)
    assert acked == str(len(REPLICAS)), f"{acked} of {len(REPLICAS)} replicas acknowledged the write"
    return key, token


def _qemu_started_at(pid: int) -> datetime:
    """Host wall-clock time a process started, from /proc (clock-tick resolution)."""
    # The command name in field 2 may hold spaces; the fields after it do not.
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    start_ticks = int(fields[19])
    btime = next(
        int(line.split()[1]) for line in Path("/proc/stat").read_text().splitlines() if line.startswith("btime")
    )
    return datetime.fromtimestamp(btime + start_ticks / os.sysconf("SC_CLK_TCK"), UTC)


def _redis_log(r, vm: str) -> list[str]:
    return r.exec(vm, "cat /tmp/redis.log").splitlines()


def _logged_at(line: str) -> datetime:
    """A redis log line's time, by the guest's clock (kvmclock-synced, UTC: the image has no zone)."""
    m = re.match(r"\d+:[A-Z] (\d\d \w{3} \d{4} \d\d:\d\d:\d\d\.\d{3}) ", line)
    assert m, f"no timestamp on redis log line: {line!r}"
    return datetime.strptime(m.group(1), "%d %b %Y %H:%M:%S.%f").replace(tzinfo=UTC)


def test_all_vms_running_and_healthy(pontoon_range):
    r = pontoon_range
    ps = r.pontoon("ps").stdout
    for vm in VMS:
        assert f"[{vm}] running" in ps, ps
    for vm in CACHES:
        r.wait_healthy(vm)


def test_every_vm_has_its_own_mac_tap_and_address(pontoon_range):
    r = pontoon_range
    bridge = r.bridge(NET)
    macs = {vm: r.exec(vm, f"cat /sys/class/net/{r.iface(vm, NET)}/address").strip() for vm in VMS}
    taps = {vm: r.tap(vm, NET) for vm in VMS}
    addrs = {vm: r.ipv4_addrs(vm, r.iface(vm, NET)) for vm in VMS}
    for name, seen in (("MAC", macs), ("TAP", taps), ("address", {vm: tuple(a) for vm, a in addrs.items()})):
        assert len(set(seen.values())) == len(VMS), f"{name}s not unique: {seen}"
    for vm in VMS:
        assert macs[vm] == cfg_mac(r.cfg, vm, 0), f"{vm}: guest MAC {macs[vm]}, pontoon assigns {cfg_mac(r.cfg, vm, 0)}"
        master = Path(f"/sys/class/net/{taps[vm]}/master")
        assert master.exists(), f"{vm}'s TAP {taps[vm]} is not enslaved to any bridge"
        assert master.resolve().name == bridge, f"{vm}'s TAP {taps[vm]} is on {master.resolve().name}, not {bridge}"
        assert addrs[vm] == [r.address(vm, NET)], f"{vm} holds {addrs[vm]}"

    # On the wire, each address answers from its own VM's MAC.
    for vm in CACHES:
        r.exec(CLIENT, f"ping -c 1 -W 2 {_ip(r, vm)}")
    neigh = r.exec(CLIENT, f"ip neigh show dev {r.iface(CLIENT, NET)}")
    learned = dict(re.findall(r"^(\S+) lladdr (\S+)", neigh, re.M))
    for vm in CACHES:
        assert learned.get(_ip(r, vm)) == macs[vm], f"client resolved {_ip(r, vm)} to {learned.get(_ip(r, vm))}"


def test_the_primary_serves_both_replicas(pontoon_range):
    r = pontoon_range
    primary = _info(r, PRIMARY, "replication")
    assert primary["role"] == "master", primary
    assert primary["connected_slaves"] == str(len(REPLICAS)), primary
    online = {
        re.search(r"ip=([\d.]+)", v).group(1)
        for k, v in primary.items()
        if k.startswith("slave") and "state=online" in v
    }
    assert online == {_ip(r, vm) for vm in REPLICAS}, primary
    for vm in REPLICAS:
        info = _info(r, vm, "replication")
        assert info["role"] == "slave", f"{vm}: {info}"
        assert info["master_host"] == _ip(r, PRIMARY), f"{vm}: {info}"
        assert info["master_link_status"] == "up", f"{vm}: {info}"
        # A replica refuses writes, so a key on it can only have come from the primary.
        out = _cli(r, CLIENT, "set refused 1", host=_ip(r, vm))
        assert out.startswith("READONLY"), f"{vm} accepted a write: {out!r}"


def test_a_write_on_the_primary_reaches_both_replicas(pontoon_range):
    r = pontoon_range
    key, token = _write_through_client(r)
    for vm in REPLICAS:
        # Read on the replica's own loopback: the value is in its memory.
        assert _cli(r, vm, f"get {key}") == token, f"{vm} does not hold {key}"


def test_replicas_started_only_after_the_primary_was_healthy(pontoon_range):
    r = pontoon_range

    # pontoon's own account: cache-1 reported healthy before the replicas' tier launched.
    up = r.up_output
    healthy, launch = up.find(f"[{PRIMARY}] healthy"), up.find(f"launching tier ({', '.join(REPLICAS)})")
    assert -1 < healthy < launch, f"expected {PRIMARY} healthy before {REPLICAS} launched:\n{up}"

    # Clocks: each replica's QEMU (host clock) began after redis on the primary accepted connections (its clock).
    ready_line = next((ln for ln in _redis_log(r, PRIMARY) if "Ready to accept connections" in ln), None)
    assert ready_line, f"{PRIMARY}'s redis never logged ready"
    ready = _logged_at(ready_line)
    assert _qemu_started_at(r.pid(PRIMARY)) < ready
    for vm in REPLICAS:
        started = _qemu_started_at(r.pid(vm))
        assert started > ready, f"{vm}'s QEMU started {started.isoformat()}, before redis ready {ready.isoformat()}"

        # A replica retries its primary every second until one connection
        # syncs. One attempt, and that one successful, means the primary was
        # already serving when the replica first tried.
        log = _redis_log(r, vm)
        done = next((i for i, ln in enumerate(log) if "MASTER <-> REPLICA sync: Finished with success" in ln), None)
        assert done is not None, f"{vm} never finished a sync:\n" + "\n".join(log)
        attempts = [ln for ln in log[:done] if "Connecting to MASTER" in ln]
        assert len(attempts) == 1, f"{vm} needed {len(attempts)} attempts to reach {PRIMARY}:\n" + "\n".join(log)
        assert _logged_at(attempts[0]) > ready


def test_capture_on_the_primary_sees_replication_to_each_replica(pontoon_range):
    r = pontoon_range
    primary_ip = _ip(r, PRIMARY)
    # QEMU writes cache-1's NIC traffic to a pcap in its state directory; reading it needs no root.
    path = Path(capture_file(PRIMARY, NET))
    before = len(pcap_frames(path))
    _, token = _write_through_client(r)

    frames = pcap_frames(path)[before:]
    carrying = [tcp_flow(f) for f in frames if tcp_flow(f) and token.encode() in tcp_payload(f)]
    # The client's SET came in on the primary's port; the replicas' copies left from it.
    client_ip = _ip(r, CLIENT)
    assert any(f[2] == client_ip and f[4:] == (primary_ip, REDIS_PORT) for f in carrying), (
        f"no SET from {client_ip} to {primary_ip}:{REDIS_PORT} in {path}; token seen in {carrying}"
    )
    for vm in REPLICAS:
        to_replica = [f for f in carrying if f[2:4] == (primary_ip, REDIS_PORT) and f[4] == _ip(r, vm)]
        assert to_replica, f"no replication of the token from {primary_ip}:{REDIS_PORT} to {vm} in {path}"
        assert {f[:2] for f in to_replica} == {(cfg_mac(r.cfg, PRIMARY, 0), cfg_mac(r.cfg, vm, 0))}, to_replica
    # Nothing carried it back towards the primary: replication runs one way.
    assert not [f for f in carrying if f[2] in {_ip(r, vm) for vm in REPLICAS}], carrying


def test_doctor_passes_at_configured_memory(pontoon_range):
    out = pontoon_range.pontoon("doctor").stdout
    for vm in VMS:
        assert f"[ok] {vm}: {pontoon_range.cfg['services'][vm]['memory']} ram" in out, out


# Last in the module: it fills the cache, evicting the keys earlier checks wrote.
def test_memory_headroom_with_the_cache_full(pontoon_range):
    r = pontoon_range
    fill = (
        f'v=$(printf "%0100d" 0); i=0; while [ $i -lt {FILL_KEYS} ]; do echo "SET fill:$i $v"; i=$((i+1)); done'
        f" | redis-cli -h {_ip(r, PRIMARY)} --pipe"
    )
    out = r.exec(CLIENT, fill, timeout=60)
    assert f"errors: 0, replies: {FILL_KEYS}" in out, out
    _cli(r, CLIENT, f"wait {len(REPLICAS)} 5000", host=_ip(r, PRIMARY))
    # The cap held: the primary evicted rather than grow past maxmemory.
    assert int(_info(r, PRIMARY, "stats")["evicted_keys"]) > 0
    for vm in VMS:
        meminfo = r.exec(vm, "cat /proc/meminfo")
        available = int(re.search(r"^MemAvailable:\s+(\d+) kB", meminfo, re.M).group(1))
        assert available >= MIN_AVAILABLE_KB, f"{vm}: {available} kB available, under {MIN_AVAILABLE_KB} kB:\n{meminfo}"
