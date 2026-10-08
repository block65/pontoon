"""Rung 2: an app VM and a postgres VM on one bridge, the app started only once the database is healthy."""

from __future__ import annotations

import os
import queue
import re
import secrets
import subprocess
import threading
from datetime import UTC, datetime
from pathlib import Path

import pytest

from pontoon.network import mac_for_vm

DB = "db"
WEB = "web"
NET = "app-db"
PG_PORT = 5432
DB_PASSWORD = "supersecret"

# Each VM must keep this much memory available with postgres serving, the
# doctor's boot headroom; less and the next allocation can OOM the guest.
MIN_AVAILABLE_KB = 15 * 1024

TCPDUMP_LISTEN_TIMEOUT_S = 10
TCPDUMP_CAPTURE_TIMEOUT_S = 20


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


def test_host_capture_on_the_bridge_sees_web_reach_db(pontoon_range):
    r = pontoon_range
    if subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode != 0:
        pytest.fail("capturing on the bridge needs root: run `sudo -v`, then rerun in this terminal", pytrace=False)
    web_ip, db_ip = _ip(r, WEB), _ip(r, DB)
    bpf = f"src host {web_ip} and dst host {db_ip} and tcp dst port {PG_PORT}"
    cmd = ["sudo", "-n", "timeout", str(TCPDUMP_CAPTURE_TIMEOUT_S)]
    cmd += ["tcpdump", "-i", r.bridge(NET), "-e", "-n", "-l", "-c", "1", bpf]
    # tcpdump runs as root, so this process cannot kill it: `timeout` bounds it instead.
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    lines: queue.Queue[str] = queue.Queue()
    stderr: list[str] = []

    def _read_stderr() -> None:
        for line in proc.stderr:
            stderr.append(line)
            lines.put(line)

    threading.Thread(target=_read_stderr, daemon=True).start()
    try:
        while True:
            try:
                if "listening on" in lines.get(timeout=TCPDUMP_LISTEN_TIMEOUT_S):
                    break
            except queue.Empty:
                pytest.fail(f"tcpdump did not start listening:\n{''.join(stderr)}", pytrace=False)
        r.exec(WEB, _psql(r, "SELECT 1", db_ip))
    finally:
        proc.wait(timeout=TCPDUMP_CAPTURE_TIMEOUT_S + 5)
    out = proc.stdout.read()

    assert proc.returncode == 0, f"tcpdump exited {proc.returncode}:\n{out}{''.join(stderr)}"
    assert re.search(rf"\b{re.escape(web_ip)}\.\d+ > {re.escape(db_ip)}\.{PG_PORT}:", out), out
    assert f"{mac_for_vm(WEB, 0)} > {mac_for_vm(DB, 0)}" in out, out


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
