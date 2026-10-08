"""An app VM and a postgres VM on one bridge, the app started only once the database is healthy."""

from __future__ import annotations

import os
import re
import secrets
import subprocess
from datetime import UTC, datetime
from pathlib import Path

from pcaps import pcap_frames, tcp_flow

from pontoon.network import mac_for_vm

DB = "db"
WEB = "web"
NET = "app-db"
PG_PORT = 5432

# Each VM must keep this much memory available with postgres serving, the
# doctor's boot headroom; less and the next allocation can OOM the guest.
MIN_AVAILABLE_KB = 15 * 1024


def _ip(r, vm: str) -> str:
    return r.cfg["services"][vm]["networks"][NET]["ipv4_address"]


def _psql(vm: str, sql: str) -> str:
    """psql as each VM's environment configures it: db over its own loopback, web to db over the bridge."""
    if vm == DB:
        return f'psql -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tAc "{sql}"'
    return f'psql -tAc "{sql}"'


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
    r.exec(DB, _psql(DB, f"CREATE TABLE IF NOT EXISTS checks (token text); INSERT INTO checks VALUES ('{token}')"))
    out = r.exec(WEB, _psql(WEB, f"SELECT token FROM checks WHERE token = '{token}'"))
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


def test_capture_on_db_sees_web_reach_db(pontoon_range):
    r = pontoon_range
    web_ip, db_ip = _ip(r, WEB), _ip(r, DB)
    # pontoon names the pcap QEMU writes for db's NIC; reading it needs no root.
    path = Path(r.pontoon("capture", DB, "--path").stdout.strip())
    before = len(pcap_frames(path))
    r.exec(WEB, _psql(WEB, "SELECT 1"))

    flows = [tcp_flow(f) for f in pcap_frames(path)[before:]]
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


def _password(r) -> str:
    return r.cfg["services"][DB]["environment"]["POSTGRES_PASSWORD"]


def test_environment_reaches_the_guest_but_no_host_command_line(pontoon_range):
    r = pontoon_range
    password = _password(r)
    # pontoon exec runs in the environment the init exported to the services.
    assert r.exec(DB, 'printf %s "$POSTGRES_PASSWORD"') == password
    assert r.exec(WEB, 'printf %s "$PGPASSWORD"') == password
    # Every host user can read every process's command line, as `ps` shows it.
    for vm in (DB, WEB):
        argv = Path(f"/proc/{r.pid(vm)}/cmdline").read_bytes()
        assert password.encode() not in argv, f"{vm}'s QEMU command line holds the password"
    ps = subprocess.run(["ps", "-eww", "-o", "args"], capture_output=True, text=True, check=True).stdout
    assert password not in ps
    # The file that carried it over the share is gone once the init read it.
    for vm in (DB, WEB):
        carrier = Path(r.cfg["_run_dir"]) / "share" / vm / ".pontoon-env"
        assert not carrier.exists(), f"{carrier} left on the host after boot"


def _initrd_mtimes(r) -> dict[str, float]:
    return {vm: (r.dir / "vm" / "build" / f"initrd-{vm}.gz").stat().st_mtime for vm in (DB, WEB)}


def _assert_runs_on(r, password: str, old: str) -> None:
    """db and web both run with `password`, and `old` no longer logs in."""
    assert r.exec(DB, 'printf %s "$POSTGRES_PASSWORD"') == password
    # web's single boot-time login used the new value.
    assert r.exec(WEB, "cat /var/www/boot-query.status").strip() == "ok", r.exec(WEB, "cat /var/www/boot-query.txt")
    assert r.exec(WEB, _psql(WEB, "SELECT 1")).strip() == "1"
    out = r.exec(WEB, f'PGPASSWORD={old} psql -tAc "SELECT 1" 2>&1', expect_rc=None)
    assert "password authentication failed" in out, out


# Last in the module: it leaves both VMs on a password other than .env's.
def test_changed_environment_applies_on_up_and_restart_without_a_build(pontoon_range):
    r = pontoon_range
    built = _initrd_mtimes(r)
    original = _password(r)

    # Shell over .env, as compose: a stopped project comes up with the new value.
    second = secrets.token_hex(12)
    r.pontoon("stop")
    up = r.pontoon("up", timeout=180, env={"DB_PASSWORD": second}).stdout
    assert "[db] healthy" in up, up
    _assert_runs_on(r, second, original)

    # Running VMs are not recreated by up for a changed value; it says how to apply it.
    third = secrets.token_hex(12)
    up = r.pontoon("up", env={"DB_PASSWORD": third}).stdout
    assert "environment changed since launch for db web" in up, up
    assert "pontoon restart db web" in up, up
    # One at a time: restart does not order by depends_on, and web logs in once, at boot.
    r.pontoon("restart", DB, timeout=180, env={"DB_PASSWORD": third})
    r.wait_healthy(DB)
    r.pontoon("restart", WEB, timeout=180, env={"DB_PASSWORD": third})
    _assert_runs_on(r, third, second)

    assert _initrd_mtimes(r) == built, "an initrd was rebuilt"
    assert "up to date" in r.pontoon("up", env={"DB_PASSWORD": third}).stdout
