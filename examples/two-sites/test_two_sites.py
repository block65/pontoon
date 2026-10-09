"""Two LAN sites joined by a point-to-point link, routed without NAT, with an allow-list at site B and NAT only upstream."""

from __future__ import annotations

import ipaddress
import os
import re
import secrets
import subprocess
from pathlib import Path

import contract
from pcaps import ipv4_hosts, pcap_frames, tcp_flow

INET = "inet"
ROUTER_A = "router-a"
APP_A = "app-a"
ROUTER_B = "router-b"
DB_B = "db-b"
SVC_B = "svc-b"
VMS = (INET, ROUTER_A, APP_A, ROUTER_B, DB_B, SVC_B)

UP = "up"
SITE_A = "site-a"
SITE_B = "site-b"
P2P = "p2p"

PG_PORT = 5432
HTTP_PORT = 80

# Each VM must keep this much memory available after the checks' traffic, the
# doctor's boot headroom; less and the next allocation can OOM the guest.
MIN_AVAILABLE_KB = 15 * 1024

# Bounds a connection meant to fail: router-b drops it without an answer.
PROBE_TIMEOUT_S = 2


def _ip(r, vm: str, net: str) -> str:
    return r.cfg["services"][vm]["networks"][net]["ipv4_address"]


def _rc(r, vm: str, command: str, timeout: int = 10) -> tuple[int, str]:
    """Exit status and merged output of a command expected to fail some of the time."""
    out = r.exec(vm, f"{command} 2>&1; echo rc=$?", timeout=timeout)
    body, _, rc = out.rpartition("rc=")
    return int(rc), body


def _fetch(r, vm: str, url: str) -> tuple[int, str]:
    rc, out = _rc(r, vm, f"wget -T {PROBE_TIMEOUT_S} -qO- {url}", timeout=PROBE_TIMEOUT_S + 8)
    return rc, out.strip()


def _iptables_packets(r, vm: str, table: str, chain: str, pattern: str) -> int:
    """Packets the one rule in table/chain whose `-L -v -n -x` line matches pattern has matched, by netfilter's counter."""
    out = r.exec(vm, f"iptables -t {table} -L {chain} -v -n -x")
    hits = [int(m.group(1)) for line in out.splitlines() if (m := re.match(r"\s*(\d+)\s+\d+\s+" + pattern, line))]
    assert len(hits) == 1, f"expected one {chain} rule matching {pattern!r} on {vm}:\n{out}"
    return hits[0]


def _masquerade_packets(r) -> int:
    return _iptables_packets(r, ROUTER_A, "nat", "POSTROUTING", rf"MASQUERADE\s.*\s{r.iface(ROUTER_A, UP)}\s")


def _allow_packets(r) -> int:
    src, dst = re.escape(_ip(r, APP_A, SITE_A)), re.escape(_ip(r, DB_B, SITE_B))
    return _iptables_packets(
        r, ROUTER_B, "filter", "FORWARD", rf"ACCEPT\s+(?:tcp|6)\s.*\s{src}\s+{dst}\s+tcp dpt:{PG_PORT}\b"
    )


def _drop_packets(r) -> int:
    """Packets in from site A that no earlier rule let through."""
    return _iptables_packets(r, ROUTER_B, "filter", "FORWARD", rf"DROP\s.*\s{r.iface(ROUTER_B, P2P)}\s+\*\s")


def _drop_out_packets(r) -> int:
    """Packets from site B towards site A that were not replies."""
    return _iptables_packets(r, ROUTER_B, "filter", "FORWARD", rf"DROP\s.*\s\*\s+{r.iface(ROUTER_B, P2P)}\s")


def _established_packets(r) -> int:
    return _iptables_packets(r, ROUTER_B, "filter", "FORWARD", r"ACCEPT\s.*\sctstate RELATED,ESTABLISHED\s*$")


def _psql_db(sql: str) -> str:
    """psql on db-b over its own loopback, as its environment configures it."""
    return f'psql -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 -tAc "{sql}"'


def _expected_routes(r, vm: str) -> set[tuple[str, str | None, str]]:
    """(destination, gateway, device) of every IPv4 route pontoon.yml gives vm: connected, default and net.route."""
    svc = r.cfg["services"][vm]
    nets = svc["networks"]
    routes: set[tuple[str, str | None, str]] = set()
    on_link: dict[str, str] = {}
    for net, att in nets.items():
        subnet = r.cfg["networks"][net]["subnet"]
        routes.add((subnet, None, r.iface(vm, net)))
        on_link[subnet] = r.iface(vm, net)
        if att.get("gateway"):
            routes.add(("default", att["gateway"], r.iface(vm, net)))

    def dev_for(gw: str) -> str:
        (dev,) = [d for s, d in on_link.items() if ipaddress.ip_address(gw) in ipaddress.ip_network(s)]
        return dev

    spec = (svc.get("kernel_args") or {}).get("net.route", "")
    for pair in filter(None, spec.split(",")):
        dest, gw = pair.split("=")
        routes.add((dest, gw, dev_for(gw)))
    return routes


def _routes(r, vm: str) -> set[tuple[str, str | None, str]]:
    found = set()
    for line in r.exec(vm, "ip -4 route show").splitlines():
        words = line.split()
        via = words[words.index("via") + 1] if "via" in words else None
        found.add((words[0], via, words[words.index("dev") + 1]))
    return found


def _link_end(pid: int) -> tuple[int, int]:
    """(fd, socket inode) of the link end a router's QEMU was handed, from its command line and /proc."""
    argv = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
    (netdev,) = [a.decode() for a in argv if a.startswith(b"stream,")]
    m = re.search(r"\baddr\.str=(\d+)", netdev)
    assert m and "server=off" in netdev and "addr.type=fd" in netdev, netdev
    fd = int(m.group(1))
    target = os.readlink(f"/proc/{pid}/fd/{fd}")
    inode = re.fullmatch(r"socket:\[(\d+)\]", target)
    assert inode, f"fd {fd} of {pid} is {target}, not a socket"
    return fd, int(inode.group(1))


def _ss(*args: str) -> list[list[str]]:
    out = subprocess.run(["ss", "-Hn", *args], capture_output=True, text=True, check=True).stdout
    return [line.split() for line in out.splitlines()]


def test_all_vms_cold_booted_by_this_up_and_healthy(pontoon_range):
    r = pontoon_range
    ps = r.report("ps")
    for vm in VMS:
        # A fresh QEMU from this `up`, not one left running by an earlier run.
        assert f"[{vm}] launched (pid=" in r.up_output, r.up_output
        assert f"[{vm}] running" in ps, ps
        r.wait_healthy(vm)


def test_each_vm_holds_exactly_its_addresses(pontoon_range):
    r = pontoon_range
    for vm in VMS:
        for net in r.cfg["services"][vm]["networks"]:
            assert r.ipv4_addrs(vm, r.iface(vm, net)) == [r.address(vm, net)], (vm, net)


def test_every_declared_route_and_no_other_is_installed_on_every_vm(pontoon_range):
    r = pontoon_range
    for vm in VMS:
        assert _routes(r, vm) == _expected_routes(r, vm), vm
        console = r.vm_log(vm).read_text(errors="replace")
        assert "not in FIB" not in console, f"{vm} gave up installing a route:\n{console}"
    # The two the sites depend on, spelled out: each router reaches the other site over p2p.
    nets = r.cfg["networks"]
    assert (nets[SITE_B]["subnet"], _ip(r, ROUTER_B, P2P), r.iface(ROUTER_A, P2P)) in _routes(r, ROUTER_A)
    assert (nets[SITE_A]["subnet"], _ip(r, ROUTER_A, P2P), r.iface(ROUTER_B, P2P)) in _routes(r, ROUTER_B)
    # inet has no way back to either site: answers reach app-a only through router-a's NAT.
    for target in (_ip(r, APP_A, SITE_A), _ip(r, DB_B, SITE_B)):
        rc, out = _rc(r, INET, f"ip route get {target}")
        assert rc != 0 and "unreachable" in out.lower(), out


def test_routers_forward_and_only_router_a_nats_and_only_upstream(pontoon_range):
    r = pontoon_range
    for vm in (ROUTER_A, ROUTER_B):
        assert r.exec(vm, "cat /proc/sys/net/ipv4/ip_forward").strip() == "1", vm
        assert r.exec(vm, "cat /proc/sys/net/ipv6/conf/all/forwarding").strip() == "0", vm
    nat_a = [x for x in r.exec(ROUTER_A, "iptables -t nat -S").splitlines() if x.startswith("-A")]
    assert nat_a == [f"-A POSTROUTING -o {r.iface(ROUTER_A, UP)} -j MASQUERADE"], nat_a
    nat_b = [x for x in r.exec(ROUTER_B, "iptables -t nat -S").splitlines() if x.startswith("-A")]
    assert nat_b == [], nat_b
    p2p, src, dst = r.iface(ROUTER_B, P2P), _ip(r, APP_A, SITE_A), _ip(r, DB_B, SITE_B)
    assert r.exec(ROUTER_B, "iptables -S FORWARD").splitlines() == [
        "-P FORWARD ACCEPT",
        "-A FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
        f"-A FORWARD -s {src}/32 -d {dst}/32 -i {p2p} -p tcp -m tcp --dport {PG_PORT} -m conntrack --ctstate NEW -j ACCEPT",
        f"-A FORWARD -i {p2p} -j DROP",
        f"-A FORWARD -o {p2p} -j DROP",
    ]


def test_app_a_gets_a_row_from_db_b_which_sees_app_as_real_address(pontoon_range):
    r = pontoon_range
    app_ip, db_ip = _ip(r, APP_A, SITE_A), _ip(r, DB_B, SITE_B)
    caps = {
        "router-a-p2p": r.capture_file(ROUTER_A, P2P),
        "router-b-p2p": r.capture_file(ROUTER_B, P2P),
        "db-b-site-b": r.capture_file(DB_B, SITE_B),
    }
    before = {k: len(pcap_frames(p)) for k, p in caps.items()}
    allow_before, nat_before = _allow_packets(r), _masquerade_packets(r)

    # A row only this boot of db-b holds: the answer can only come from it.
    token = secrets.token_hex(16)
    r.exec(DB_B, _psql_db(f"create table if not exists checks (token text); insert into checks values ('{token}')"))
    row = r.exec(APP_A, f"psql -tAc \"select token, host(inet_client_addr()) from checks where token = '{token}'\"")
    # postgres itself reports the connection as coming from app-a: no NAT between the sites.
    assert row.strip() == f"{token}|{app_ip}", row

    assert _allow_packets(r) > allow_before, "router-b's allow rule matched none of the connection"
    # Nothing left router-a on up, so its MASQUERADE saw no new flow.
    assert _masquerade_packets(r) == nat_before

    new = {k: pcap_frames(p)[before[k] :] for k, p in caps.items()}
    to_db = {k: [f for f in map(tcp_flow, frames) if f and f[4:] == (db_ip, PG_PORT)] for k, frames in new.items()}
    for k, flows in to_db.items():
        assert flows, f"no TCP to {db_ip}:{PG_PORT} in {caps[k]}"
        assert {f[2] for f in flows} == {app_ip}, (k, flows)
    # On the link, each frame leaves router-a's p2p NIC; into db-b, router-b's site-b NIC.
    for k in ("router-a-p2p", "router-b-p2p"):
        assert {f[0] for f in to_db[k]} == {r.mac(ROUTER_A, 1)}, to_db[k]
    assert {f[0] for f in to_db["db-b-site-b"]} == {r.mac(ROUTER_B, 1)}, to_db["db-b-site-b"]


def test_masquerade_never_applies_on_the_link(pontoon_range):
    r = pontoon_range
    app_ip, db_ip = _ip(r, APP_A, SITE_A), _ip(r, DB_B, SITE_B)
    assert r.exec(APP_A, "psql -tAc 'select 1'").strip() == "1"
    router_a = {_ip(r, ROUTER_A, net) for net in (UP, P2P, SITE_A)}
    for vm in (ROUTER_A, ROUTER_B):
        frames = pcap_frames(r.capture_file(vm, P2P))
        to_db = [f for f in map(tcp_flow, frames) if f and f[4:] == (db_ip, PG_PORT)]
        assert to_db, f"{vm}'s p2p capture holds no TCP to {db_ip}:{PG_PORT}"
        assert {f[2] for f in to_db} == {app_ip}, to_db
        # Nothing on the link, in either direction, carries a router-a address
        # but its own p2p one: no frame was rewritten on its way to site B.
        rewritten = [h for h in map(ipv4_hosts, frames) if h and set(h) & (router_a - {_ip(r, ROUTER_A, P2P)})]
        assert not rewritten, f"router-a's site-a or up address on the link in {vm}'s capture: {rewritten}"


def test_app_a_to_svc_b_is_dropped_at_router_b_and_counted(pontoon_range):
    r = pontoon_range
    app_ip, svc_ip = _ip(r, APP_A, SITE_A), _ip(r, SVC_B, SITE_B)
    url = f"http://{svc_ip}:{HTTP_PORT}/"
    # svc-b serves its own site: what follows is router-b's doing, not svc-b being down.
    rc, body = _fetch(r, DB_B, url)
    assert rc == 0 and "svc-b" in body, body

    caps = {"router-b-p2p": r.capture_file(ROUTER_B, P2P), "router-b-site-b": r.capture_file(ROUTER_B, SITE_B)}
    before = {k: len(pcap_frames(p)) for k, p in caps.items()}
    drop_before = _drop_packets(r)

    assert _fetch(r, APP_A, url)[0] != 0, "app-a reached svc-b through router-b"

    assert _drop_packets(r) > drop_before, "router-b's DROP counter did not rise"
    new = {k: pcap_frames(p)[before[k] :] for k, p in caps.items()}
    to_svc = {
        k: [f for f in map(tcp_flow, frames) if f and f[2] == app_ip and f[4:] == (svc_ip, HTTP_PORT)]
        for k, frames in new.items()
    }
    assert to_svc["router-b-p2p"], "app-a's request never reached router-b"
    assert not to_svc["router-b-site-b"], f"router-b forwarded app-a's request into site B: {to_svc['router-b-site-b']}"

    # Anything else from site A, not just TCP: ping to db-b is dropped too.
    drop_before = _drop_packets(r)
    assert _rc(r, APP_A, f"ping -c 1 -W {PROBE_TIMEOUT_S} {_ip(r, DB_B, SITE_B)}", timeout=PROBE_TIMEOUT_S + 8)[0] != 0
    assert _drop_packets(r) > drop_before


def test_site_b_cannot_open_a_connection_into_site_a_but_replies_to_app_a_pass(pontoon_range):
    r = pontoon_range
    app_ip, db_ip = _ip(r, APP_A, SITE_A), _ip(r, DB_B, SITE_B)
    p2p_cap = r.capture_file(ROUTER_B, P2P)
    before = len(pcap_frames(p2p_cap))
    established_before, out_before = _established_packets(r), _drop_out_packets(r)

    # app-a's query: its replies leave site B only as part of a connection app-a opened.
    assert r.exec(APP_A, "psql -tAc 'select 1'").strip() == "1"
    assert _established_packets(r) > established_before, "no reply passed as part of an established connection"
    assert _drop_out_packets(r) == out_before, "router-b dropped part of app-a's connection on its way back"
    replies = [f for f in map(tcp_flow, pcap_frames(p2p_cap)[before:]) if f and f[2:4] == (db_ip, PG_PORT)]
    assert {f[4] for f in replies} == {app_ip}, replies

    # db-b starts a connection to app-a: its first packet is not a reply, so it never leaves on p2p.
    before = len(pcap_frames(p2p_cap))
    port = 5000 + secrets.randbelow(1000)
    assert _fetch(r, DB_B, f"http://{app_ip}:{port}/")[0] != 0
    assert _drop_out_packets(r) > out_before, "router-b's DROP towards site A did not count db-b's connection"
    started = [
        f for f in map(tcp_flow, pcap_frames(p2p_cap)[before:]) if f and f[2] == db_ip and f[4:] == (app_ip, port)
    ]
    assert not started, f"router-b let db-b's connection out towards site A: {started}"


def test_app_a_reaches_inet_as_router_a_and_never_as_itself(pontoon_range):
    r = pontoon_range
    app_ip, router_up, inet_ip = _ip(r, APP_A, SITE_A), _ip(r, ROUTER_A, UP), _ip(r, INET, UP)
    caps = {
        "router-a-site-a": r.capture_file(ROUTER_A, SITE_A),
        "router-a-up": r.capture_file(ROUTER_A, UP),
        "inet-up": r.capture_file(INET, UP),
    }
    before = {k: len(pcap_frames(p)) for k, p in caps.items()}
    nat_before = _masquerade_packets(r)

    token = secrets.token_hex(16)
    r.exec(INET, f"echo {token} > /var/www/check-{token}.txt")
    assert _fetch(r, APP_A, f"http://{inet_ip}/check-{token}.txt") == (0, token)
    assert _masquerade_packets(r) > nat_before

    new = {k: pcap_frames(p)[before[k] :] for k, p in caps.items()}
    to_inet = {
        k: [f for f in map(tcp_flow, frames) if f and f[4:] == (inet_ip, HTTP_PORT)] for k, frames in new.items()
    }
    site_a = to_inet["router-a-site-a"]
    assert {f[:3] for f in site_a} == {(r.mac(APP_A, 0), r.mac(ROUTER_A, 0), app_ip)}, site_a
    for k in ("router-a-up", "inet-up"):
        assert to_inet[k], f"no TCP to {inet_ip}:{HTTP_PORT} in {caps[k]}"
        assert {(f[0], f[2]) for f in to_inet[k]} == {(r.mac(ROUTER_A, 2), router_up)}, to_inet[k]

    # app-a's address never appears on up, in this fetch or any traffic before it.
    for k in ("router-a-up", "inet-up"):
        leaked = [h for h in map(ipv4_hosts, pcap_frames(caps[k])) if h and app_ip in h]
        assert not leaked, f"{app_ip} on up in {caps[k]}: {leaked}"


def test_link_is_one_socketpair_joining_the_two_routers_alone(pontoon_range):
    r = pontoon_range
    assert contract.link_ends(r.cfg, P2P) == (ROUTER_A, ROUTER_B)
    pids = {r.pid(ROUTER_A): ROUTER_A, r.pid(ROUTER_B): ROUTER_B}
    ends = {vm: _link_end(pid) for pid, vm in pids.items()}
    # Each QEMU took its end by fd, so no socket file exists for anything else to connect to.
    assert not (r.run_dir / "links").exists()
    # Columns under a state filter: netid, recv-q, send-q, local path and inode, peer path and inode, process.
    conns = {int(row[4]): (int(row[6]), row[3], " ".join(row[7:])) for row in _ss("-xp", "state", "established")}
    for vm, other in ((ROUTER_A, ROUTER_B), (ROUTER_B, ROUTER_A)):
        fd, inode = ends[vm]
        peer, path, process = conns[inode]
        # Unnamed, held by this router's QEMU at that fd, its peer the other router's end.
        assert path == "*" and peer == ends[other][1], (vm, conns[inode])
        assert f"pid={r.pid(vm)},fd={fd})" in process, (vm, process)
    # Every Unix socket a router's QEMU listens on is its own VM's channel.
    for row in _ss("-lxp"):
        m = re.search(r"pid=(\d+)", " ".join(row))
        if m and int(m.group(1)) in pids:
            assert row[4].startswith(f"{r.run_dir}/{pids[int(m.group(1))]}/"), row
    # No TCP listener exists for the link, nor any QEMU of this project listening on TCP beyond loopback.
    for row in _ss("-ltp"):
        m = re.search(r"pid=(\d+)", " ".join(row))
        if m and int(m.group(1)) in pids:
            raise AssertionError(f"a router's QEMU listens on TCP: {row}")
        if m and int(m.group(1)) in {r.pid(vm) for vm in VMS}:
            assert row[3].startswith("127.0.0.1:"), row


def test_site_bridges_give_the_host_no_address(pontoon_range):
    r = pontoon_range
    devs = [r.bridge(SITE_A), r.bridge(SITE_B)]
    devs += [r.tap(vm, net) for vm in VMS for net in r.cfg["services"][vm]["networks"] if net in (SITE_A, SITE_B)]
    for dev in devs:
        addrs = subprocess.run(["ip", "-o", "addr", "show", "dev", dev], capture_output=True, text=True, check=True)
        assert not addrs.stdout.strip(), f"host holds an address on {dev}:\n{addrs.stdout}"
        assert Path(f"/proc/sys/net/ipv6/conf/{dev}/disable_ipv6").read_text().strip() == "1", dev


def test_doctor_passes_at_configured_memory(pontoon_range):
    out = pontoon_range.report("doctor")
    for vm in VMS:
        assert f"[ok] {vm}: {pontoon_range.cfg['services'][vm]['memory']} ram" in out, out


def test_memory_headroom_after_traffic(pontoon_range):
    r = pontoon_range
    for vm in VMS:
        meminfo = r.exec(vm, "cat /proc/meminfo")
        available = int(re.search(r"^MemAvailable:\s+(\d+) kB", meminfo, re.M).group(1))
        assert available >= MIN_AVAILABLE_KB, f"{vm}: {available} kB available, under {MIN_AVAILABLE_KB} kB:\n{meminfo}"
