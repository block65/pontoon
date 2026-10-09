"""A client on an internal LAN reaches a WAN server only through a masquerading router."""

from __future__ import annotations

import ipaddress
import re
import secrets
import socket
import subprocess
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from pcaps import ipv4_hosts, pcap_frames, tcp_flow

CLIENT = "client"
ROUTER = "router"
INET = "inet"
LAN = "lan"
WAN = "wan"
HTTP_PORT = 80

# Each VM must keep this much memory available after the checks' traffic, the
# doctor's boot headroom; less and the next allocation can OOM the guest.
MIN_AVAILABLE_KB = 15 * 1024

# Bounds a connection meant to fail; router answers an unroutable one with ICMP at once.
PROBE_TIMEOUT_S = 2


def _ip(r, vm: str, net: str) -> str:
    return r.cfg["services"][vm]["networks"][net]["ipv4_address"]


def _host_wan_ip(r) -> str:
    """The address `network up` gives the host on the WAN bridge."""
    subnet = ipaddress.ip_network(r.cfg["networks"][WAN]["subnet"])
    return str(subnet.network_address + 254)


def _rc(r, vm: str, command: str, timeout: int = 10) -> tuple[int, str]:
    """Exit status and merged output of a command expected to fail some of the time."""
    out = r.exec(vm, f"{command} 2>&1; echo rc=$?", timeout=timeout)
    body, _, rc = out.rpartition("rc=")
    return int(rc), body


def _fetch(r, url: str) -> tuple[int, str]:
    """client's wget of url: exit status and the body, stripped."""
    rc, out = _rc(r, CLIENT, f"wget -T {PROBE_TIMEOUT_S} -qO- {url}", timeout=PROBE_TIMEOUT_S + 8)
    return rc, out.strip()


def _masquerade_packets(r) -> int:
    """Packets the router's MASQUERADE rule on its WAN interface has matched, by netfilter's own counter."""
    wan = r.iface(ROUTER, WAN)
    out = r.exec(ROUTER, "iptables -t nat -L POSTROUTING -v -n -x")
    hits = [
        int(m.group(1))
        for line in out.splitlines()
        if (m := re.match(r"\s*(\d+)\s+\d+\s+MASQUERADE\s.*\s" + re.escape(wan) + r"\s", line))
    ]
    assert len(hits) == 1, f"expected one MASQUERADE rule out {wan}:\n{out}"
    return hits[0]


@contextmanager
def _host_listener() -> Iterator[tuple[int, str, list[tuple[str, str]]]]:
    """A TCP server on every host address, answering HTTP with a token.

    Yields (port, token, accepted), where accepted gains (host address the
    connection reached, peer address) for each connection taken.
    """
    token = secrets.token_hex(16)
    accepted: list[tuple[str, str]] = []
    stop = threading.Event()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", 0))
    srv.listen()
    srv.settimeout(0.2)

    def serve() -> None:
        while not stop.is_set():
            try:
                conn, peer = srv.accept()
            except TimeoutError:
                continue
            with conn:
                accepted.append((conn.getsockname()[0], peer[0]))
                conn.sendall(f"HTTP/1.0 200 OK\r\nContent-Length: {len(token)}\r\n\r\n{token}".encode())

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield srv.getsockname()[1], token, accepted
    finally:
        stop.set()
        thread.join()
        srv.close()


def test_all_vms_running_and_healthy(pontoon_range):
    r = pontoon_range
    ps = r.pontoon("ps").stdout
    for vm in (CLIENT, ROUTER, INET):
        assert f"[{vm}] running" in ps, ps
        r.wait_healthy(vm)


def test_each_vm_holds_exactly_its_addresses(pontoon_range):
    r = pontoon_range
    for vm, nets in ((CLIENT, [LAN]), (ROUTER, [LAN, WAN]), (INET, [WAN])):
        for net in nets:
            assert r.ipv4_addrs(vm, r.iface(vm, net)) == [r.address(vm, net)], (vm, net)


def test_routes_send_the_lan_out_through_router_and_nowhere_else(pontoon_range):
    r = pontoon_range
    router_lan = _ip(r, ROUTER, LAN)
    lan_eth = r.iface(CLIENT, LAN)

    routes = r.exec(CLIENT, "ip -4 route show").splitlines()
    assert [x.split()[:5] for x in routes if x.startswith("default")] == [
        ["default", "via", router_lan, "dev", lan_eth]
    ]
    assert len(routes) == 2, routes  # the default and the LAN's connected route
    assert f"via {router_lan} " in r.exec(CLIENT, f"ip route get {_ip(r, INET, WAN)}")

    # No default on router or inet: router forwards between its two subnets
    # only, and inet's replies reach the LAN only through router's masquerade.
    for vm in (ROUTER, INET):
        vm_routes = r.exec(vm, "ip -4 route show").splitlines()
        assert not [x for x in vm_routes if x.startswith("default")], (vm, vm_routes)
    rc, out = _rc(r, INET, f"ip route get {_ip(r, CLIENT, LAN)}")
    assert rc != 0 and "unreachable" in out.lower(), out


def test_router_forwards_ipv4_only_and_masquerades_on_wan(pontoon_range):
    r = pontoon_range
    wan = r.iface(ROUTER, WAN)
    assert wan == "eth1"
    assert r.exec(ROUTER, "cat /proc/sys/net/ipv4/ip_forward").strip() == "1"
    # The guests have IPv6 link-local addresses; router must not carry IPv6 between LAN and WAN.
    assert r.exec(ROUTER, "cat /proc/sys/net/ipv6/conf/all/forwarding").strip() == "0"
    rules = r.exec(ROUTER, "iptables -t nat -S POSTROUTING").splitlines()
    assert f"-A POSTROUTING -o {wan} -j MASQUERADE" in rules, rules


# One rule per match and target a stateful firewall such as ufw loads, in a
# chain of its own so nothing it does reaches the router's traffic.
STATEFUL_PROBE_RULES = (
    "-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
    "-m state --state INVALID -j DROP",
    "-m limit --limit 3/min -j LOG --log-prefix probe",
    "-m recent --set",
    "-p tcp -m multiport --dports 22,80 -m comment --comment probe -j REJECT",
    "-m addrtype --dst-type MULTICAST -j RETURN",
)


def test_router_kernel_supports_stateful_filtering(pontoon_range):
    r = pontoon_range
    # The connection table is there to read.
    r.exec(ROUTER, "test -r /proc/net/nf_conntrack")
    chain = f"probe-{secrets.token_hex(3)}"
    for tool in ("iptables", "ip6tables"):
        r.exec(ROUTER, f"{tool} -N {chain}")
        try:
            for rule in STATEFUL_PROBE_RULES:
                rc, out = _rc(r, ROUTER, f"{tool} -A {chain} {rule}")
                assert rc == 0, f"{tool} rejected `{rule}`: {out}"
        finally:
            r.exec(ROUTER, f"{tool} -F {chain} && {tool} -X {chain}")


def test_client_fetches_from_inet_through_router_nat(pontoon_range):
    r = pontoon_range
    client_ip, router_wan, inet_ip = _ip(r, CLIENT, LAN), _ip(r, ROUTER, WAN), _ip(r, INET, WAN)
    caps = {
        "router-lan": r.capture_file(ROUTER, LAN),
        "router-wan": r.capture_file(ROUTER, WAN),
        "inet-wan": r.capture_file(INET, WAN),
    }
    before = {k: len(pcap_frames(p)) for k, p in caps.items()}
    nat_before = _masquerade_packets(r)

    # A token only this boot of inet holds: the answer can only come from it.
    token = secrets.token_hex(16)
    r.exec(INET, f"echo {token} > /var/www/check-{token}.txt")
    rc, body = _fetch(r, f"http://{inet_ip}/check-{token}.txt")
    assert (rc, body) == (0, token), body

    # netfilter in the guest kernel matched the request's first packet and rewrote it.
    assert _masquerade_packets(r) > nat_before

    new = {k: pcap_frames(p)[before[k] :] for k, p in caps.items()}
    to_inet = {
        k: [f for f in map(tcp_flow, frames) if f and f[4:] == (inet_ip, HTTP_PORT)] for k, frames in new.items()
    }

    # On the LAN the request still carries client's address...
    lan_seen = {f[:3] for f in to_inet["router-lan"]}
    assert lan_seen == {(r.mac(CLIENT, 0), r.mac(ROUTER, 0), client_ip)}, to_inet["router-lan"]
    # ...and on the WAN, router's, sent from router's WAN NIC.
    for k in ("router-wan", "inet-wan"):
        assert to_inet[k], f"no TCP to {inet_ip}:{HTTP_PORT} in {caps[k]}"
        assert {(f[0], f[2]) for f in to_inet[k]} == {(r.mac(ROUTER, 1), router_wan)}, to_inet[k]

    # client's LAN address never appears on the WAN, in this fetch or before it.
    for k, frames in (("router-wan", new["router-wan"]), ("inet-wan", pcap_frames(caps["inet-wan"]))):
        leaked = [h for h in map(ipv4_hosts, frames) if h and client_ip in h]
        assert not leaked, f"{client_ip} on the WAN in {caps[k]}: {leaked}"


def _host_addresses() -> list[str]:
    out = subprocess.run(["ip", "-o", "-4", "addr", "show"], capture_output=True, text=True, check=True).stdout
    return [line.split()[3] for line in out.splitlines()]


def test_client_reaches_the_host_only_at_its_wan_address_and_only_as_router(pontoon_range):
    r = pontoon_range
    host_wan, router_wan = _host_wan_ip(r), _ip(r, ROUTER, WAN)
    # Every other host address: other bridges, docker, the uplink. router has no route to any of them.
    others = sorted(
        {a.split("/")[0] for a in _host_addresses() if not a.startswith("127.") and a.split("/")[0] != host_wan}
    )
    with _host_listener() as (port, token, accepted):
        # Whether the host answers at all is the host firewall's call (ufw, for
        # one, drops it); what pontoon owns is that nothing else is reachable.
        rc, body = _fetch(r, f"http://{host_wan}:{port}/")
        host_answers = rc == 0
        if host_answers:
            assert body == token, body
        reached = []
        for addr in others:
            rc, _ = _fetch(r, f"http://{addr}:{port}/")
            if rc == 0:
                reached.append(addr)
    assert not reached, f"client reached host addresses beyond the WAN bridge: {reached}"
    # The one connection the host took came in on the WAN bridge from router's
    # address: the host never sees client's LAN address.
    assert accepted == ([(host_wan, router_wan)] if host_answers else []), accepted


def test_without_router_forwarding_client_reaches_nothing_beyond_the_lan(pontoon_range):
    r = pontoon_range
    inet_ip = _ip(r, INET, WAN)
    token = secrets.token_hex(16)
    r.exec(INET, f"echo {token} > /var/www/check-{token}.txt")
    url = f"http://{inet_ip}/check-{token}.txt"
    assert _fetch(r, url) == (0, token), "client cannot reach inet through router"

    with _host_listener() as (port, _, accepted):
        r.exec(ROUTER, "echo 0 > /proc/sys/net/ipv4/ip_forward")
        try:
            assert _fetch(r, url)[0] != 0, "client reached inet with router not forwarding"
            assert _fetch(r, f"http://{_host_wan_ip(r)}:{port}/")[0] != 0, "client reached the host directly"
        finally:
            r.exec(ROUTER, "echo 1 > /proc/sys/net/ipv4/ip_forward")
    assert accepted == [], accepted
    assert _fetch(r, url) == (0, token)
    r.wait_healthy(ROUTER)


def test_lan_bridge_gives_the_host_no_address_and_no_route(pontoon_range):
    r = pontoon_range
    for dev in (r.bridge(LAN), r.tap(CLIENT, LAN), r.tap(ROUTER, LAN)):
        addrs = subprocess.run(["ip", "-o", "addr", "show", "dev", dev], capture_output=True, text=True, check=True)
        assert not addrs.stdout.strip(), f"host holds an address on {dev}:\n{addrs.stdout}"
        # An fe80:: address would let the LAN reach host services bound to [::].
        assert Path(f"/proc/sys/net/ipv6/conf/{dev}/disable_ipv6").read_text().strip() == "1", dev

    # The host's route to client leaves by neither of this example's bridges.
    route = subprocess.run(["ip", "-o", "route", "get", _ip(r, CLIENT, LAN)], capture_output=True, text=True).stdout
    m = re.search(r"\bdev (\S+)", route)
    assert m is None or m.group(1) not in {r.bridge(LAN), r.bridge(WAN)}, route


def test_doctor_passes_at_configured_memory(pontoon_range):
    out = pontoon_range.pontoon("doctor").stdout
    for vm in (CLIENT, ROUTER, INET):
        assert f"[ok] {vm}: 64m ram" in out, out


def test_memory_headroom_after_traffic(pontoon_range):
    r = pontoon_range
    for vm in (CLIENT, ROUTER, INET):
        meminfo = r.exec(vm, "cat /proc/meminfo")
        available = int(re.search(r"^MemAvailable:\s+(\d+) kB", meminfo, re.M).group(1))
        assert available >= MIN_AVAILABLE_KB, f"{vm}: {available} kB available, under {MIN_AVAILABLE_KB} kB:\n{meminfo}"
