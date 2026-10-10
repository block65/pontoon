"""A web VM behind a NAT router: the host reaches web on the LAN, web reaches the WAN through router."""

from __future__ import annotations

import ipaddress
import re
import secrets
import socket
import threading
from collections.abc import Iterator
from contextlib import contextmanager

ROUTER = "router"
WEB = "web"
LAN = "lan"
WAN = "wan"

# Bounds a connection the host firewall may drop rather than refuse.
PROBE_TIMEOUT_S = 2


def _ip(r, vm: str, net: str) -> str:
    return r.cfg["services"][vm]["networks"][net]["ipv4_address"]


def _host_ip(r, net: str) -> str:
    """The address `network up` gives the host on a non-internal bridge."""
    subnet = ipaddress.ip_network(r.cfg["networks"][net]["subnet"])
    return str(subnet.network_address + 254)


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


def test_both_vms_running_and_web_healthy(pontoon_range):
    r = pontoon_range
    ps = r.report("ps")
    for vm in (ROUTER, WEB):
        assert f"[{vm}] running" in ps, ps
    r.wait_healthy(WEB)


def test_web_launched_only_after_router_was_ready(pontoon_range):
    up = pontoon_range.up_output
    ready, launch = up.find(f"[{ROUTER}] ready"), up.find(f"launching tier ({WEB})")
    assert -1 < ready < launch, f"expected router ready before web's tier launched:\n{up}"


def test_each_vm_holds_exactly_its_addresses(pontoon_range):
    r = pontoon_range
    for vm, nets in ((ROUTER, [LAN, WAN]), (WEB, [LAN])):
        for net in nets:
            assert r.ipv4_addrs(vm, r.iface(vm, net)) == [r.address(vm, net)], (vm, net)


def test_web_routes_off_the_lan_through_router(pontoon_range):
    r = pontoon_range
    router_lan = _ip(r, ROUTER, LAN)
    routes = r.exec(WEB, "ip -4 route show").splitlines()
    assert [x.split()[:5] for x in routes if x.startswith("default")] == [
        ["default", "via", router_lan, "dev", r.iface(WEB, LAN)]
    ], routes
    assert f"via {router_lan} " in r.exec(WEB, f"ip route get {_host_ip(r, WAN)}")


def test_router_forwards_and_masquerades_on_wan(pontoon_range):
    r = pontoon_range
    wan = r.iface(ROUTER, WAN)
    assert wan == "eth1"
    assert r.exec(ROUTER, "cat /proc/sys/net/ipv4/ip_forward").strip() == "1"
    rules = r.exec(ROUTER, "iptables -t nat -S POSTROUTING").splitlines()
    assert f"-A POSTROUTING -o {wan} -j MASQUERADE" in rules, rules


def test_http_from_host_reaches_web(pontoon_range):
    r = pontoon_range
    url = f"http://{_ip(r, WEB, LAN)}"
    status, body = r.http_get(f"{url}/")
    assert status == 200
    assert "pontoon quickstart" in body, body

    # A token only this boot of web knows proves the answer came from it.
    token = secrets.token_hex(16)
    r.exec(WEB, f"echo {token} > /var/www/check-{token}.txt")
    status, body = r.http_get(f"{url}/check-{token}.txt")
    assert (status, body.strip()) == (200, token)


def test_web_reaches_the_wan_as_router(pontoon_range):
    r = pontoon_range
    web_ip, router_wan, host_wan = _ip(r, WEB, LAN), _ip(r, ROUTER, WAN), _host_ip(r, WAN)
    nat_before = _masquerade_packets(r)
    with _host_listener() as (port, token, accepted):
        out = r.exec(
            WEB, f"wget -T {PROBE_TIMEOUT_S} -qO- http://{host_wan}:{port}/ 2>&1; echo rc=$?", timeout=PROBE_TIMEOUT_S + 8
        )
    body, _, rc = out.rpartition("rc=")

    # netfilter in router's kernel rewrote the connection's source to router's WAN address,
    # whether or not the host firewall let it through.
    assert _masquerade_packets(r) > nat_before
    conntrack = r.exec(ROUTER, "cat /proc/net/nf_conntrack")
    flow = re.compile(
        rf"\bsrc={re.escape(web_ip)} dst={re.escape(host_wan)} sport=\d+ dport={port}\b"
        rf".*\bsrc={re.escape(host_wan)} dst={re.escape(router_wan)} sport={port}\b"
    )
    assert any(flow.search(line) for line in conntrack.splitlines()), conntrack

    # Whether the host answers is the host firewall's call; when it does, it saw router, never web.
    if int(rc) == 0:
        assert body.strip() == token, body
        assert accepted == [(host_wan, router_wan)], accepted
    else:
        assert accepted == [], accepted


def test_doctor_passes_at_configured_memory(pontoon_range):
    out = pontoon_range.report("doctor")
    for vm in (ROUTER, WEB):
        assert f"[ok] {vm}: 64m ram" in out, out
