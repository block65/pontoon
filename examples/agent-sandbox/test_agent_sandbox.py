"""An agent VM whose only way out is a gateway that allowlists names, firewalls the rest, and decrypts its TLS."""

from __future__ import annotations

import re
import secrets
import time

from pcaps import pcap_frames, tcp_flow, tcp_payload

AGENT = "agent"
GATEWAY = "gateway"
INET = "inet"
VMS = (AGENT, GATEWAY, INET)
SANDBOX = "sandbox"
WAN = "wan"

ALLOWED = "allowed.test"
DENIED = "denied.test"
HTTPS_PORT = 443
SANDBOX_CA = "/usr/local/share/ca-certificates/sandbox-ca.crt"

# Each VM must keep this much memory available after the checks' traffic, the
# doctor's boot headroom; less and the next allocation can OOM the guest.
MIN_AVAILABLE_KB = 15 * 1024

# Bounds a connection meant to fail: gateway drops it without an answer.
PROBE_TIMEOUT_S = 2

# How long nginx may take to write a request's log line after the response.
LOG_WAIT_S = 3

# curl's exit statuses for the three ways a fetch fails here.
CURL_COULD_NOT_RESOLVE = 6
CURL_TIMED_OUT = 28
CURL_TLS_CONNECT = 35


def _ip(r, vm: str, net: str) -> str:
    return r.cfg["services"][vm]["networks"][net]["ipv4_address"]


def _rc(r, vm: str, command: str, timeout: int = 10) -> tuple[int, str]:
    """Exit status and merged output of a command expected to fail some of the time."""
    out = r.exec(vm, f"{command} 2>&1; echo rc=$?", timeout=timeout)
    body, _, rc = out.rpartition("rc=")
    return int(rc), body


def _curl(r, args: str) -> tuple[int, str]:
    """agent's curl: exit status and the body, stripped."""
    rc, out = _rc(r, AGENT, f"curl -sS --max-time {PROBE_TIMEOUT_S} {args}", timeout=PROBE_TIMEOUT_S + 8)
    return rc, out.strip()


def _put_token(r, site: str) -> tuple[str, str]:
    """A file only this boot of inet holds under site's root: (its path, its contents)."""
    token = secrets.token_hex(16)
    r.exec(INET, f"echo {token} > /var/www/{site}/check-{token}.txt")
    return f"/check-{token}.txt", token


def _gateway_log(r) -> str:
    return r.vm_log(GATEWAY).read_text(errors="replace")


def _wait_for_log(r, pattern: str) -> re.Match[str]:
    deadline = time.monotonic() + LOG_WAIT_S
    while True:
        if m := re.search(pattern, _gateway_log(r)):
            return m
        if time.monotonic() > deadline:
            raise AssertionError(f"no line matching {pattern!r} in {r.vm_log(GATEWAY)}")
        time.sleep(0.2)


def _iptables_packets(r, table: str, chain: str, pattern: str) -> int:
    """Packets the one rule in table/chain whose `-L -v -n -x` line matches pattern has matched."""
    out = r.exec(GATEWAY, f"iptables -t {table} -L {chain} -v -n -x")
    hits = [int(m.group(1)) for line in out.splitlines() if (m := re.match(r"\s*(\d+)\s+\d+\s+" + pattern, line))]
    assert len(hits) == 1, f"expected one {chain} rule matching {pattern!r}:\n{out}"
    return hits[0]


def _forward_drops(r) -> int:
    return _iptables_packets(r, "filter", "FORWARD", rf"DROP\s.*\s{r.iface(GATEWAY, SANDBOX)}\s+\*\s")


def _dnat_packets(r) -> int:
    return _iptables_packets(r, "nat", "PREROUTING", rf"DNAT\s.*\s{r.iface(GATEWAY, SANDBOX)}\s+\*\s.*dpt:{HTTPS_PORT}\b")


def test_all_vms_running_and_healthy(pontoon_range):
    r = pontoon_range
    ps = r.report("ps")
    for vm in VMS:
        assert f"[{vm}] running" in ps, ps
        r.wait_healthy(vm)


def test_agent_resolves_through_gateway_and_trusts_its_ca(pontoon_range):
    r = pontoon_range
    gw = _ip(r, GATEWAY, SANDBOX)
    assert r.exec(AGENT, "cat /etc/resolv.conf").strip() == f"nameserver {gw}"
    routes = r.exec(AGENT, "ip -4 route show").splitlines()
    assert [x.split()[:3] for x in routes if x.startswith("default")] == [["default", "via", gw]]
    # The CA is in the bundle OpenSSL reads, and the runtimes that keep their own are pointed at it.
    ca = r.exec(AGENT, f"cat {SANDBOX_CA}").strip()
    assert ca in r.exec(AGENT, "cat /etc/ssl/certs/ca-certificates.crt"), "sandbox CA missing from the bundle"
    env = dict(line.split("=", 1) for line in r.exec(AGENT, "env").splitlines() if "=" in line)
    assert env.get("SSL_CERT_FILE") == "/etc/ssl/certs/ca-certificates.crt", env
    assert env.get("NODE_EXTRA_CA_CERTS") == SANDBOX_CA, env


def test_allowed_fetch_is_decrypted_and_logged_by_gateway(pontoon_range):
    r = pontoon_range
    agent_ip, inet_ip = _ip(r, AGENT, SANDBOX), _ip(r, INET, WAN)
    cap = r.capture_file(AGENT, SANDBOX)
    before = len(pcap_frames(cap))
    dnat_before = _dnat_packets(r)

    path, token = _put_token(r, ALLOWED)
    # Verified against the sandbox CA alone: the certificate agent sees is gateway's, not inet's.
    rc, body = _curl(r, f"--cacert {SANDBOX_CA} https://{ALLOWED}{path}")
    assert (rc, body) == (0, token), body
    assert _dnat_packets(r) > dnat_before

    # gateway logged the request in the clear, and fetched it from inet.
    _wait_for_log(
        r,
        rf"https {re.escape(agent_ip)} sni={re.escape(ALLOWED)} \"GET {re.escape(path)} HTTP/1\.1\" 200 \d+ "
        rf"upstream={re.escape(inet_ip)}:{HTTPS_PORT}",
    )

    # On the wire agent dialled inet's address, and the token never crossed it in the clear.
    frames = pcap_frames(cap)[before:]
    to_inet = [f for f in frames if (flow := tcp_flow(f)) and flow[2] == agent_ip and flow[4:] == (inet_ip, HTTPS_PORT)]
    assert to_inet, f"no TCP from {agent_ip} to {inet_ip}:{HTTPS_PORT} in {cap}"
    assert ALLOWED.encode() in b"".join(map(tcp_payload, to_inet)), "no SNI in agent's ClientHello"
    assert not [f for f in frames if token.encode() in f], f"token {token} in the clear in {cap}"


def test_host_header_cannot_steer_an_allowed_connection_elsewhere(pontoon_range):
    r = pontoon_range
    _, token = _put_token(r, DENIED)
    rc, code = _curl(r, f"-o /dev/null -w '%{{http_code}}' -H 'Host: {DENIED}' https://{ALLOWED}/check-{token}.txt")
    assert (rc, code) == (0, "421"), code


def test_denied_name_fails_at_dns(pontoon_range):
    r = pontoon_range
    rc, out = _curl(r, f"https://{DENIED}/")
    assert rc == CURL_COULD_NOT_RESOLVE, out
    # A name only this check asks for, so the log line can only be its answer.
    name = f"check-{secrets.token_hex(4)}.{DENIED}"
    rc, out = _rc(r, AGENT, f"nslookup {name}")
    assert rc != 0 and "NXDOMAIN" in out, out
    _wait_for_log(r, rf"config {re.escape(name)} is NXDOMAIN")


def test_names_gateway_holds_no_certificate_for_fail_the_handshake(pontoon_range):
    r = pontoon_range
    inet_ip = _ip(r, INET, WAN)
    # Dialling inet's address directly, by bare address (no SNI) or under the denied name.
    for args in (f"https://{inet_ip}/", f"--resolve {DENIED}:{HTTPS_PORT}:{inet_ip} https://{DENIED}/"):
        rc, out = _curl(r, args)
        assert rc == CURL_TLS_CONNECT, (args, out)


def test_direct_connection_to_inet_fails_at_the_firewall(pontoon_range):
    r = pontoon_range
    inet_ip = _ip(r, INET, WAN)
    # inet answers on port 80: gateway itself reaches it.
    assert "allowed.test" in r.exec(GATEWAY, f"wget -T {PROBE_TIMEOUT_S} -qO- http://{inet_ip}/")
    drops = _forward_drops(r)
    rc, out = _curl(r, f"http://{inet_ip}/")
    assert rc == CURL_TIMED_OUT, out
    assert _forward_drops(r) > drops
    # Nor any resolver but gateway's.
    rc, out = _rc(r, AGENT, f"timeout {PROBE_TIMEOUT_S} nslookup {ALLOWED} {inet_ip}")
    assert rc != 0, out


def test_capture_on_the_agent_link_holds_its_traffic(pontoon_range):
    r = pontoon_range
    cap = r.capture_file(AGENT, SANDBOX)
    assert cap.is_file() and cap.stat().st_size > 24, cap
    agent_mac = r.mac(AGENT, 0)
    assert any((flow := tcp_flow(f)) and flow[0] == agent_mac for f in pcap_frames(cap)), cap


def test_doctor_passes_at_configured_memory(pontoon_range):
    r = pontoon_range
    out = r.report("doctor")
    for vm in VMS:
        assert f"[ok] {vm}: {r.cfg['services'][vm]['memory']} ram" in out, out


def test_memory_headroom_after_traffic(pontoon_range):
    r = pontoon_range
    for vm in VMS:
        meminfo = r.exec(vm, "cat /proc/meminfo")
        available = int(re.search(r"^MemAvailable:\s+(\d+) kB", meminfo, re.M).group(1))
        assert available >= MIN_AVAILABLE_KB, f"{vm}: {available} kB available, under {MIN_AVAILABLE_KB} kB:\n{meminfo}"
