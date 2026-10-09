"""One web VM on one bridge, reached from the host."""

from __future__ import annotations

import os
import re
import secrets
import signal
import time

VM = "single-web"
NET = "single"


def _url(r, path: str = "/") -> str:
    host = r.cfg["services"][VM]["networks"][NET]["ipv4_address"]
    return f"http://{host}{path}"


def test_vm_is_running_and_healthy(pontoon_range):
    r = pontoon_range
    ps = r.pontoon("ps").stdout
    assert f"[{VM}] running" in ps, ps
    r.wait_healthy(VM)


def test_doctor_passes_at_configured_memory(pontoon_range):
    # Guards the 64m sizing: doctor fails when the initrd leaves too little headroom.
    out = pontoon_range.pontoon("doctor").stdout
    assert f"[ok] {VM}: 64m ram" in out, out


def test_eth0_has_exactly_the_configured_address(pontoon_range):
    r = pontoon_range
    iface = r.iface(VM, NET)
    assert iface == "eth0"
    assert r.ipv4_addrs(VM, iface) == [r.address(VM, NET)]


def test_http_from_host_reaches_this_vm(pontoon_range):
    r = pontoon_range
    status, body = r.http_get(_url(r))
    assert status == 200
    assert "pontoon single" in body, body

    # A token only this boot of this VM knows proves the answer came from it.
    token = secrets.token_hex(16)
    r.exec(VM, f"echo {token} > /var/www/check-{token}.txt")
    status, body = r.http_get(_url(r, f"/check-{token}.txt"))
    assert (status, body.strip()) == (200, token)


def test_exec_round_trips(pontoon_range):
    r = pontoon_range
    token = secrets.token_hex(16)
    assert r.exec(VM, f"echo {token}", user="root").strip() == token
    assert r.exec(VM, f"echo {token}", user="pontoon").strip() == token
    assert r.exec(VM, "id -un", user="root").strip() == "root"
    assert r.exec(VM, "id -un", user="pontoon").strip() == "pontoon"
    # Quoting survives the trip into the guest shell.
    payload = f"a b  '{token}' \"$HOME\""
    assert r.exec(VM, f"printf '%s\\n' {payload}", user="pontoon").splitlines() == [
        "a",
        "b",
        token,
        "/home/pontoon",
    ]
    r.exec(VM, "false", expect_rc=1)


def test_exec_streams_20mb_through_the_agent_without_oom(pontoon_range):
    # 20 MB is more than this 64 MB VM has free; an agent that buffered it would be OOM-killed.
    r = pontoon_range
    size = 20 * 1024 * 1024
    agent_pid = r.exec(VM, "echo $PPID")
    out = r.exec(VM, f"yes 0123456789abcdef | head -c {size}; grep VmHWM /proc/$PPID/status", timeout=60)
    dropped = int(re.search(r"\[pontoon: (\d+) bytes of output truncated\]", out).group(1))
    assert dropped > size - 64 * 1024, f"only {dropped} bytes streamed past the host's cap"
    peak_kb = int(re.search(r"VmHWM:\s+(\d+) kB", out).group(1))
    assert peak_kb < 2048, f"agent peak RSS {peak_kb} kB while streaming"
    # The same agent answers: it was not OOM-killed and respawned by init.
    assert r.exec(VM, "echo $PPID") == agent_pid


def test_restart_returns_healthy(pontoon_range):
    r = pontoon_range
    old_pid = r.pid(VM)
    marker = f"/tmp/pre-restart-{secrets.token_hex(8)}"
    r.exec(VM, f"touch {marker}")

    r.pontoon("restart", VM, timeout=120)

    assert r.pid(VM) != old_pid
    # rootfs is tmpfs: a file from before the restart means it did not reboot.
    r.exec(VM, f"test ! -e {marker}")
    r.wait_healthy(VM)
    assert r.ipv4_addrs(VM, "eth0") == [r.address(VM, NET)]
    status, body = r.http_get(_url(r))
    assert status == 200 and "pontoon single" in body


def test_ps_reports_a_killed_qemu_exited_and_start_brings_it_back(pontoon_range):
    r = pontoon_range
    pid = r.pid(VM)
    os.kill(pid, signal.SIGKILL)
    deadline = time.monotonic() + 5
    while r.vm_ps_status(VM) != "exited" and time.monotonic() < deadline:
        time.sleep(0.1)
    assert r.vm_ps_status(VM) == "exited"

    r.pontoon("start", VM, timeout=60)
    assert r.vm_ps_status(VM) == "running"
    assert r.pid(VM) != pid
    r.wait_healthy(VM)
