"""Tests for QEMU command builder."""

import os
import socket
import stat
import subprocess
import sys
import tracemalloc

import pytest

from pontoon import mcp, qemu
from pontoon.network import tap_name
from pontoon.qemu import build_kernel_cmdline, build_qemu_cmd, cid_for_vm, read_log_tail


@pytest.fixture(autouse=True)
def active_project(tmp_path, monkeypatch):
    run = str(tmp_path / "run")
    monkeypatch.setitem(qemu._active, "run_dir", run)
    monkeypatch.setitem(qemu._active, "state_dir", run)
    monkeypatch.setitem(qemu._active, "project", "test")
    return run


def _make_cfg(services: dict, networks: dict | None = None) -> dict:
    return {
        "defaults": {"kernel": "/tmp/vmlinuz"},
        "networks": networks or {"net": {"subnet": "10.0.0.0/24"}},
        "services": services,
        "_base": "/tmp",
        "_project": "test",
    }


def test_cid_for_vm_base():
    cfg = _make_cfg({"attacker": {}, "gateway": {}})
    assert cid_for_vm(cfg, "attacker") == 3
    assert cid_for_vm(cfg, "gateway") == 4


def test_cid_base_comes_from_project():
    cfg = _make_cfg({"a": {}, "b": {}})
    cfg["_cid_base"] = 40
    assert cid_for_vm(cfg, "a") == 40
    assert cid_for_vm(cfg, "b") == 41


def test_run_dir_required():
    qemu._active["run_dir"] = None
    with pytest.raises(RuntimeError):
        qemu.console_sock("vm")


def test_qemu_cmd_paths_and_taps_are_project_scoped(active_project):
    cfg = _make_cfg({"vm": {"networks": {"net": {"ipv4_address": "10.0.0.10"}}}})
    cfg["_project"] = "alpha"
    argv = build_qemu_cmd("vm", cfg["services"]["vm"], cfg)
    cmd = " ".join(argv)
    assert f"path={active_project}/vm/console.sock," in cmd
    assert f"path={active_project}/vm/mcp.sock," in cmd
    assert f"path={active_project}/vm/agent.sock," in cmd
    assert f"path={active_project}/vm/share," in cmd
    assert f"logfile={active_project}/vm/console.log" in cmd
    assert argv[argv.index("-pidfile") + 1] == f"{active_project}/vm/pid"
    assert qemu.qemu_name_of(argv) == "pontoon.test.vm"
    assert f"ifname={tap_name('alpha', 0, 'vm', 0)}," in cmd
    assert "/tmp/pontoon" not in cmd


def test_cid_deterministic():
    cfg = _make_cfg({"a": {}, "b": {}, "c": {}})
    assert cid_for_vm(cfg, "a") == 3
    assert cid_for_vm(cfg, "b") == 4
    assert cid_for_vm(cfg, "c") == 5


def test_build_kernel_cmdline_basic():
    cfg = _make_cfg(
        services={
            "attacker": {
                "networks": {"net": {"ipv4_address": "10.0.0.10"}},
            }
        },
        networks={"net": {"subnet": "10.0.0.0/24"}},
    )
    cmdline = build_kernel_cmdline("attacker", cfg["services"]["attacker"], cfg)
    assert "console=ttyS0" in cmdline
    assert "rdinit=/init" in cmdline
    assert "net.ip=eth0:10.0.0.10/24" in cmdline


def test_build_kernel_cmdline_gateway():
    cfg = _make_cfg(
        services={
            "vm": {
                "networks": {"net": {"ipv4_address": "10.0.0.5", "gateway": "10.0.0.1"}},
            }
        },
        networks={"net": {"subnet": "10.0.0.0/24"}},
    )
    cmdline = build_kernel_cmdline("vm", cfg["services"]["vm"], cfg)
    assert "net.gw=10.0.0.1" in cmdline


def test_build_kernel_cmdline_sets_no_guest_policy_for_two_interfaces():
    """Forwarding and NAT are the image's to configure; two NICs give addresses and nothing else."""
    cfg = _make_cfg(
        services={
            "gw": {
                "networks": {
                    "inner": {"ipv4_address": "10.0.1.1"},
                    "outer": {"ipv4_address": "10.0.2.1"},
                },
            }
        },
        networks={
            "inner": {"subnet": "10.0.1.0/24"},
            "outer": {"subnet": "10.0.2.0/24"},
        },
    )
    cmdline = build_kernel_cmdline("gw", cfg["services"]["gw"], cfg)
    assert "net.ip=eth0:10.0.1.1/24,eth1:10.0.2.1/24" in cmdline.split()
    assert "net.forward" not in cmdline
    assert "net.masquerade" not in cmdline


def test_build_kernel_cmdline_extra_args():
    cfg = _make_cfg(
        services={
            "vm": {
                "networks": {"net": {"ipv4_address": "10.0.0.5"}},
                "kernel_args": {"svc.start": "myapp", "svc.myapp.role": "entry"},
            }
        },
        networks={"net": {"subnet": "10.0.0.0/24"}},
    )
    cmdline = build_kernel_cmdline("vm", cfg["services"]["vm"], cfg)
    assert "svc.start=myapp" in cmdline
    assert "svc.myapp.role=entry" in cmdline


def test_vsock_device_only_for_services_that_ask():
    cfg = _make_cfg(services={"plain": {}, "off": {"vsock": False}, "agent": {"vsock": True}})
    for vm in ("plain", "off"):
        assert not [a for a in build_qemu_cmd(vm, cfg["services"][vm], cfg) if "vhost-vsock" in a]
    cmd = build_qemu_cmd("agent", cfg["services"]["agent"], cfg)
    # Positional: the services before it keep their CIDs whether or not they use vsock.
    assert cmd[cmd.index("vhost-vsock-device,guest-cid=5") - 1] == "-device"
    assert qemu.guest_cid(cmd) == 5


def test_qemu_creates_sockets_only_its_user_can_reach(tmp_path):
    path = tmp_path / "console.sock"
    code = f"import socket; socket.socket(socket.AF_UNIX).bind({str(path)!r})"
    subprocess.run([sys.executable, "-c", code], preexec_fn=qemu._qemu_preexec, check=True)
    assert stat.S_ISSOCK(os.stat(path).st_mode)
    assert os.stat(path).st_mode & 0o777 == 0o600


def test_build_qemu_cmd_microvm():
    cfg = _make_cfg(
        services={
            "vm": {
                "networks": {"net": {"ipv4_address": "10.0.0.10"}},
            }
        },
        networks={"net": {"subnet": "10.0.0.0/24"}},
    )
    cmd = build_qemu_cmd("vm", cfg["services"]["vm"], cfg)
    assert "-M" in cmd
    idx = cmd.index("-M")
    assert "microvm" in cmd[idx + 1]


@pytest.fixture
def link_cfg(short_run_dir):
    cfg = {
        "defaults": {"kernel": "/tmp/vmlinuz"},
        "networks": {"wire": {"link": True}},
        "services": {
            "entry": {"networks": {"wire": {"ipv4_address": "10.99.9.1"}}},
            "exit": {"networks": {"wire": {"ipv4_address": "10.99.9.2"}}},
        },
        "_base": "/tmp",
        "_links": {"wire": {"listener": "entry", "connector": "exit"}},
    }
    cfg["_link_socks"] = qemu.open_link_sockets(cfg)
    yield cfg
    qemu.close_link_sockets(cfg["_link_socks"])


def _netdev(cmd: list[str]) -> str:
    return cmd[cmd.index("-netdev") + 1]


def test_link_socket_is_a_unix_socket_only_its_owner_can_reach(link_cfg, short_run_dir):
    sock = link_cfg["_link_socks"]["wire"]
    path = qemu.link_sock("wire")
    assert path == f"{short_run_dir}/links/wire.sock"
    assert sock.family == socket.AF_UNIX and sock.getsockname() == path
    assert sock.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) == 1
    assert stat.S_ISSOCK(os.stat(path).st_mode)
    assert os.stat(path).st_mode & 0o777 == 0o600
    assert os.stat(qemu.links_dir()).st_mode & 0o777 == 0o700


def test_link_socket_accepts_before_any_qemu_runs(link_cfg):
    """No ordering the connector depends on: a connection made before the listener's QEMU starts waits."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as early:
        early.settimeout(1)
        early.connect(qemu.link_sock("wire"))


def test_link_socket_left_by_an_earlier_launch_is_replaced(link_cfg):
    qemu.close_link_sockets(link_cfg["_link_socks"])
    link_cfg["_link_socks"] = qemu.open_link_sockets(link_cfg)
    assert link_cfg["_link_socks"]["wire"].getsockname() == qemu.link_sock("wire")


def test_only_links_with_an_end_launching_get_a_socket(link_cfg):
    link_cfg["services"]["other"] = {}
    assert qemu.open_link_sockets(link_cfg, ["other"]) == {}


def test_link_listener_takes_pontoons_listening_socket(link_cfg):
    fd = link_cfg["_link_socks"]["wire"].fileno()
    cmd = build_qemu_cmd("entry", link_cfg["services"]["entry"], link_cfg)
    assert _netdev(cmd) == f"stream,id=net0,server=on,addr.type=fd,addr.str={fd}"
    assert qemu.link_fds("entry", link_cfg) == (fd,)
    assert not any("tap" in a for a in cmd)


def test_link_connector_connects_to_the_unix_socket(link_cfg):
    cmd = build_qemu_cmd("exit", link_cfg["services"]["exit"], link_cfg)
    assert _netdev(cmd) == f"stream,id=net0,server=off,addr.type=unix,addr.path={qemu.link_sock('wire')}"
    assert qemu.link_fds("exit", link_cfg) == ()
    assert not any("tap" in a for a in cmd)
    assert not any("inet" in a for a in cmd)


def test_link_kernel_cmdline_still_assigns_ip(link_cfg):
    cmdline = build_kernel_cmdline("entry", link_cfg["services"]["entry"], link_cfg)
    assert "net.ip=eth0:10.99.9.1/24" in cmdline


def _vm_logs(monkeypatch, path, lines):
    monkeypatch.setattr(mcp, "vm_log", lambda name: str(path))
    result = mcp.handle_tool_call("vm_logs", {"vm": "vm", "lines": lines}, {"services": {"vm": {}}})
    assert not result.get("isError"), result
    return result["content"][0]["text"]


def test_vm_logs_reads_only_the_end_of_a_large_log(tmp_path, monkeypatch):
    log = tmp_path / "vm.log"
    with open(log, "wb") as f:
        for i in range(200_000):
            f.write(f"line {i:06d} {'x' * 40}\r\n".encode())
    assert log.stat().st_size > 100 * qemu.LOG_TAIL_MAX_BYTES
    # The first tool call imports modules; keep that out of the measurement.
    _vm_logs(monkeypatch, log, 1)

    tracemalloc.start()
    try:
        text = _vm_logs(monkeypatch, log, 50)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert text == "".join(f"line {i:06d} {'x' * 40}\n" for i in range(199_950, 200_000))
    assert peak < 4 * qemu.LOG_TAIL_MAX_BYTES, f"peak {peak} bytes traced for a {log.stat().st_size} byte log"


def test_log_tail_marks_lines_beyond_the_byte_limit(tmp_path, monkeypatch):
    log = tmp_path / "vm.log"
    line_len = 1000
    n = 3 * qemu.LOG_TAIL_MAX_BYTES // line_len
    log.write_bytes(b"".join(f"{i:04d}".encode() + b"y" * (line_len - 5) + b"\n" for i in range(n)))

    text = _vm_logs(monkeypatch, log, n)

    first, _, rest = text.partition("\n")
    assert first == f"[pontoon: earlier lines omitted, log tail limited to {qemu.LOG_TAIL_MAX_BYTES} bytes]"
    kept = rest.splitlines()
    assert 0 < len(kept) <= qemu.LOG_TAIL_MAX_BYTES // line_len
    assert all(len(line) == line_len - 1 for line in kept), "a partial line leaked in at the window edge"
    assert kept[-1].startswith(f"{n - 1:04d}")


def test_log_tail_keeps_a_line_that_starts_exactly_at_the_window(tmp_path, monkeypatch):
    monkeypatch.setattr(qemu, "LOG_TAIL_MAX_BYTES", 10)
    log = tmp_path / "vm.log"
    log.write_bytes(b"aaaaaaaa\nbbbbbbbbb\n")

    assert read_log_tail(str(log), 5) == "[pontoon: earlier lines omitted, log tail limited to 10 bytes]\nbbbbbbbbb\n"
    assert read_log_tail(str(log), 1) == "bbbbbbbbb\n"
    assert read_log_tail(str(log), 0) == ""


def test_log_tail_of_a_small_log_is_whole(tmp_path):
    log = tmp_path / "vm.log"
    log.write_bytes(b"one\r\ntwo\n\xffthree")

    assert read_log_tail(str(log), 50) == "one\ntwo\n\ufffdthree"
    assert read_log_tail(str(log), 2) == "two\n\ufffdthree"
