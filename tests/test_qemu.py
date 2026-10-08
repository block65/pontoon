"""Tests for QEMU command builder."""

import pytest

from pontoon import qemu
from pontoon.network import tap_name
from pontoon.qemu import build_kernel_cmdline, build_qemu_cmd, cid_for_vm


@pytest.fixture(autouse=True)
def active_project(tmp_path, monkeypatch):
    run = str(tmp_path / "run")
    monkeypatch.setitem(qemu._active, "run_dir", run)
    monkeypatch.setitem(qemu._active, "owner", str(tmp_path / "pontoon.yml"))
    return run


def _make_cfg(services: dict, networks: dict | None = None) -> dict:
    return {
        "defaults": {"kernel": "/tmp/vmlinuz"},
        "networks": networks or {"net": {"subnet": "10.0.0.0/24"}},
        "services": services,
        "_base": "/tmp",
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
    cfg["_scope"] = "alpha"
    cmd = " ".join(build_qemu_cmd("vm", cfg["services"]["vm"], cfg))
    assert f"path={active_project}/vm-console.sock," in cmd
    assert f"path={active_project}/vm-mcp.sock," in cmd
    assert f"path={active_project}/share/vm," in cmd
    assert f"ifname={tap_name('alpha', 'vm', 0)}," in cmd
    assert "/tmp/pontoon/" not in cmd


def test_qemu_cmd_without_scope_uses_legacy_tap():
    cfg = _make_cfg({"vm": {"networks": {"net": {"ipv4_address": "10.0.0.10"}}}})
    cmd = " ".join(build_qemu_cmd("vm", cfg["services"]["vm"], cfg))
    assert f"ifname={tap_name(None, 'vm', 0)}," in cmd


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


def test_build_kernel_cmdline_masquerade():
    cfg = _make_cfg(
        services={
            "gw": {
                "networks": {
                    "inner": {"ipv4_address": "10.0.1.1"},
                    "outer": {"ipv4_address": "10.0.2.1", "masquerade": True},
                },
            }
        },
        networks={
            "inner": {"subnet": "10.0.1.0/24"},
            "outer": {"subnet": "10.0.2.0/24"},
        },
    )
    cmdline = build_kernel_cmdline("gw", cfg["services"]["gw"], cfg)
    assert "net.forward=1" in cmdline
    assert "net.masquerade=eth1" in cmdline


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


def test_build_qemu_cmd_includes_vsock():
    cfg = _make_cfg(
        services={
            "attacker": {
                "layers": ["base"],
                "networks": {"net": {"ipv4_address": "10.0.0.10"}},
            }
        },
        networks={"net": {"subnet": "10.0.0.0/24"}},
    )
    cmd = build_qemu_cmd("attacker", cfg["services"]["attacker"], cfg)
    vsock_args = [a for a in cmd if "vhost-vsock-device" in a]
    assert vsock_args, "vsock device not in QEMU command"
    assert "guest-cid=3" in vsock_args[0]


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


def _make_link_cfg() -> dict:
    return {
        "defaults": {"kernel": "/tmp/vmlinuz"},
        "networks": {"wire": {"link": True}},
        "services": {
            "entry": {"networks": {"wire": {"ipv4_address": "10.99.9.1"}}},
            "exit": {"networks": {"wire": {"ipv4_address": "10.99.9.2"}}},
        },
        "_base": "/tmp",
        "_links": {"wire": {"listener": "entry", "connector": "exit"}},
        "_link_ports": {"wire": 54321},
    }


def test_link_listener_uses_socket_listen():
    cfg = _make_link_cfg()
    cmd = build_qemu_cmd("entry", cfg["services"]["entry"], cfg)
    assert any("socket" in a and "listen=:54321" in a for a in cmd)
    assert not any("tap" in a for a in cmd)


def test_link_connector_uses_socket_connect():
    cfg = _make_link_cfg()
    cmd = build_qemu_cmd("exit", cfg["services"]["exit"], cfg)
    assert any("socket" in a and "connect=127.0.0.1:54321" in a for a in cmd)
    assert not any("tap" in a for a in cmd)


def test_link_kernel_cmdline_still_assigns_ip():
    cfg = _make_link_cfg()
    cmdline = build_kernel_cmdline("entry", cfg["services"]["entry"], cfg)
    assert "net.ip=eth0:10.99.9.1/24" in cmdline
