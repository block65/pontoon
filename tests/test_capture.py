"""Tests for per-interface packet capture: config, the QEMU argv, and finding the pcap."""

import os
import shutil

import pytest
import yaml

from pontoon import mcp, qemu
from pontoon.commands import resolve_capture
from pontoon.compose import parse_compose
from pontoon.qemu import build_qemu_cmd, capture_file, close_link_sockets, open_link_sockets


@pytest.fixture(autouse=True)
def active_project(tmp_path, monkeypatch):
    run = str(tmp_path / "run")
    monkeypatch.setitem(qemu._active, "run_dir", run)
    monkeypatch.setitem(qemu._active, "state_dir", run)
    monkeypatch.setitem(qemu._active, "project", "test")
    return run


def _compose(tmp_path, services: dict, networks: dict | None = None) -> dict:
    path = tmp_path / "pontoon.yml"
    content = {
        "defaults": {"kernel": "/tmp/vmlinuz"},
        "networks": networks or {"lan": {"subnet": "10.0.0.0/24"}, "dmz": {"subnet": "10.0.1.0/24"}},
        "services": services,
    }
    path.write_text(yaml.dump(content, sort_keys=False))
    cfg = parse_compose(str(path))
    cfg["_project"] = "test"
    return cfg


def _dumps(cmd: list[str]) -> list[str]:
    return [cmd[i + 1] for i, a in enumerate(cmd) if a == "-object" and cmd[i + 1].startswith("filter-dump,")]


def test_capture_is_off_by_default(tmp_path):
    cfg = _compose(tmp_path, {"vm": {"networks": {"lan": {"ipv4_address": "10.0.0.10"}}}})
    assert _dumps(build_qemu_cmd("vm", cfg["services"]["vm"], cfg)) == []


def test_capture_dumps_only_the_marked_nic(tmp_path, active_project):
    cfg = _compose(
        tmp_path,
        {
            "vm": {
                "networks": {
                    "lan": {"ipv4_address": "10.0.0.10"},
                    "dmz": {"ipv4_address": "10.0.1.10", "capture": True},
                }
            }
        },
    )
    cmd = build_qemu_cmd("vm", cfg["services"]["vm"], cfg)
    # dmz is the second attachment, so its NIC is netdev net1.
    assert _dumps(cmd) == [f"filter-dump,id=capture1,netdev=net1,file={active_project}/vm/dmz.pcap"]


def test_capture_snaplen_becomes_maxlen(tmp_path):
    cfg = _compose(tmp_path, {"vm": {"networks": {"lan": {"capture": {"snaplen": 128}}}}})
    (dump,) = _dumps(build_qemu_cmd("vm", cfg["services"]["vm"], cfg))
    assert dump.endswith(",maxlen=128")


def test_capture_false_is_off(tmp_path):
    cfg = _compose(tmp_path, {"vm": {"networks": {"lan": {"capture": False}}}})
    assert "capture" not in cfg["services"]["vm"]["networks"]["lan"]
    assert _dumps(build_qemu_cmd("vm", cfg["services"]["vm"], cfg)) == []


def test_capture_works_on_both_ends_of_a_link(tmp_path, short_run_dir):
    cfg = _compose(
        tmp_path,
        {"a": {"networks": {"wire": {"capture": True}}}, "b": {"networks": {"wire": {"capture": True}}}},
        networks={"wire": {"link": True}},
    )
    cfg["_link_socks"] = open_link_sockets(cfg)
    try:
        for vm in ("a", "b"):
            cmd = build_qemu_cmd(vm, cfg["services"][vm], cfg)
            assert _dumps(cmd) == [f"filter-dump,id=capture0,netdev=net0,file={capture_file(vm, 'wire')}"]
            assert any(a.startswith("stream,id=net0,") for a in cmd)
    finally:
        close_link_sockets(cfg["_link_socks"])


@pytest.mark.parametrize("bad", ["yes", 1, {"snaplen": 0}, {"snaplen": "big"}, {"snaplen": True}, {"size": 1}])
def test_capture_rejects_bad_values(tmp_path, bad):
    with pytest.raises(SystemExit):
        _compose(tmp_path, {"vm": {"networks": {"lan": {"capture": bad}}}})


def _two_captures(tmp_path) -> dict:
    return _compose(
        tmp_path,
        {
            "vm": {
                "networks": {
                    "lan": {"ipv4_address": "10.0.0.10", "capture": True},
                    "dmz": {"ipv4_address": "10.0.1.10", "capture": True},
                }
            },
            "quiet": {"networks": {"lan": {"ipv4_address": "10.0.0.11"}}},
        },
    )


def _touch(path: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    open(path, "wb").close()


def test_resolve_capture_by_name_ip_and_network(tmp_path):
    cfg = _two_captures(tmp_path)
    _touch(capture_file("vm", "dmz"))
    assert resolve_capture(cfg, "vm", "dmz") == capture_file("vm", "dmz")
    assert resolve_capture(cfg, "10.0.1.10", "dmz") == capture_file("vm", "dmz")


def test_resolve_capture_needs_a_network_when_several_are_captured(tmp_path):
    cfg = _two_captures(tmp_path)
    with pytest.raises(ValueError, match="lan, dmz; name one"):
        resolve_capture(cfg, "vm", None)


def test_resolve_capture_explains_what_is_missing(tmp_path):
    cfg = _two_captures(tmp_path)
    with pytest.raises(ValueError, match="captures no network"):
        resolve_capture(cfg, "quiet", None)
    with pytest.raises(ValueError, match="does not capture lan"):
        resolve_capture(cfg, "quiet", "lan")
    with pytest.raises(ValueError, match="not attached"):
        resolve_capture(cfg, "quiet", "dmz")
    with pytest.raises(ValueError, match="is vm running"):
        resolve_capture(cfg, "vm", "lan")
    with pytest.raises(ValueError, match="unknown VM"):
        resolve_capture(cfg, "nobody", None)


@pytest.mark.skipif(shutil.which("tcpdump") is None, reason="needs tcpdump")
def test_vm_capture_tool_returns_the_last_packets(tmp_path):
    cfg = _two_captures(tmp_path)
    path = capture_file("vm", "lan")
    _touch(path)
    # A pcap with no packets yet: what a VM's capture holds before any traffic.
    with open(path, "wb") as f:
        f.write(bytes.fromhex("d4c3b2a1020004000000000000000000ffff000001000000"))
    out = mcp.handle_tool_call("vm_capture", {"vm": "vm", "network": "lan"}, cfg)
    assert not out.get("isError"), out
    assert out["content"][0]["text"] == "(no packets matched)"


def test_vm_capture_tool_reports_capture_off(tmp_path):
    cfg = _two_captures(tmp_path)
    out = mcp.handle_tool_call("vm_capture", {"vm": "quiet"}, cfg)
    assert out.get("isError")
    assert "captures no network" in out["content"][0]["text"]
