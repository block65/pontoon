"""Tests for per-interface packet capture: config and the QEMU argv."""

import pytest
import yaml

from pontoon import qemu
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
