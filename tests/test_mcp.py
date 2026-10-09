"""Tests for MCP tools that touch the host: vm_cp's share discipline and topology_get's output."""

import json
import os

import pytest

from pontoon import mcp, qemu


@pytest.fixture(autouse=True)
def active_project(tmp_path, monkeypatch):
    run = str(tmp_path / "run")
    monkeypatch.setitem(qemu._active, "run_dir", run)
    monkeypatch.setitem(qemu._active, "state_dir", run)
    monkeypatch.setitem(qemu._active, "project", "test")


@pytest.fixture
def sent(monkeypatch):
    """Commands vm_cp sends the guest, with what the share held for the guest to copy at that moment."""
    calls: list[tuple[str, str]] = []

    def fake_send(vm, cmd, timeout_s, user):
        share = qemu.share_dir(vm)
        held = {n: open(os.path.join(share, n)).read() for n in os.listdir(share)}
        calls.append((cmd, held))
        return ""

    monkeypatch.setattr(mcp, "serial_send_recv", fake_send)
    return calls


def _cfg(project) -> dict:
    return {"_base": str(project), "services": {"vm": {}}}


def test_vm_cp_replaces_a_link_the_guest_planted_instead_of_writing_through_it(tmp_path, sent):
    project = tmp_path / "project"
    project.mkdir()
    (project / "app.conf").write_text("new")
    victim = tmp_path / "victim"
    victim.write_text("host file")
    share = qemu.share_dir("vm")
    os.makedirs(share)
    os.symlink(victim, os.path.join(share, "app.conf"))

    out = mcp.handle_tool_call("vm_cp", {"vm": "vm", "src": "app.conf", "dst": "/etc/my app.conf"}, _cfg(project))

    assert not out.get("isError"), out
    assert victim.read_text() == "host file"
    assert sent == [("cp /mnt/share/app.conf '/etc/my app.conf'", {"app.conf": "new"})]
    assert os.listdir(share) == []


def test_vm_cp_refuses_sources_outside_the_project(tmp_path, sent):
    project = tmp_path / "project"
    project.mkdir()
    (tmp_path / "secret").write_text("x")
    os.symlink(tmp_path / "secret", project / "link")

    for src in (str(tmp_path / "secret"), "../secret", "link"):
        out = mcp.handle_tool_call("vm_cp", {"vm": "vm", "src": src, "dst": "/tmp/x"}, _cfg(project))
        assert out.get("isError"), src
        assert "outside the project directory" in out["content"][0]["text"]
    assert sent == []


def test_topology_get_blanks_environment_values():
    cfg = {
        "services": {
            "app": {"memory": "64m", "environment": {"DB_PASSWORD": "hunter2"}},
            "db": {"memory": "64m"},
        }
    }

    out = mcp.handle_tool_call("topology_get", {}, cfg)

    text = out["content"][0]["text"]
    assert "hunter2" not in text
    assert json.loads(text)["services"]["app"]["environment"] == {"DB_PASSWORD": ""}
    assert cfg["services"]["app"]["environment"] == {"DB_PASSWORD": "hunter2"}
