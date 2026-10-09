"""Tests for `pontoon cp`: what crosses the 9p share, and that the host never follows what the guest leaves there."""

import os
import re

import pytest

from pontoon import commands, qemu, serial


@pytest.fixture(autouse=True)
def active_project(tmp_path, monkeypatch):
    run = str(tmp_path / "run")
    monkeypatch.setitem(qemu._active, "run_dir", run)
    monkeypatch.setitem(qemu._active, "state_dir", run)
    monkeypatch.setitem(qemu._active, "project", "test")
    monkeypatch.setattr(commands, "running_vms", lambda vms: dict.fromkeys(vms, 1))
    os.makedirs(qemu.share_dir("vm"))


CFG = {"services": {"vm": {}}}


def _guest(monkeypatch, act):
    """Stand in for the guest: `act(share_path, command)` plays its side of the copy; returns the commands sent."""
    sent: list[str] = []

    def fake_exec(vm, command, user, timeout_s=30):
        sent.append(command)
        name = re.search(r"/mnt/share/(\.pontoon-cp-\w+)", command).group(1)
        act(os.path.join(qemu.share_dir(vm), name), command)
        return "", 0

    monkeypatch.setattr(serial, "serial_exec", fake_exec)
    return sent


def test_cp_to_a_vm_stages_the_file_and_copies_it_with_its_mode(tmp_path, monkeypatch):
    src = tmp_path / "app.conf"
    src.write_text("conf")
    src.chmod(0o750)
    seen = {}
    sent = _guest(monkeypatch, lambda path, cmd: seen.update(data=open(path).read(), mode=os.stat(path).st_mode))

    commands.cmd_cp(CFG, str(src), "vm:/etc/my app.conf")

    assert seen["data"] == "conf" and seen["mode"] & 0o777 == 0o750
    assert "d='/etc/my app.conf'" in sent[0] and "chmod 750" in sent[0]
    assert os.listdir(qemu.share_dir("vm")) == []


def test_cp_to_a_vm_follows_a_host_symlink_in_the_source(tmp_path, monkeypatch):
    (tmp_path / "real").write_text("host data")
    os.symlink(tmp_path / "real", tmp_path / "link")
    seen = []
    sent = _guest(monkeypatch, lambda path, cmd: seen.append(open(path).read()))

    commands.cmd_cp(CFG, str(tmp_path / "link"), "vm:/tmp/")

    assert seen == ["host data"]
    assert "/real" in sent[0]


def test_cp_from_a_vm_writes_into_a_host_directory(tmp_path, monkeypatch):
    def guest_copies(path, cmd):
        with open(path, "w") as f:
            f.write("guest data")
        os.chmod(path, 0o640)

    sent = _guest(monkeypatch, guest_copies)
    out = tmp_path / "out"
    out.mkdir()

    commands.cmd_cp(CFG, "vm:/etc/hosts", str(out))

    assert sent[0].startswith("cp /etc/hosts /mnt/share/.pontoon-cp-")
    assert (out / "hosts").read_text() == "guest data"
    assert os.stat(out / "hosts").st_mode & 0o777 == 0o640
    assert os.listdir(qemu.share_dir("vm")) == []


def test_cp_from_a_vm_refuses_a_link_the_guest_left_in_the_share(tmp_path, monkeypatch):
    secret = tmp_path / "secret"
    secret.write_text("host secret")
    _guest(monkeypatch, lambda path, cmd: os.symlink(secret, path))
    dest = tmp_path / "dest"

    with pytest.raises(SystemExit):
        commands.cmd_cp(CFG, "vm:/etc/hosts", str(dest))

    assert not dest.exists()
    assert os.listdir(qemu.share_dir("vm")) == []
    assert secret.read_text() == "host secret"


def test_cp_from_a_vm_refuses_a_fifo_the_guest_left_in_the_share(tmp_path, monkeypatch):
    _guest(monkeypatch, lambda path, cmd: os.mkfifo(path))
    dest = tmp_path / "dest"

    with pytest.raises(SystemExit):
        commands.cmd_cp(CFG, "vm:/etc/hosts", str(dest))

    assert not dest.exists()
    assert os.listdir(qemu.share_dir("vm")) == []


def test_cp_fails_when_the_guest_copy_fails(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(serial, "serial_exec", lambda vm, command, user: ("cp: no such file", 1))

    with pytest.raises(SystemExit):
        commands.cmd_cp(CFG, "vm:/missing", str(tmp_path / "dest"))

    assert "cp: no such file" in capsys.readouterr().err
    assert not (tmp_path / "dest").exists()


@pytest.mark.parametrize(("src", "dest"), [("a", "b"), ("vm:/a", "vm:/b")])
def test_cp_needs_exactly_one_vm_side(src, dest):
    with pytest.raises(SystemExit):
        commands.cmd_cp(CFG, src, dest)


def test_cp_refuses_an_unknown_vm():
    with pytest.raises(SystemExit):
        commands.cmd_cp(CFG, "nope:/a", "b")
