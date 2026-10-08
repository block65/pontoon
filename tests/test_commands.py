"""Tests for how `pontoon up` and `pontoon status` decide a running VM has booted."""

import tracemalloc

import pytest

from pontoon import commands, qemu
from pontoon.serial import BOOT_TOKEN

_NOISE_LINE = b"guest console noise " + b"z" * 100 + b"\r\n"


def _write_log(path, before: int, after: int, token: bool = True) -> None:
    """A log with `before` noise lines, the boot token, then `after` noise lines."""
    with open(path, "wb") as f:
        f.write(_NOISE_LINE * before)
        if token:
            f.write(f"init: {BOOT_TOKEN}\r\n".encode())
        for _ in range(after // 1000):
            f.write(_NOISE_LINE * 1000)
        f.write(_NOISE_LINE * (after % 1000))


class _Stop(Exception):
    """Raised where `up` would act on its verdict: kill, clean up or launch."""


@pytest.fixture
def one_live_vm(tmp_path, monkeypatch):
    """One VM whose QEMU process is alive; returns the config, its log path and the VMs `up` tried to kill."""
    log = tmp_path / "vm.log"
    kernel = tmp_path / "vmlinuz"
    kernel.write_bytes(b"")
    killed: list[str] = []

    def kill(vms):
        killed.extend(vms)
        raise _Stop

    def refuse(*args, **kwargs):
        raise _Stop

    monkeypatch.setattr(commands, "vm_log", lambda name: str(log))
    monkeypatch.setattr(commands, "console_sock", lambda name: str(tmp_path / "console.sock"))
    monkeypatch.setattr(commands, "load_state", lambda: {"pids": {"vm": 4242}})
    monkeypatch.setattr(commands, "pid_alive", lambda pid: True)
    monkeypatch.setattr(commands, "iface_exists", lambda name: True)
    monkeypatch.setattr(commands, "check_network", lambda cfg: None)
    monkeypatch.setattr(commands, "_find_orphaned_qemu", lambda cfg, known: {})
    monkeypatch.setattr(commands, "other_projects", lambda cfg: [])
    # Past its verdict `up` kills processes, removes the project runtime directory
    # and launches VMs; none of that may reach the host running the tests.
    monkeypatch.setattr(commands, "_kill_parallel", kill)
    monkeypatch.setattr(commands, "_cleanup_stale_processes", refuse)
    run = str(tmp_path / "run")
    monkeypatch.setitem(qemu._active, "run_dir", run)
    monkeypatch.setitem(qemu._active, "owner", str(tmp_path / "pontoon.yml"))
    monkeypatch.setattr(commands.shutil, "rmtree", refuse)
    monkeypatch.setattr(commands, "launch_vms", refuse)
    monkeypatch.setattr(commands, "launch_vm", refuse)
    cfg = {
        "defaults": {"kernel": str(kernel)},
        "networks": {},
        "services": {"vm": {}},
        "_base": str(tmp_path),
        "_path": str(tmp_path / "pontoon.yml"),
        "_project": "test",
        "_legacy": False,
        "_scope": "test",
        "_run_dir": run,
    }
    return cfg, log, killed


def _run(which, cfg, killed, capsys) -> bool:
    """Run `pontoon up` or `pontoon status` and return whether it judged the VM booted."""
    if which == "status":
        commands.cmd_status(cfg)
        out = capsys.readouterr().out
        assert ("running pid=4242" in out) != ("zombie pid=4242" in out), out
        return "running pid=4242" in out
    try:
        commands.cmd_up(cfg)
    except _Stop:
        assert killed == ["vm"], "up stopped somewhere other than killing the zombie"
        return False
    assert "all VMs up to date" in capsys.readouterr().out
    return True


@pytest.fixture(params=["up", "status"])
def which(request):
    return request.param


def test_boot_check_memory_does_not_grow_with_the_log(which, one_live_vm, capsys):
    cfg, log, killed = one_live_vm
    _write_log(log, before=10, after=200_000)
    assert log.stat().st_size > 100 * qemu.LOG_SCAN_CHUNK_BYTES

    tracemalloc.start()
    try:
        booted = _run(which, cfg, killed, capsys)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert booted
    assert peak < 4 * qemu.LOG_SCAN_CHUNK_BYTES, f"peak {peak} bytes traced for a {log.stat().st_size} byte log"


def test_boot_token_long_before_the_end_of_the_log_still_counts(which, one_live_vm, capsys):
    cfg, log, killed = one_live_vm
    _write_log(log, before=0, after=10 * qemu.LOG_SCAN_CHUNK_BYTES // len(_NOISE_LINE))
    assert _run(which, cfg, killed, capsys)
    assert killed == []


def test_log_without_boot_token_is_a_zombie(which, one_live_vm, capsys):
    cfg, log, killed = one_live_vm
    _write_log(log, before=0, after=5 * qemu.LOG_SCAN_CHUNK_BYTES // len(_NOISE_LINE), token=False)
    assert not _run(which, cfg, killed, capsys)


@pytest.mark.parametrize("offset", range(-len(BOOT_TOKEN), 2))
def test_log_contains_finds_a_token_straddling_a_chunk_boundary(tmp_path, offset):
    log = tmp_path / "vm.log"
    log.write_bytes(b"x" * (qemu.LOG_SCAN_CHUNK_BYTES + offset) + BOOT_TOKEN.encode() + b"\n")
    assert qemu.log_contains(str(log), BOOT_TOKEN.encode())


def test_log_contains_missing_file_is_false(tmp_path):
    assert not qemu.log_contains(str(tmp_path / "absent.log"), BOOT_TOKEN.encode())
