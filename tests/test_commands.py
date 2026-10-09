"""Tests for how lifecycle commands act on what they find running."""

import os
import tracemalloc
from pathlib import Path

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
    """Raised where a command would act on its verdict: stop or launch VMs."""


@pytest.fixture
def one_live_vm(tmp_path, monkeypatch):
    """One VM whose QEMU is running; returns the config, its console log path and the VMs a command tried to stop."""
    log = tmp_path / "vm.log"
    kernel = tmp_path / "vmlinuz"
    kernel.write_bytes(b"")
    stopped: list[str] = []

    def stop(running, verb):
        stopped.extend(running)
        raise _Stop

    def refuse(*args, **kwargs):
        raise _Stop

    monkeypatch.setattr(commands, "vm_log", lambda name: str(log))
    monkeypatch.setattr(commands, "console_sock", lambda name: str(tmp_path / "console.sock"))
    monkeypatch.setattr(commands, "running_vms", lambda vms: {vm: 4242 for vm in vms if vm == "vm"})
    monkeypatch.setattr(commands, "vm_status", lambda vm: "running")
    monkeypatch.setattr(commands, "orphaned_vms", lambda cfg: {})
    monkeypatch.setattr(commands, "iface_exists", lambda name: True)
    monkeypatch.setattr(commands, "check_network", lambda cfg: None)
    monkeypatch.setattr(commands, "other_projects", lambda cfg: [])
    # Past its verdict a command stops QEMUs and launches VMs; none of that may reach the host running the tests.
    monkeypatch.setattr(commands, "_stop", stop)
    monkeypatch.setattr(commands, "_launch", refuse)
    run = str(tmp_path / "run")
    monkeypatch.setattr(qemu, "_active", {"project": "test", "run_dir": run, "state_dir": run, "error": None})
    cfg = {
        "defaults": {"kernel": str(kernel)},
        "networks": {},
        "services": {"vm": {}},
        "_base": str(tmp_path),
        "_path": str(tmp_path / "pontoon.yml"),
        "_project": "test",
        "_run_dir": run,
    }
    os.makedirs(qemu.vm_dir("vm"))
    qemu.write_booted("vm", cfg)
    return cfg, log, stopped


def _run(which, cfg, capsys) -> bool:
    """Run `pontoon up` or `pontoon ps` and return whether it judged the VM booted."""
    if which == "status":
        commands.cmd_status(cfg)
        out = capsys.readouterr().out
        assert "running pid=4242" in out, out
        return "not booted" not in out
    commands.cmd_up(cfg)
    out = capsys.readouterr().out
    assert "all VMs up to date" in out
    return "never finished booting" not in out


@pytest.fixture(params=["up", "status"])
def which(request):
    return request.param


def test_boot_check_memory_does_not_grow_with_the_log(which, one_live_vm, capsys):
    cfg, log, _ = one_live_vm
    _write_log(log, before=10, after=200_000)
    assert log.stat().st_size > 100 * qemu.LOG_SCAN_CHUNK_BYTES

    tracemalloc.start()
    try:
        booted = _run(which, cfg, capsys)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert booted
    assert peak < 4 * qemu.LOG_SCAN_CHUNK_BYTES, f"peak {peak} bytes traced for a {log.stat().st_size} byte log"


def test_boot_token_long_before_the_end_of_the_log_still_counts(which, one_live_vm, capsys):
    cfg, log, _ = one_live_vm
    _write_log(log, before=0, after=10 * qemu.LOG_SCAN_CHUNK_BYTES // len(_NOISE_LINE))
    assert _run(which, cfg, capsys)


def test_running_vm_without_boot_token_is_reported_and_left_running(which, one_live_vm, capsys):
    cfg, log, stopped = one_live_vm
    _write_log(log, before=0, after=5 * qemu.LOG_SCAN_CHUNK_BYTES // len(_NOISE_LINE), token=False)
    assert not _run(which, cfg, capsys)
    assert stopped == []


@pytest.mark.parametrize("offset", range(-len(BOOT_TOKEN), 2))
def test_log_contains_finds_a_token_straddling_a_chunk_boundary(tmp_path, offset):
    log = tmp_path / "vm.log"
    log.write_bytes(b"x" * (qemu.LOG_SCAN_CHUNK_BYTES + offset) + BOOT_TOKEN.encode() + b"\n")
    assert qemu.log_contains(str(log), BOOT_TOKEN.encode())


def test_log_contains_missing_file_is_false(tmp_path):
    assert not qemu.log_contains(str(tmp_path / "absent.log"), BOOT_TOKEN.encode())


def test_up_recreates_a_vm_whose_initrd_was_rebuilt(one_live_vm, capsys):
    cfg, log, stopped = one_live_vm
    _write_log(log, 1, 1)
    build = Path(cfg["_base"]) / "vm" / "build"
    build.mkdir(parents=True)
    (build / "initrd-vm.gz").write_bytes(b"rebuilt")
    with pytest.raises(_Stop):
        commands.cmd_up(cfg)
    assert stopped == ["vm"]
    assert "recreating 1 VMs (initrd changed): vm" in capsys.readouterr().out


def test_up_leaves_a_vm_booted_from_the_current_initrd(one_live_vm, capsys):
    cfg, log, stopped = one_live_vm
    _write_log(log, 1, 1)
    build = Path(cfg["_base"]) / "vm" / "build"
    build.mkdir(parents=True)
    (build / "initrd-vm.gz").write_bytes(b"built")
    qemu.write_booted("vm", cfg)
    commands.cmd_up(cfg)
    assert "all VMs up to date" in capsys.readouterr().out
    assert stopped == []


def test_up_reports_a_changed_environment_without_recreating_the_vm(one_live_vm, capsys):
    cfg, log, stopped = one_live_vm
    _write_log(log, 1, 1)
    cfg["services"]["vm"]["environment"] = {"PASSWORD": "changed"}
    # Recorded at launch with other values (here: none), so the digest differs.
    commands.cmd_up(cfg)
    out = capsys.readouterr().out
    assert "environment changed since launch for vm" in out and "pontoon restart vm" in out, out
    assert "all VMs up to date" in out
    assert stopped == []


def test_up_is_quiet_about_an_environment_launched_as_is(one_live_vm, capsys):
    cfg, log, _ = one_live_vm
    _write_log(log, 1, 1)
    cfg["services"]["vm"]["environment"] = {"PASSWORD": "same"}
    qemu.write_booted("vm", cfg)
    commands.cmd_up(cfg)
    assert "environment changed" not in capsys.readouterr().out


# Launch order.


@pytest.fixture
def tiered(monkeypatch, tmp_path):
    """db ← app (service_healthy) ← web; returns the config and the order of launch, boot and health waits."""
    events: list[tuple[str, tuple[str, ...]]] = []
    running: dict[str, int] = {}

    def launch(cfg, vms):
        events.append(("launch", tuple(vms)))
        running.update({vm: 1 for vm in vms})
        return {vm: 1 for vm in vms}

    monkeypatch.setattr(commands, "launch_vms", launch)
    monkeypatch.setattr(commands, "wait_ready", lambda vms, timeout: events.append(("ready", tuple(vms))))
    monkeypatch.setattr(commands, "wait_healthy", lambda cfg, vms: events.append(("healthy", tuple(vms))))
    monkeypatch.setattr(commands, "running_vms", lambda vms: {vm: running[vm] for vm in vms if vm in running})
    monkeypatch.setattr(commands, "orphaned_vms", lambda cfg: {})
    monkeypatch.setattr(commands, "check_cids", lambda cfg, vms, own: None)
    monkeypatch.setattr(commands, "claim_project", lambda cfg: None)
    monkeypatch.setattr(commands, "mcp_disconnect", lambda vm: None)
    monkeypatch.setattr(commands, "_kill_parallel", lambda pids: [running.pop(vm) for vm in list(pids)])
    services = {
        "db": {"healthcheck": {}},
        "app": {"depends_on": {"db": {"condition": "service_healthy"}}},
        "web": {"depends_on": {"app": {"condition": "service_started"}}},
    }
    cfg = {"services": services, "_launch_order": [["db"], ["app"], ["web"]]}
    running.update({vm: 1 for vm in services})
    return cfg, events


def test_restart_relaunches_in_dependency_tiers(tiered):
    cfg, events = tiered
    commands.cmd_restart(cfg, ["web", "app", "db"])
    assert events == [
        ("launch", ("db",)),
        ("ready", ("db",)),
        ("healthy", ("db",)),
        ("launch", ("app",)),
        ("ready", ("app",)),
        ("healthy", ("app",)),
        ("launch", ("web",)),
        ("ready", ("web",)),
        ("healthy", ("web",)),
    ]


def test_restart_of_one_vm_launches_only_it(tiered):
    cfg, events = tiered
    commands.cmd_restart(cfg, ["app"])
    assert [e for e in events if e[0] == "launch"] == [("launch", ("app",))]


def test_link_sockets_are_shared_across_tiers_and_closed_after(tiered, monkeypatch, short_run_dir):
    cfg, events = tiered
    cfg["_links"] = {"wire": {"listener": "db", "connector": "web"}}
    seen = []
    monkeypatch.setattr(commands, "launch_vms", lambda cfg, vms: seen.append(cfg["_link_socks"]["wire"]) or {})
    commands.cmd_restart(cfg, ["db", "app", "web"])
    assert len(seen) == 3 and seen[0] is seen[2]
    assert seen[0].fileno() == -1, "pontoon kept its copy of the link socket open after the launch"
    assert "_link_socks" not in cfg


def test_restarting_one_end_of_a_link_is_refused(tiered):
    cfg, events = tiered
    cfg["_links"] = {"wire": {"listener": "db", "connector": "web"}}
    with pytest.raises(SystemExit):
        commands.cmd_restart(cfg, ["web"])
    assert not [e for e in events if e[0] == "launch"]
    assert commands.running_vms(["web"]), "web was stopped before the restart was refused"


def test_up_of_one_vm_starts_it_with_its_dependencies_only(tiered, monkeypatch, tmp_path):
    cfg, events = tiered
    kernel = tmp_path / "vmlinuz"
    kernel.write_bytes(b"")
    cfg.update(defaults={"kernel": str(kernel)}, _base=str(tmp_path))
    monkeypatch.setattr(commands, "check_network", lambda cfg: None)
    monkeypatch.setattr(commands, "_cleanup_stale_processes", lambda cfg: pytest.fail("cleaned up a live project"))
    commands._kill_parallel(dict.fromkeys(cfg["services"], 1))
    commands.cmd_up(cfg, ["app"])
    assert [e for e in events if e[0] == "launch"] == [("launch", ("db",)), ("launch", ("app",))]


def test_rm_refuses_a_running_vm_unless_told_to_stop_it(tiered, monkeypatch, tmp_path):
    cfg, _ = tiered
    monkeypatch.setattr(commands, "vm_dir", lambda vm: str(tmp_path / vm))
    monkeypatch.setattr(commands, "vm_status", lambda vm: "running" if commands.running_vms([vm]) else "exited")
    for vm in cfg["services"]:
        (tmp_path / vm).mkdir()
    with pytest.raises(SystemExit):
        commands.cmd_rm(cfg, ["web"])
    assert (tmp_path / "web").exists()
    commands.cmd_rm(cfg, ["web"], stop=True)
    assert not (tmp_path / "web").exists() and not commands.running_vms(["web"])


def test_rm_of_every_vm_skips_the_running_ones(tiered, monkeypatch, tmp_path):
    cfg, _ = tiered
    monkeypatch.setattr(commands, "vm_dir", lambda vm: str(tmp_path / vm))
    monkeypatch.setattr(commands, "vm_status", lambda vm: "running" if commands.running_vms([vm]) else "exited")
    for vm in cfg["services"]:
        (tmp_path / vm).mkdir()
    commands._kill_parallel({"db": 1})
    commands.cmd_rm(cfg)
    assert sorted(p.name for p in tmp_path.iterdir()) == ["app", "web"]


def test_down_of_named_vms_leaves_the_rest_of_the_project(tiered, monkeypatch, tmp_path):
    cfg, _ = tiered
    monkeypatch.setattr(commands, "vm_dir", lambda vm: str(tmp_path / "run" / vm))
    monkeypatch.setattr(commands, "vm_state_dir", lambda vm: str(tmp_path / "state" / vm))
    for vm in cfg["services"]:
        (tmp_path / "run" / vm).mkdir(parents=True)
        (tmp_path / "state" / vm).mkdir(parents=True)
    (tmp_path / "run" / "links").mkdir()
    commands.cmd_down(cfg, purge=True, vm_names=["web"])
    assert commands.running_vms(list(cfg["services"])) == {"db": 1, "app": 1}
    assert sorted(p.name for p in (tmp_path / "run").iterdir()) == ["app", "db", "links"]
    assert sorted(p.name for p in (tmp_path / "state").iterdir()) == ["app", "db"]


# build-kernel.


@pytest.fixture
def fake_docker(monkeypatch):
    """docker build that exports what the kernel Dockerfile does; records each run."""
    runs: list[list[str]] = []

    def run(argv, check):
        runs.append(argv)
        dest = Path(next(a for a in argv if a.startswith("type=local,dest=")).split("dest=", 1)[1])
        (dest / "vmlinuz").write_bytes(b"new kernel")
        (dest / "kernel.config").write_text("CONFIG_NF_CONNTRACK=y\n")

    monkeypatch.setattr(commands.subprocess, "run", run)
    return runs


def test_build_kernel_writes_where_defaults_kernel_points(tmp_path, fake_docker):
    shared = tmp_path / "single" / "vm" / "build" / "vmlinuz"
    cfg = {"defaults": {"kernel": str(shared)}, "_base": str(tmp_path / "two-sites")}
    commands.cmd_build_kernel(cfg)
    assert shared.read_bytes() == b"new kernel"
    assert (shared.parent / "vmlinuz.config").read_text() == "CONFIG_NF_CONNTRACK=y\n"
    assert not (tmp_path / "two-sites").exists()
    assert sorted(p.name for p in shared.parent.iterdir()) == ["vmlinuz", "vmlinuz.config"]


def test_build_kernel_without_defaults_kernel_writes_next_to_pontoon_yml(tmp_path, fake_docker):
    commands.cmd_build_kernel({"defaults": {}, "_base": str(tmp_path)})
    assert (tmp_path / "vm" / "build" / "vmlinuz").read_bytes() == b"new kernel"


def test_build_kernel_keeps_a_cached_kernel_unless_told_not_to(tmp_path, fake_docker, capsys):
    kernel = tmp_path / "vmlinuz"
    kernel.write_bytes(b"old kernel")
    cfg = {"defaults": {"kernel": str(kernel)}, "_base": str(tmp_path)}
    commands.cmd_build_kernel(cfg)
    assert kernel.read_bytes() == b"old kernel" and not fake_docker
    assert "--no-cache" in capsys.readouterr().out
    commands.cmd_build_kernel(cfg, force=True)
    assert kernel.read_bytes() == b"new kernel"


def test_failed_kernel_build_keeps_the_old_kernel(tmp_path, monkeypatch):
    kernel = tmp_path / "vmlinuz"
    kernel.write_bytes(b"old kernel")

    def fail(argv, check):
        raise commands.subprocess.CalledProcessError(1, argv)

    monkeypatch.setattr(commands.subprocess, "run", fail)
    with pytest.raises(commands.subprocess.CalledProcessError):
        commands.cmd_build_kernel({"defaults": {"kernel": str(kernel)}, "_base": str(tmp_path)}, force=True)
    assert kernel.read_bytes() == b"old kernel"
    assert [p.name for p in tmp_path.iterdir()] == ["vmlinuz"]
