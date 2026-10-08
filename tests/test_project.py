"""Tests for project scoping: names, runtime directory isolation, ownership, and vsock CIDs."""

import json
import os
import random
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest
import yaml

from pontoon import commands, paths, project, qemu
from pontoon.compose import parse_compose
from pontoon.network import cfg_bridge, cfg_tap, tap_name
from pontoon.project import (
    apply_project,
    check_cids,
    check_claim,
    cid_conflicts,
    claim_project,
    free_cid_base,
    normalize_name,
    other_projects,
    project_owner,
    resolve_cid_base,
    resolve_project_name,
)

REPO_ROOT = Path(__file__).resolve().parent.parent

# Random so the project's bridge names can never be real bridges on the test host.
NET = f"n{secrets.token_hex(3)}"


@pytest.fixture(autouse=True)
def isolated_roots(tmp_path, monkeypatch, request):
    """Point the user's runtime and state directories at tmp; returns the pontoon roots under them."""
    # Short: socket paths under it must fit AF_UNIX's 108 bytes.
    xdg_run = Path(tempfile.mkdtemp(prefix="pt-"))
    request.addfinalizer(lambda: shutil.rmtree(xdg_run, ignore_errors=True))
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(xdg_run))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg-state"))
    monkeypatch.delenv(project.ENV_PROJECT_NAME, raising=False)
    monkeypatch.delenv(project.ENV_CID_BASE, raising=False)
    monkeypatch.setattr(qemu, "_active", dict(qemu._active))
    return xdg_run / "pontoon", tmp_path / "xdg-state" / "pontoon"


def _rand(prefix: str) -> str:
    return f"{prefix}{secrets.token_hex(3)}"


def _compose(directory: Path, vms: list[str], extra: dict | None = None) -> str:
    directory.mkdir(parents=True, exist_ok=True)
    content = {
        "networks": {NET: {"subnet": "10.10.0.0/24"}},
        "services": {vm: {"networks": {NET: {"ipv4_address": f"10.10.0.{i + 10}"}}} for i, vm in enumerate(vms)},
        **(extra or {}),
    }
    path = directory / "pontoon.yml"
    path.write_text(yaml.dump(content))
    print(f"compose {path}: {content}")
    return str(path)


def _cfg(directory: Path, vms: list[str], extra: dict | None = None, cli_name: str | None = None) -> dict:
    cfg = parse_compose(_compose(directory, vms, extra))
    apply_project(cfg, cli_name)
    return cfg


def _run_vm(holder, run_dir: Path, project_name: str, vm: str) -> subprocess.Popen:
    """A process standing in for a running VM's QEMU: it holds the VM's pidfile lock under its -name."""
    (run_dir / vm).mkdir(parents=True, exist_ok=True)
    return holder(str(run_dir / vm / "pid"), qemu.qemu_name(project_name, vm))


# Name resolution.


def test_name_precedence_cli_env_yml_dir(tmp_path):
    path = str(tmp_path / "Some Dir" / "pontoon.yml")
    assert resolve_project_name("cli", "env", "yml", path) == "cli"
    assert resolve_project_name(None, "env", "yml", path) == "env"
    assert resolve_project_name(None, None, "yml", path) == "yml"
    assert resolve_project_name(None, None, None, path) == "somedir"


def test_directory_name_is_normalized():
    assert normalize_name("My.Range_2") == "myrange_2"
    assert normalize_name("--x") == "x"


@pytest.mark.parametrize("bad", ["Upper", "has space", "-lead", "a/b", 7])
def test_explicit_invalid_name_is_rejected(tmp_path, bad):
    with pytest.raises(SystemExit):
        resolve_project_name(None, None, bad, str(tmp_path / "pontoon.yml"))


def test_underivable_directory_name_is_rejected(tmp_path):
    with pytest.raises(SystemExit):
        resolve_project_name(None, None, None, str(tmp_path / "..." / "pontoon.yml"))


def test_yml_name_key_and_env_applied(tmp_path, monkeypatch):
    vm = _rand("vm")
    cfg = _cfg(tmp_path / "d", [vm], {"name": "from-yml"})
    assert cfg["_project"] == "from-yml"
    monkeypatch.setenv(project.ENV_PROJECT_NAME, "from-env")
    cfg = _cfg(tmp_path / "d", [vm], {"name": "from-yml"})
    assert cfg["_project"] == "from-env"
    assert _cfg(tmp_path / "d", [vm], {"name": "from-yml"}, cli_name="from-cli")["_project"] == "from-cli"


# CID base.


def test_cid_base_default_keeps_positional_three():
    assert resolve_cid_base(None, {}) == 3


def test_cid_base_env_beats_yml():
    assert resolve_cid_base("200", {"cid_base": 100}) == 200
    assert resolve_cid_base(None, {"cid_base": 100}) == 100


@pytest.mark.parametrize("bad", ["2", "x", "-5"])
def test_cid_base_rejects_reserved_and_garbage(bad):
    with pytest.raises(SystemExit):
        resolve_cid_base(bad, {})


def test_free_cid_base_skips_taken_block():
    assert free_cid_base(set(), 4) == 3
    assert free_cid_base({3, 4, 5}, 2) == 6
    assert free_cid_base({5}, 2) == 3
    assert free_cid_base({4}, 2) == 5


def test_cid_held_by_another_qemu_is_reported(tmp_path):
    # A process whose argv[0] is named like QEMU and which carries a vsock
    # device argument is what the host-wide scan looks for.
    fake_qemu = tmp_path / qemu.QEMU
    fake_qemu.symlink_to(sys.executable)
    cid = random.randint(20000, 60000)
    print(f"cid: {cid}")
    proc = subprocess.Popen(
        [str(fake_qemu), "-c", "import time; time.sleep(60)", "-device", f"vhost-vsock-device,guest-cid={cid}"]
    )
    try:
        vms = [_rand("a"), _rand("b")]
        cfg = _cfg(tmp_path / "p", vms)
        cfg["_cid_base"] = cid - 1
        assert cid_conflicts(cfg, vms, set()) == [(vms[1], cid, proc.pid)]
        assert cid_conflicts(cfg, vms, {proc.pid}) == []
        with pytest.raises(SystemExit):
            check_cids(cfg, vms, set())
        cfg["_cid_base"] = cid + 1
        check_cids(cfg, vms, set())
    finally:
        proc.kill()
        proc.wait()


# Isolation between projects.


def test_two_projects_with_identical_topologies_share_nothing(tmp_path):
    vms = [_rand("vm"), _rand("vm")]
    a = _cfg(tmp_path / "alpha", vms)
    b = _cfg(tmp_path / "beta", vms)
    assert a["_project"] == "alpha" and b["_project"] == "beta"
    assert a["_run_dir"] != b["_run_dir"]
    assert a["_state_dir"] != b["_state_dir"]
    assert cfg_bridge(a, NET) != cfg_bridge(b, NET)
    for vm in vms:
        assert cfg_tap(a, vm, 0) != cfg_tap(b, vm, 0)


def test_project_dirs_live_under_the_users_runtime_and_state_dirs(tmp_path, isolated_roots):
    run_root, state_root = isolated_roots
    cfg = _cfg(tmp_path / "mine", [_rand("vm")])
    assert cfg["_run_dir"] == f"{run_root}/mine"
    assert cfg["_state_dir"] == f"{state_root}/mine"


def test_without_a_runtime_dir_only_commands_needing_one_fail(tmp_path, monkeypatch):
    monkeypatch.delenv("XDG_RUNTIME_DIR")
    monkeypatch.setattr(paths, "USER_RUNTIME_BASE", str(tmp_path / "nowhere"))
    cfg = _cfg(tmp_path / "mine", [_rand("vm")])
    assert cfg["_run_dir"] is None
    with pytest.raises(paths.PathError):
        qemu.run_dir()


def test_down_removes_runtime_files_and_keeps_logs(tmp_path, isolated_roots, capsys):
    run_root, _state_root = isolated_roots
    other = run_root / "other"
    other.mkdir(parents=True)
    (other / "keep").write_text("")

    vm = _rand("vm")
    cfg = _cfg(tmp_path / "mine", [vm])
    qemu.prepare_vm_dirs(vm)
    Path(qemu.vm_log(vm)).write_text("console\n")

    commands.cmd_down(cfg)

    assert not Path(cfg["_run_dir"]).exists()
    assert Path(qemu.vm_log(vm)).exists()
    assert (other / "keep").exists()
    assert f"logs and captures kept in {cfg['_state_dir']}" in capsys.readouterr().out

    commands.cmd_down(cfg, purge=True)
    assert not Path(cfg["_state_dir"]).exists()


def test_claim_names_the_compose_file(tmp_path):
    cfg = _cfg(tmp_path / "mine", [_rand("vm")])
    claim_project(cfg)
    assert project_owner(cfg["_run_dir"]) == cfg["_path"]
    assert os.stat(cfg["_run_dir"]).st_mode & 0o777 == 0o700


def test_same_name_different_file_with_running_vms_is_refused(tmp_path, pidfile_holder):
    cfg = _cfg(tmp_path / "one" / "range", [_rand("vm")])
    run_dir = Path(cfg["_run_dir"])
    run_dir.mkdir(parents=True)
    os.symlink(str(tmp_path / "two" / "range" / "pontoon.yml"), run_dir / project.OWNER_LINK)
    proc = _run_vm(pidfile_holder, run_dir, "range", "vm")
    with pytest.raises(SystemExit):
        check_claim(cfg)
    proc.kill()
    proc.wait()
    # Once the other file's VMs are gone its leftover directory no longer blocks this one.
    check_claim(cfg)


def test_other_projects_lists_running_ones_only(tmp_path, isolated_roots, pidfile_holder):
    run_root, _ = isolated_roots
    _run_vm(pidfile_holder, run_root / "live", "live", "v")
    os.symlink("/live/pontoon.yml", run_root / "live" / project.OWNER_LINK)
    dead = _run_vm(pidfile_holder, run_root / "dead", "dead", "v")
    dead.kill()
    dead.wait()
    # Holds a lock, but its QEMU is named for another project.
    _run_vm(pidfile_holder, run_root / "impostor", "elsewhere", "v")
    cfg = _cfg(tmp_path / "mine", [_rand("vm")])
    assert other_projects(cfg) == [("live", "/live/pontoon.yml", 1)]


def test_colliding_tap_names_within_a_project_are_rejected(tmp_path):
    # Scoped TAP names keep 3 slug chars and 3 hash chars of the VM name, so
    # a collision is findable; the project must refuse it rather than share a TAP.
    seen: dict[str, str] = {}
    while True:
        vm = f"abc{secrets.token_hex(4)}"
        key = tap_name("x", vm, 0)
        if key in seen:
            pair = [seen[key], vm]
            break
        seen[key] = vm
    print(f"colliding vms: {pair}")
    with pytest.raises(SystemExit):
        _cfg(tmp_path / "x", pair)


def test_overlong_socket_path_is_rejected(tmp_path):
    with pytest.raises(SystemExit):
        _cfg(tmp_path / "p", [_rand("vm")], cli_name="n" * 100)


def _linked(name: str, vms: tuple[str, str] = ("a", "b")) -> dict:
    return {
        "networks": {name: {"link": True}},
        "services": {vm: {"networks": {name: {"ipv4_address": f"10.9.9.{i + 1}"}}} for i, vm in enumerate(vms)},
    }


def test_overlong_link_socket_path_is_rejected(tmp_path, capsys):
    path = tmp_path / "p" / "pontoon.yml"
    path.parent.mkdir()
    path.write_text(yaml.dump(_linked("w" * 100)))
    with pytest.raises(SystemExit):
        apply_project(parse_compose(str(path)))
    assert "links/" + "w" * 100 + ".sock exceeds" in capsys.readouterr().err


@pytest.mark.parametrize("name", ["../escape", ".hidden"])
def test_link_network_name_must_stay_in_the_links_directory(tmp_path, name):
    path = tmp_path / "p" / "pontoon.yml"
    path.parent.mkdir()
    path.write_text(yaml.dump(_linked(name)))
    with pytest.raises(SystemExit):
        apply_project(parse_compose(str(path)))


def test_service_named_like_the_links_directory_is_rejected(tmp_path, capsys):
    path = tmp_path / "p" / "pontoon.yml"
    path.parent.mkdir()
    path.write_text(yaml.dump(_linked("wire", ("links", "b"))))
    with pytest.raises(SystemExit):
        apply_project(parse_compose(str(path)))
    assert "'links' is taken" in capsys.readouterr().err


# CLI.


def _pontoon(*args: str, cwd: Path, env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "pontoon", *args],
        cwd=cwd,
        env={**os.environ, "PYTHONPATH": str(REPO_ROOT), **(env or {})},
        capture_output=True,
        text=True,
    )


def test_cli_config_reports_project_name(tmp_path):
    directory = tmp_path / "Example_Dir"
    _compose(directory, [_rand("vm")])
    env = {project.ENV_PROJECT_NAME: ""}
    out = _pontoon("config", cwd=directory, env=env)
    assert out.returncode == 0, out.stderr
    assert json.loads(out.stdout)["name"] == "example_dir"
    out = _pontoon("-p", "picked", "config", cwd=directory, env={project.ENV_PROJECT_NAME: "ignored"})
    assert json.loads(out.stdout)["name"] == "picked"


def test_cli_rejects_invalid_project_name(tmp_path):
    _compose(tmp_path / "d", [_rand("vm")])
    out = _pontoon("-p", "Bad Name", "config", cwd=tmp_path / "d")
    assert out.returncode == 1
    assert "invalid project name" in out.stderr


def test_ps_reports_running_exited_and_not_created(tmp_path, isolated_roots, pidfile_holder, capsys):
    run_root, _ = isolated_roots
    running, exited, absent = _rand("run"), _rand("ex"), _rand("no")
    cfg = _cfg(tmp_path / "mine", [running, exited, absent])
    proc = _run_vm(pidfile_holder, Path(cfg["_run_dir"]), "mine", running)
    gone = _run_vm(pidfile_holder, Path(cfg["_run_dir"]), "mine", exited)
    gone.kill()
    gone.wait()
    qemu.prepare_vm_dirs(exited)
    Path(qemu.qemu_log(exited)).write_text("qemu-system-x86_64: terminating on signal 9\n")
    _run_vm(pidfile_holder, run_root / "other", "other", "v")

    commands.cmd_status(cfg)
    out = capsys.readouterr().out
    assert f"project mine ({cfg['_run_dir']})" in out
    assert f"[{running}] running pid={proc.pid}" in out
    assert f"[{exited}] exited" in out and "terminating on signal 9" in out
    assert f"[{absent}] not created" in out
    assert "[other] 1 VMs running" in out
