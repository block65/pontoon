"""Tests for project scoping: names, runtime state isolation, the pre-scoping layout, and vsock CIDs."""

import json
import os
import random
import secrets
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from pontoon import commands, project, qemu
from pontoon.compose import parse_compose
from pontoon.network import cfg_bridge, cfg_tap, tap_name
from pontoon.project import (
    apply_project,
    check_cids,
    check_claim,
    cid_conflicts,
    free_cid_base,
    legacy_owns,
    normalize_name,
    other_projects,
    resolve_cid_base,
    resolve_project_name,
)

REPO_ROOT = Path(__file__).resolve().parent.parent

# Random so a legacy-layout name like br-<net> can never be a real bridge on the test host.
NET = f"n{secrets.token_hex(3)}"


@pytest.fixture(autouse=True)
def isolated_roots(tmp_path, monkeypatch):
    """Point the runtime roots at tmp so no test reads or writes the host's /tmp/pontoon*."""
    run_root = tmp_path / "run-root"
    legacy = tmp_path / "legacy"
    monkeypatch.setattr(project, "RUN_ROOT", str(run_root))
    monkeypatch.setattr(project, "LEGACY_DIR", str(legacy))
    monkeypatch.setattr(commands, "LEGACY_DIR", str(legacy))
    monkeypatch.delenv(project.ENV_PROJECT_NAME, raising=False)
    monkeypatch.delenv(project.ENV_CID_BASE, raising=False)
    monkeypatch.setitem(qemu._active, "run_dir", None)
    monkeypatch.setitem(qemu._active, "owner", None)
    return run_root, legacy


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


def _sleeper(*args: str) -> subprocess.Popen:
    return subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)", *args])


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
    assert cfg_bridge(a, NET) != cfg_bridge(b, NET)
    for vm in vms:
        assert cfg_tap(a, vm, 0) != cfg_tap(b, vm, 0)
    assert not a["_legacy"] and not b["_legacy"]


def test_down_leaves_other_projects_and_legacy_state_alone(tmp_path, isolated_roots):
    run_root, legacy = isolated_roots
    other = run_root / "other"
    other.mkdir(parents=True)
    (other / "state.json").write_text(json.dumps({"owner": "/elsewhere/pontoon.yml", "pids": {}}))
    legacy.mkdir()
    (legacy / "state.json").write_text(json.dumps({"pids": {}}))

    cfg = _cfg(tmp_path / "mine", [_rand("vm")])
    qemu.save_state({"pids": {}})
    assert Path(cfg["_run_dir"], "state.json").exists()

    commands.cmd_down(cfg)

    assert not Path(cfg["_run_dir"]).exists()
    assert (other / "state.json").exists()
    assert (legacy / "state.json").exists()


def test_state_is_stamped_with_owner(tmp_path):
    cfg = _cfg(tmp_path / "mine", [_rand("vm")])
    qemu.save_state({"pids": {"x": 1}})
    assert qemu.load_state()["owner"] == cfg["_path"]


def test_same_name_different_file_with_live_vms_is_refused(tmp_path):
    cfg = _cfg(tmp_path / "one" / "range", [_rand("vm")])
    proc = _sleeper()
    try:
        Path(cfg["_run_dir"]).mkdir(parents=True)
        Path(cfg["_run_dir"], "state.json").write_text(
            json.dumps({"owner": str(tmp_path / "two" / "range" / "pontoon.yml"), "pids": {"vm": proc.pid}})
        )
        with pytest.raises(SystemExit):
            check_claim(cfg)
    finally:
        proc.kill()
        proc.wait()
    # Once the other file's VMs are gone its stale state no longer blocks this one.
    check_claim(cfg)


def test_other_projects_lists_live_ones_only(tmp_path, isolated_roots):
    run_root, _legacy = isolated_roots
    proc = _sleeper()
    try:
        for name, pid in (("live", proc.pid), ("dead", 2**22 + 7)):
            (run_root / name).mkdir(parents=True)
            (run_root / name / "state.json").write_text(
                json.dumps({"owner": f"/{name}/pontoon.yml", "pids": {"v": pid}})
            )
        cfg = _cfg(tmp_path / "mine", [_rand("vm")])
        assert other_projects(cfg) == [("live", "/live/pontoon.yml", 1)]
    finally:
        proc.kill()
        proc.wait()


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


# Pre-scoping (legacy) layout.


def _legacy_state(legacy: Path, state: dict) -> None:
    legacy.mkdir(parents=True, exist_ok=True)
    (legacy / "state.json").write_text(json.dumps(state))


def test_legacy_range_proven_by_its_qemu_initrd_is_adopted(tmp_path, isolated_roots):
    _run_root, legacy = isolated_roots
    vm = _rand("vm")
    path = _compose(tmp_path / "range", [vm])
    initrd = tmp_path / "range" / "vm" / "build" / f"initrd-{vm}.gz"
    proc = _sleeper("-initrd", str(initrd))
    try:
        _legacy_state(legacy, {"pids": {vm: proc.pid}})
        cfg = parse_compose(path)
        apply_project(cfg)
        assert cfg["_legacy"]
        assert cfg["_run_dir"] == str(legacy)
        assert cfg_bridge(cfg, NET) == f"br-{NET}"
        assert cfg_tap(cfg, vm, 0) == tap_name(None, vm, 0)
        assert cfg["_cid_base"] == 3
    finally:
        proc.kill()
        proc.wait()


def test_legacy_range_of_another_topology_is_not_adopted(tmp_path, isolated_roots):
    _run_root, legacy = isolated_roots
    vm = _rand("vm")
    # Same VM name, but its QEMU booted another directory's initrd.
    foreign_initrd = tmp_path / "elsewhere" / "vm" / "build" / f"initrd-{vm}.gz"
    proc = _sleeper("-initrd", str(foreign_initrd))
    try:
        _legacy_state(legacy, {"pids": {vm: proc.pid}})
        cfg = _cfg(tmp_path / "example", [vm])
        assert not cfg["_legacy"]
        assert cfg["_run_dir"] != str(legacy)
        assert other_projects(cfg) == [("(pre-scoping layout)", str(legacy), 1)]
    finally:
        proc.kill()
        proc.wait()


def test_legacy_vm_unknown_to_this_topology_blocks_adoption(tmp_path, isolated_roots):
    _run_root, legacy = isolated_roots
    vm = _rand("vm")
    path = _compose(tmp_path / "range", [vm])
    initrd = tmp_path / "range" / "vm" / "build" / f"initrd-{vm}.gz"
    proc = _sleeper("-initrd", str(initrd))
    try:
        _legacy_state(legacy, {"pids": {vm: proc.pid, _rand("other"): proc.pid}})
        cfg = parse_compose(path)
        assert not legacy_owns(cfg, json.loads((legacy / "state.json").read_text()))
    finally:
        proc.kill()
        proc.wait()


def test_legacy_without_live_vms_or_owner_is_not_adopted(tmp_path, isolated_roots):
    _run_root, legacy = isolated_roots
    _legacy_state(legacy, {"pids": {"vm": 2**22 + 7}})
    assert not _cfg(tmp_path / "range", ["vm"])["_legacy"]


def test_legacy_down_keeps_layout_until_network_down(tmp_path, isolated_roots):
    _run_root, legacy = isolated_roots
    vm = _rand("vm")
    path = _compose(tmp_path / "range", [vm])
    _legacy_state(legacy, {"owner": str(Path(path).resolve()), "pids": {}})
    (legacy / f"{vm}.log").write_text("boot\n")

    cfg = parse_compose(path)
    apply_project(cfg)
    assert cfg["_legacy"]

    commands.cmd_down(cfg)
    assert not (legacy / f"{vm}.log").exists()
    assert json.loads((legacy / "state.json").read_text())["owner"] == cfg["_path"]

    # Still the legacy layout on the next invocation.
    again = parse_compose(path)
    apply_project(again)
    assert again["_legacy"]

    # The random VM name has no TAP on this host, so teardown needs no root.
    commands.cmd_teardown_net(again)
    assert not legacy.exists()

    after = parse_compose(path)
    apply_project(after)
    assert not after["_legacy"]
    assert cfg_bridge(after, NET) != f"br-{NET}"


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


def test_ps_reports_this_project_and_names_the_others(tmp_path, isolated_roots, capsys):
    run_root, legacy = isolated_roots
    proc = _sleeper()
    try:
        vm = _rand("vm")
        cfg = _cfg(tmp_path / "mine", [vm])
        qemu.save_state({"pids": {vm: proc.pid}})
        _legacy_state(legacy, {"pids": {_rand("old"): proc.pid}})
        commands.cmd_status(cfg)
    finally:
        proc.kill()
        proc.wait()
    out = capsys.readouterr().out
    assert f"project mine ({cfg['_run_dir']})" in out
    assert f"[{vm}]" in out and f"pid={proc.pid}" in out
    assert "(pre-scoping layout)" in out
