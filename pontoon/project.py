"""Project scoping: project names, per-project runtime state, and the pre-scoping layout.

Mirrors docker compose: every host resource a project creates is namespaced
by its project name, so projects run side by side and `down` in one never
touches another.
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path
from typing import Any

from pontoon.network import cfg_bridge, cfg_tap
from pontoon.qemu import (
    LEGACY_DIR,
    RUN_ROOT,
    VSOCK_CID_BASE,
    cid_for_vm,
    console_sock,
    guest_cid,
    mcp_sock,
    pid_alive,
    proc_cmdline,
    qemu_processes,
    read_state,
    set_active_project,
)

ENV_PROJECT_NAME = "PONTOON_PROJECT_NAME"
ENV_CID_BASE = "PONTOON_CID_BASE"

_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")

# AF_UNIX sun_path is 108 bytes including the terminating NUL.
_UNIX_PATH_MAX = 107

# Commands that read the topology but never touch running VMs, so they need
# no claim on the project's runtime state.
_UNCLAIMED_COMMANDS = {"config", "build", "build-kernel", "doctor"}


def normalize_name(raw: str) -> str:
    """Directory name → project name, as compose does: lowercase, only [a-z0-9_-]."""
    name = re.sub(r"[^a-z0-9_-]", "", raw.lower())
    return name.lstrip("_-")


def resolve_project_name(cli_name: str | None, env_name: str | None, yml_name: Any, compose_path: str) -> str:
    """Project name by compose's precedence: -p, then env, then `name:`, then the directory name."""
    for source, value in (("-p/--project-name", cli_name), (ENV_PROJECT_NAME, env_name), ("name:", yml_name)):
        if value in (None, ""):
            continue
        if not isinstance(value, str) or not _NAME_RE.match(value):
            print(
                f"error: invalid project name {value!r} from {source}: "
                "must be lowercase letters, digits, '-' or '_', starting with a letter or digit",
                file=sys.stderr,
            )
            raise SystemExit(1)
        return value
    directory = Path(compose_path).resolve().parent.name
    name = normalize_name(directory)
    if not name:
        print(f"error: cannot derive a project name from directory {directory!r} — pass -p", file=sys.stderr)
        raise SystemExit(1)
    return name


def resolve_cid_base(env_value: str | None, vsock_cfg: Any) -> int:
    """First vsock CID of the project: PONTOON_CID_BASE, then `vsock.cid_base`, then 3."""
    raw: Any = env_value if env_value not in (None, "") else (vsock_cfg or {}).get("cid_base", VSOCK_CID_BASE)
    try:
        base = int(raw)
    except (TypeError, ValueError):
        base = -1
    if base < VSOCK_CID_BASE:
        print(f"error: vsock CID base {raw!r} must be an integer >= {VSOCK_CID_BASE}", file=sys.stderr)
        raise SystemExit(1)
    return base


def _initrd_candidates(cfg: dict[str, Any], vm_name: str) -> set[Path]:
    """Every initrd path build_qemu_cmd could have passed this VM."""
    svc = cfg["services"][vm_name]
    candidates = {Path(cfg["_path"]).parent / "vm" / "build" / f"initrd-{vm_name}.gz"}
    fallback = svc.get("initrd") or cfg.get("defaults", {}).get("initrd")
    if fallback:
        candidates.add(Path(fallback))
    return {p.resolve() for p in candidates}


def _qemu_initrd(pid: int) -> Path | None:
    argv = proc_cmdline(pid)
    if "-initrd" not in argv or argv.index("-initrd") + 1 >= len(argv):
        return None
    path = Path(argv[argv.index("-initrd") + 1])
    if not path.is_absolute():
        try:
            path = Path(os.readlink(f"/proc/{pid}/cwd")) / path
        except OSError:
            return None
    return path.resolve()


def legacy_owns(cfg: dict[str, Any], state: dict[str, Any]) -> bool:
    """Whether the pre-scoping state in LEGACY_DIR belongs to this compose file.

    A legacy state stamped by this pontoon names its owner.  One written by an
    older pontoon has only pids, so ownership is proven from the processes
    themselves: every live VM must be a service here and its QEMU must have
    booted the initrd this topology resolves for it.  Anything short of that
    is treated as another project's and left alone.
    """
    if not state:
        return False
    owner = state.get("owner")
    if owner:
        return owner == cfg["_path"]
    live = {vm: pid for vm, pid in state.get("pids", {}).items() if pid_alive(pid)}
    if not live:
        return False
    for vm, pid in live.items():
        if vm not in cfg["services"]:
            return False
        initrd = _qemu_initrd(pid)
        if initrd is None or initrd not in _initrd_candidates(cfg, vm):
            return False
    return True


def _check_names(cfg: dict[str, Any]) -> None:
    """Hashed interface names can collide within a project; so can over-long socket paths."""
    seen: dict[str, str] = {}
    problems: list[str] = []
    for vm_name, svc in cfg["services"].items():
        for iface_idx, net_name in enumerate((svc.get("networks") or {}).keys()):
            if net_name in cfg.get("_links", {}):
                continue
            tap = cfg_tap(cfg, vm_name, iface_idx)
            label = f"{vm_name} interface {iface_idx}"
            if tap in seen:
                problems.append(f"TAP name {tap} is shared by {seen[tap]} and {label}")
            seen[tap] = label
        for sock in (console_sock(vm_name), mcp_sock(vm_name)):
            if len(sock.encode()) > _UNIX_PATH_MAX:
                problems.append(f"socket path {sock} exceeds {_UNIX_PATH_MAX} bytes — use a shorter project name")
    for net_name in cfg["networks"]:
        if net_name in cfg.get("_links", {}):
            continue
        br = cfg_bridge(cfg, net_name)
        if br in seen:
            problems.append(f"bridge name {br} is shared by {seen[br]} and network {net_name}")
        seen[br] = f"network {net_name}"
    if problems:
        for problem in problems:
            print(f"error: {problem}", file=sys.stderr)
        raise SystemExit(1)


def apply_project(cfg: dict[str, Any], cli_name: str | None = None) -> None:
    """Resolve the project for cfg, record it in cfg, and make it this process's active project."""
    name = resolve_project_name(cli_name, os.environ.get(ENV_PROJECT_NAME), cfg.get("_name_key"), cfg["_path"])
    legacy = legacy_owns(cfg, read_state(f"{LEGACY_DIR}/state.json"))
    cfg["name"] = name
    cfg["_project"] = name
    cfg["_legacy"] = legacy
    cfg["_scope"] = None if legacy else name
    cfg["_run_dir"] = LEGACY_DIR if legacy else f"{RUN_ROOT}/{name}"
    cfg["_cid_base"] = resolve_cid_base(os.environ.get(ENV_CID_BASE), cfg.get("vsock"))
    set_active_project(cfg["_run_dir"], cfg["_path"])
    _check_names(cfg)


def needs_claim(command: str) -> bool:
    return command not in _UNCLAIMED_COMMANDS


def check_claim(cfg: dict[str, Any]) -> None:
    """Refuse to act on runtime state that another compose file's live VMs hold under the same project name.

    Compose treats equal names as one project; for VMs that would let `down`
    in one directory stop another directory's range.
    """
    state = read_state(f"{cfg['_run_dir']}/state.json")
    owner = state.get("owner")
    if not owner or owner == cfg["_path"]:
        return
    live = [vm for vm, pid in state.get("pids", {}).items() if pid_alive(pid)]
    if live:
        print(
            f"error: project {cfg['_project']!r} is in use by {owner} ({len(live)} VMs running) — "
            f"pass -p with another name",
            file=sys.stderr,
        )
        raise SystemExit(1)


def other_projects(cfg: dict[str, Any]) -> list[tuple[str, str, int]]:
    """(project, owner, live VM count) for every other project with live VMs on this host."""
    found: list[tuple[str, str, int]] = []
    candidates: list[tuple[str, str]] = []
    try:
        candidates = [(entry, f"{RUN_ROOT}/{entry}") for entry in sorted(os.listdir(RUN_ROOT))]
    except OSError:
        pass
    candidates.append(("(pre-scoping layout)", LEGACY_DIR))
    for label, directory in candidates:
        if directory == cfg["_run_dir"]:
            continue
        state = read_state(f"{directory}/state.json")
        live = sum(1 for pid in state.get("pids", {}).values() if pid_alive(pid))
        if live:
            found.append((label, state.get("owner") or directory, live))
    return found


def _foreign_cids(own_pids: set[int]) -> dict[int, int]:
    """cid → pid for every QEMU on the host outside own_pids."""
    return {
        cid: pid
        for pid, argv in qemu_processes().items()
        if pid not in own_pids and (cid := guest_cid(argv)) is not None
    }


def cid_conflicts(cfg: dict[str, Any], vm_names: list[str], own_pids: set[int]) -> list[tuple[str, int, int]]:
    """(vm, cid, pid) for each VM about to launch whose CID a QEMU outside this project already holds."""
    in_use = _foreign_cids(own_pids)
    wanted = {vm: cid_for_vm(cfg, vm) for vm in vm_names}
    return [(vm, cid, in_use[cid]) for vm, cid in wanted.items() if cid in in_use]


def free_cid_base(taken: set[int], count: int) -> int:
    """Lowest base from which `count` consecutive CIDs are all free."""
    base = VSOCK_CID_BASE
    while any(cid in taken for cid in range(base, base + count)):
        base += 1
    return base


def check_cids(cfg: dict[str, Any], vm_names: list[str], own_pids: set[int]) -> None:
    """Fail before launch if any VM's CID is taken, rather than letting QEMU fail one VM at a time.

    CIDs are never shifted automatically: consumers address VMs by CID, so a
    project's CIDs change only when its config or environment says so.
    """
    conflicts = cid_conflicts(cfg, vm_names, own_pids)
    if not conflicts:
        return
    suggestion = free_cid_base(set(_foreign_cids(own_pids)), len(cfg["services"]))
    print("error: vsock CIDs already in use by another QEMU on this host:", file=sys.stderr)
    for vm, cid, pid in conflicts:
        print(f"  {vm}: cid {cid} held by pid {pid}", file=sys.stderr)
    print(
        f"  set vsock.cid_base in pontoon.yml or {ENV_CID_BASE} (first free block: {suggestion})",
        file=sys.stderr,
    )
    raise SystemExit(1)
