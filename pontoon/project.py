"""Project scoping: project names, per-project runtime directories, and vsock CIDs.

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
from pontoon.paths import PathError, ensure_dir, give_to_owner, owner_uid, runtime_root, state_root
from pontoon.qemu import (
    LINKS_DIR_NAME,
    VSOCK_CID_BASE,
    cid_for_vm,
    console_sock,
    guest_cid,
    link_sock,
    lock_holder,
    mcp_sock,
    named_qemus,
    proc_cmdline,
    qemu_name,
    qemu_name_of,
    qemu_processes,
    running_vms,
    set_active_project,
)

# Names the compose file that owns a project's runtime directory.
OWNER_LINK = "compose"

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


def _check_names(cfg: dict[str, Any]) -> None:
    """Hashed interface names can collide within a project; socket paths can run too long or out of their directory."""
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
        if cfg["_run_dir"] is not None:
            for sock in (console_sock(vm_name), mcp_sock(vm_name)):
                if len(sock.encode()) > _UNIX_PATH_MAX:
                    problems.append(
                        f"socket path {sock} exceeds {_UNIX_PATH_MAX} bytes — use a shorter project or VM name"
                    )
    if LINKS_DIR_NAME in cfg["services"] and cfg.get("_links"):
        problems.append(f"service name {LINKS_DIR_NAME!r} is taken by the project's link sockets — rename the service")
    for net_name in cfg.get("_links", {}):
        if "/" in net_name or net_name.startswith("."):
            problems.append(f"link network name {net_name!r} must not contain '/' or start with '.'")
        elif cfg["_run_dir"] is not None and len(link_sock(net_name).encode()) > _UNIX_PATH_MAX:
            problems.append(
                f"socket path {link_sock(net_name)} exceeds {_UNIX_PATH_MAX} bytes — use a shorter project or network name"
            )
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
    """Resolve the project for cfg, record it in cfg, and make it this process's active project.

    When no runtime or state directory can be found, commands that need none
    (config, build) still run; the rest fail on first use with the reason.
    """
    name = resolve_project_name(cli_name, os.environ.get(ENV_PROJECT_NAME), cfg.get("_name_key"), cfg["_path"])
    cfg["name"] = name
    cfg["_project"] = name
    cfg["_cid_base"] = resolve_cid_base(os.environ.get(ENV_CID_BASE), cfg.get("vsock"))
    error: PathError | None = None
    try:
        cfg["_run_dir"] = f"{runtime_root()}/{name}"
        cfg["_state_dir"] = f"{state_root()}/{name}"
    except PathError as e:
        cfg["_run_dir"] = cfg["_state_dir"] = None
        error = e
    set_active_project(name, cfg["_run_dir"], cfg["_state_dir"], error)
    _check_names(cfg)


def needs_claim(command: str) -> bool:
    return command not in _UNCLAIMED_COMMANDS


def project_owner(run_dir: str) -> str | None:
    """The compose file a project runtime directory belongs to."""
    try:
        return os.readlink(f"{run_dir}/{OWNER_LINK}")
    except OSError:
        return None


def project_running(project: str, run_dir: str) -> dict[str, int]:
    """vm → pid for each VM directory under `run_dir` whose QEMU runs as `project`'s VM of that name."""
    try:
        entries = sorted(os.listdir(run_dir))
    except OSError:
        return {}
    found: dict[str, int] = {}
    for vm in entries:
        pid = lock_holder(f"{run_dir}/{vm}/pid")
        if pid is not None and qemu_name_of(proc_cmdline(pid)) == qemu_name(project, vm):
            found[vm] = pid
    return found


def claim_project(cfg: dict[str, Any]) -> None:
    """Create the project's runtime directory and name this compose file as its owner."""
    ensure_dir(cfg["_run_dir"])
    link = f"{cfg['_run_dir']}/{OWNER_LINK}"
    if project_owner(cfg["_run_dir"]) == cfg["_path"]:
        return
    tmp = f"{link}.{os.getpid()}"
    os.symlink(cfg["_path"], tmp)
    give_to_owner(tmp)
    os.replace(tmp, link)


def check_claim(cfg: dict[str, Any]) -> None:
    """Refuse to act on a project whose running VMs another compose file owns under the same name.

    Compose treats equal names as one project; for VMs that would let `down`
    in one directory stop another directory's range.
    """
    run_dir = cfg["_run_dir"]
    if run_dir is None:
        return
    owner = project_owner(run_dir)
    if not owner or owner == cfg["_path"]:
        return
    live = len(project_running(cfg["_project"], run_dir))
    if live:
        print(
            f"error: project {cfg['_project']!r} is in use by {owner} ({live} VMs running) — pass -p with another name",
            file=sys.stderr,
        )
        raise SystemExit(1)


def orphaned_vms(cfg: dict[str, Any]) -> dict[str, int]:
    """vm → pid for this project's QEMUs that hold no pidfile lock in its runtime directory.

    These outlived their runtime directory: a session ending removes
    /run/user/<uid> while its QEMUs keep running.
    """
    own = set(running_vms(list(cfg["services"])).values()) if cfg["_run_dir"] else set()
    return {
        vm: pid
        for pid, vm in named_qemus(cfg["_project"], owner_uid()).items()
        if pid not in own and vm in cfg["services"]
    }


def other_projects(cfg: dict[str, Any]) -> list[tuple[str, str, int]]:
    """(project, owner, running VM count) for every other project of this user with running VMs, from the runtime root."""
    found: list[tuple[str, str, int]] = []
    try:
        root = runtime_root()
        entries = sorted(os.listdir(root))
    except (PathError, OSError):
        root, entries = "", []
    for entry in entries:
        directory = f"{root}/{entry}"
        if directory == cfg["_run_dir"]:
            continue
        live = len(project_running(entry, directory))
        if live:
            found.append((entry, project_owner(directory) or directory, live))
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
