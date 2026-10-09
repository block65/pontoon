"""What pontoon promises on the host, as README.md documents it, for the example checks.

Written from the README, not from pontoon's code, so the checks hold any
implementation to it. Covers an unprivileged user; the checks never run as root.
"""

from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path
from typing import Any

IFNAME_MAX = 15

# `pontoon exec` exits with this when it could not run the command at all.
EXEC_FAILED_STATUS = 255


def project_name(directory: str) -> str:
    """The project a directory implies: lowercased, only a-z0-9_- kept, no leading - or _."""
    return re.sub(r"[^a-z0-9_-]", "", directory.lower()).lstrip("-_")


def _hash(value: str, n: int) -> str:
    return hashlib.sha1(value.encode()).hexdigest()[:n]


def bridge(project: str, network: str) -> str:
    net = network if len(network) <= 8 else network[:5] + _hash(network, 3)
    return f"pb{_hash(project, 4)}-{net}"


def tap(project: str, position: int, vm: str, index: int) -> str:
    """`position` is the VM's place in `services`, `index` the network's in its `networks`."""
    head, tail = f"t{_hash(project, 4)}", f"-{position}e{index}"
    return head + re.sub(r"[-_]", "", vm)[: IFNAME_MAX - len(head) - len(tail)] + tail


def mac(position: int, index: int) -> str:
    return f"52:54:00:{position >> 8:02x}:{position & 0xFF:02x}:{index:02x}"


def iface_alias(project: str, compose: Path) -> str:
    return f"pontoon {project} {compose.resolve()}"[:255]


def _owned_dir(path: str | None) -> bool:
    return bool(path) and os.path.isabs(path) and os.path.isdir(path) and os.stat(path).st_uid == os.getuid()


def runtime_dir(project: str) -> Path:
    xdg = os.environ.get("XDG_RUNTIME_DIR")
    base = xdg if _owned_dir(xdg) else f"/run/user/{os.getuid()}"
    return Path(base) / "pontoon" / project


def state_dir(project: str) -> Path:
    xdg = os.environ.get("XDG_STATE_HOME")
    base = Path(xdg) if xdg and os.path.isabs(xdg) else Path.home() / ".local" / "state"
    return base / "pontoon" / project


def link_ends(cfg: dict[str, Any], network: str) -> tuple[str, str]:
    """(listener, connector) of a link network: its first and second VM in `services` order."""
    listener, connector = [vm for vm, svc in cfg["services"].items() if network in (svc.get("networks") or {})]
    return listener, connector


def vm_pid(project: str, vm: str) -> int | None:
    """The pid in the VM's pidfile, if that process is the VM's QEMU (its -name is guest=pontoon.<project>.<vm>)."""
    try:
        pid = int((runtime_dir(project) / vm / "pid").read_text())
        argv = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
    except (OSError, ValueError):
        return None
    return pid if f"guest=pontoon.{project}.{vm}".encode() in argv else None


def console_used(project: str, vm: str) -> bool:
    """Whether anything has fallen back to the VM's MCP console since `up`: its lock file stays once taken."""
    return (runtime_dir(project) / vm / "mcp.sock.lock").exists()
