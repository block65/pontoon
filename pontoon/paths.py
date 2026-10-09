"""Where pontoon keeps a project's files: per-user runtime and state directories.

Runtime files (sockets, pidfiles, the 9p share) live under the user's runtime
directory and go when the VM or the user's session does. Logs and captures
live under the user's state directory so they outlive the VM for a post-mortem
and large pcaps stay on disk rather than in a tmpfs.

    user:       $XDG_RUNTIME_DIR/pontoon     $XDG_STATE_HOME/pontoon (~/.local/state)
    sudo:       /run/user/$SUDO_UID/pontoon  ~$SUDO_USER/.local/state/pontoon
    real root:  /run/pontoon                 /var/lib/pontoon
"""

from __future__ import annotations

import os
import pwd
import re

APP = "pontoon"
ROOT_RUNTIME_ROOT = "/run/pontoon"
ROOT_STATE_ROOT = "/var/lib/pontoon"
# Where logind (or elogind) makes each user's runtime directory.
USER_RUNTIME_BASE = "/run/user"

# Project, service and network names: each becomes a path component, and some a shell word.
NAME_RE = re.compile(r"[a-z0-9][a-z0-9_-]*")

# Entries of a project's runtime directory beside its VMs' own, so no VM may take these names.
OWNER_LINK = "compose"
LINKS_DIR_NAME = "links"
RESERVED_NAMES = frozenset({OWNER_LINK, LINKS_DIR_NAME})


class PathError(RuntimeError):
    """No usable per-user directory for pontoon's files."""


def sudo_ids() -> tuple[int, int] | None:
    """The invoking user's uid and gid when running as root via sudo; QEMU then runs as that user."""
    sudo_uid = os.environ.get("SUDO_UID")
    if os.getuid() != 0 or not sudo_uid:
        return None
    return int(sudo_uid), int(os.environ.get("SUDO_GID") or sudo_uid)


def owner_uid() -> int:
    """The user whose files these are: the sudo caller under sudo, otherwise this process's user."""
    ids = sudo_ids()
    return ids[0] if ids else os.getuid()


def _owned_dir(path: str | None, uid: int) -> bool:
    if not path or not os.path.isabs(path):
        return False
    try:
        st = os.stat(path)
    except OSError:
        return False
    return os.path.isdir(path) and st.st_uid == uid


def runtime_root() -> str:
    """Directory holding every project's runtime files for this user."""
    if os.getuid() == 0 and sudo_ids() is None:
        return ROOT_RUNTIME_ROOT
    uid = owner_uid()
    xdg = os.environ.get("XDG_RUNTIME_DIR")
    # sudo may pass on root's XDG_RUNTIME_DIR (/run/user/0); only the caller's own will do.
    if _owned_dir(xdg, uid):
        return os.path.join(xdg, APP)  # type: ignore[arg-type]
    fallback = f"{USER_RUNTIME_BASE}/{uid}"
    if _owned_dir(fallback, uid):
        return os.path.join(fallback, APP)
    raise PathError(
        f"no runtime directory for uid {uid}: XDG_RUNTIME_DIR is "
        f"{'unset' if not xdg else repr(xdg) + ' (not a directory owned by this user)'} and {fallback} does not exist; "
        "log in through a session that provides one (systemd-logind, elogind) or set XDG_RUNTIME_DIR "
        "to a directory owned by this user"
    )


def state_root() -> str:
    """Directory holding every project's logs and captures for this user."""
    if os.getuid() == 0 and sudo_ids() is None:
        return ROOT_STATE_ROOT
    uid = owner_uid()
    xdg = os.environ.get("XDG_STATE_HOME")
    if xdg and os.path.isabs(xdg) and (sudo_ids() is None or _owned_dir(xdg, uid)):
        return os.path.join(xdg, APP)
    home = os.environ.get("HOME") if sudo_ids() is None else None
    if not home:
        try:
            home = pwd.getpwuid(uid).pw_dir
        except KeyError as e:
            raise PathError(f"no home directory for uid {uid}; set XDG_STATE_HOME") from e
    return os.path.join(home, ".local", "state", APP)


def ensure_dir(path: str) -> str:
    """Create `path` and any missing parents as 0700, owned by the user QEMU runs as.

    Directories that already exist keep their mode and owner, except `path`
    itself, which is always made 0700.
    """
    ids = sudo_ids()
    missing: list[str] = []
    probe = os.path.abspath(path)
    while not os.path.isdir(probe):
        missing.append(probe)
        probe = os.path.dirname(probe)
    for directory in reversed(missing):
        try:
            os.mkdir(directory, 0o700)
        except FileExistsError:
            continue
        if ids:
            os.chown(directory, *ids)
    os.chmod(path, 0o700)
    return path


def give_to_owner(path: str) -> None:
    """Hand a file pontoon wrote under sudo to the user QEMU runs as, without following a link."""
    ids = sudo_ids()
    if ids:
        os.lchown(path, *ids)
