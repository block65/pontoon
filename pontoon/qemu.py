"""QEMU command builder, process lifecycle, and VM state read from the filesystem and /proc."""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import os
import shutil
import socket
import stat
import struct
import subprocess
import time
from pathlib import Path
from typing import Any, BinaryIO

from pontoon.compose import parse_memory
from pontoon.environment import render_guest_env
from pontoon.network import cfg_tap, mac_for_vm
from pontoon.paths import LINKS_DIR_NAME, ensure_dir, give_to_owner, sudo_ids

QEMU = "qemu-system-x86_64"

# CIDs 0=hypervisor, 1=local, 2=host — guests start at 3.
VSOCK_CID_BASE = 3

# The project this process operates on and where its files live. One pontoon
# process serves one project; cli and mcp set it via
# pontoon.project.apply_project before any command runs. `error` holds why
# no runtime or state directory could be found, raised only when a command
# needs one.
_active: dict[str, Any] = {"project": None, "run_dir": None, "state_dir": None, "error": None}


def set_active_project(
    project: str, run_dir: str | None, state_dir: str | None, error: Exception | None = None
) -> None:
    _active.update(project=project, run_dir=run_dir, state_dir=state_dir, error=error)


def _active_dir(key: str) -> str:
    path = _active[key]
    if path is None:
        if _active.get("error") is not None:
            raise _active["error"]
        raise RuntimeError("no pontoon project is active")
    return path


def run_dir() -> str:
    """The active project's runtime directory: one subdirectory per VM, removed by `down`."""
    return _active_dir("run_dir")


def state_dir() -> str:
    """The active project's state directory: logs and captures, kept after `down`."""
    return _active_dir("state_dir")


# ── path helpers ───────────────────────────────────────────────────────────────


def vm_dir(vm_name: str) -> str:
    """Runtime directory of one VM. It exists from the VM's first launch until `down`."""
    return f"{run_dir()}/{vm_name}"


def vm_state_dir(vm_name: str) -> str:
    return f"{state_dir()}/{vm_name}"


def pid_file(vm_name: str) -> str:
    """QEMU's -pidfile. QEMU holds a POSIX write lock on it for as long as it runs."""
    return f"{vm_dir(vm_name)}/pid"


def booted_file(vm_name: str) -> str:
    """What the VM's current QEMU booted: its initrd's mtime and its environment's digest."""
    return f"{vm_dir(vm_name)}/booted"


def console_sock(vm_name: str) -> str:
    return f"{vm_dir(vm_name)}/console.sock"


def mcp_sock(vm_name: str) -> str:
    return f"{vm_dir(vm_name)}/mcp.sock"


def agent_sock(vm_name: str) -> str:
    """The guest exec agent's virtio-serial port (see pontoon/agent)."""
    return f"{vm_dir(vm_name)}/agent.sock"


# The name the guest agent finds its port by in /sys/class/virtio-ports.
AGENT_PORT_NAME = "pontoon.agent"


def links_dir() -> str:
    return f"{run_dir()}/{LINKS_DIR_NAME}"


def link_sock(net_name: str) -> str:
    """The Unix socket a link network's two QEMUs meet on."""
    return f"{links_dir()}/{net_name}.sock"


def vm_log(vm_name: str) -> str:
    """The VM's serial console output since its last launch."""
    return f"{vm_state_dir(vm_name)}/console.log"


def qemu_log(vm_name: str) -> str:
    """QEMU's own stdout and stderr since the VM's last launch."""
    return f"{vm_state_dir(vm_name)}/qemu.log"


def audit_log() -> str:
    return f"{state_dir()}/mcp-audit.log"


def share_dir(vm_name: str) -> str:
    return f"{vm_dir(vm_name)}/share"


# The guest init sources this file from the VM's share and deletes it. It
# travels over 9p, not the kernel cmdline, because every host user can read a
# process's cmdline and values may be secrets.
GUEST_ENV_NAME = ".pontoon-env"


def guest_env_file(vm_name: str) -> str:
    return f"{share_dir(vm_name)}/{GUEST_ENV_NAME}"


def capture_file(vm_name: str, net_name: str) -> str:
    return f"{vm_state_dir(vm_name)}/{net_name}.pcap"


def captured_networks(svc: dict[str, Any]) -> list[str]:
    """The networks of a VM whose traffic QEMU writes to a pcap, in attachment order."""
    return [net for net, net_cfg in (svc.get("networks") or {}).items() if (net_cfg or {}).get("capture")]


def qemu_name(project: str, vm_name: str) -> str:
    """The -name a VM's QEMU runs with, which identifies it in /proc."""
    return f"pontoon.{project}.{vm_name}"


# Most a log tail request reads. A VM's log holds its console output for as
# long as it has run, so reading the whole file to take its last lines would
# cost host memory in proportion to everything the guest ever printed.
LOG_TAIL_MAX_BYTES = 64 * 1024


def read_log_tail(path: str, lines: int) -> str:
    """Return the last `lines` lines of a log, reading only its final bytes.

    Line endings are normalised as text-mode reads do. If the byte limit
    leaves fewer lines than asked for, a marker line says so.
    """
    if lines <= 0:
        return ""
    with open(path, "rb") as f:
        size = f.seek(0, os.SEEK_END)
        # One byte before the window tells whether its first line is whole.
        start = max(0, size - LOG_TAIL_MAX_BYTES - 1)
        f.seek(start)
        data = f.read(LOG_TAIL_MAX_BYTES + 1)
    if start:
        cut = data.find(b"\n")
        data = data[cut + 1 :] if cut != -1 else data[1:]
    kept = data.splitlines(keepends=True)[-lines:]
    text = b"".join(kept).decode(errors="replace").replace("\r\n", "\n").replace("\r", "\n")
    if start and len(kept) < lines:
        text = f"[pontoon: earlier lines omitted, log tail limited to {LOG_TAIL_MAX_BYTES} bytes]\n{text}"
    return text


# Most a log scan holds at once, for the same reason as LOG_TAIL_MAX_BYTES.
LOG_SCAN_CHUNK_BYTES = 64 * 1024


def scan_log(f: BinaryIO, token: bytes, carry: bytes = b"") -> tuple[bool, bytes]:
    """Read `f` to EOF in fixed chunks, looking for `token`.

    `carry` is the tail of what an earlier call read, so a token split across
    calls is still found. Returns whether the token was seen and the carry to
    pass next time.
    """
    keep = len(token) - 1
    while chunk := f.read(LOG_SCAN_CHUNK_BYTES):
        window = carry + chunk
        if token in window:
            return True, b""
        carry = window[len(window) - keep :] if keep else b""
    return False, carry


def log_contains(path: str, token: bytes) -> bool:
    """Whether `token` appears anywhere in the log, holding one chunk at a time.

    The whole log is scanned rather than its tail: a token printed early can be
    followed by any amount of later output.
    """
    try:
        with open(path, "rb") as f:
            return scan_log(f, token)[0]
    except OSError:
        return False


# ── VM state, read from the filesystem and /proc ─────────────────────────────
#
# Nothing is recorded about a VM beyond what its own directory holds:
#   running      QEMU holds the lock on <vmdir>/pid and its /proc cmdline
#                carries this VM's -name
#   exited       <vmdir> exists but nothing holds that lock
#   not created  no <vmdir>
# The kernel drops the lock when QEMU dies however it dies, so a reused pid
# or a pidfile left behind by SIGKILL can never pass for a running VM.

RUNNING = "running"
EXITED = "exited"
NOT_CREATED = "not created"

# struct flock: l_type, l_whence, l_start, l_len, l_pid, in native layout.
# Python builds with 64-bit off_t, where F_GETLK is the 64-bit call. The
# padding covers trailing alignment the native format leaves out.
_FLOCK = "hhqqi"
_FLOCK_PAD = bytes(16)


def lock_holder(path: str) -> int | None:
    """Pid of the process holding a POSIX write lock on `path`, or None.

    QEMU takes its pidfile lock with lockf(F_TLOCK), a POSIX record lock on
    the whole file (see /proc/locks). F_GETLK asks the kernel who holds it
    without taking it, so a QEMU starting at that moment never finds its
    pidfile locked by pontoon.
    """
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        query = struct.pack(_FLOCK, fcntl.F_WRLCK, os.SEEK_SET, 0, 0, 0) + _FLOCK_PAD
        l_type, _whence, _start, _len, l_pid = struct.unpack_from(_FLOCK, fcntl.fcntl(fd, fcntl.F_GETLK, query))
    except OSError:
        return None
    finally:
        os.close(fd)
    return l_pid if l_type != fcntl.F_UNLCK and l_pid > 0 else None


def qemu_name_of(argv: list[str]) -> str | None:
    """The guest name a QEMU argv was given with -name, or None."""
    for i, arg in enumerate(argv[:-1]):
        if arg == "-name":
            value = argv[i + 1]
            for opt in value.split(","):
                if opt.startswith("guest="):
                    return opt[len("guest=") :]
            return value.split(",", 1)[0]
    return None


def vm_pid(vm_name: str) -> int | None:
    """Pid of the VM's running QEMU: the holder of its pidfile lock, confirmed by -name in /proc."""
    pid = lock_holder(pid_file(vm_name))
    if pid is None:
        return None
    argv = proc_cmdline(pid)
    if not argv or qemu_name_of(argv) != qemu_name(_active["project"], vm_name):
        return None
    return pid


def vm_status(vm_name: str) -> str:
    if vm_pid(vm_name) is not None:
        return RUNNING
    return EXITED if os.path.isdir(vm_dir(vm_name)) else NOT_CREATED


def running_vms(vm_names: list[str]) -> dict[str, int]:
    """vm → pid for each of `vm_names` whose QEMU is running."""
    return {vm: pid for vm in vm_names if (pid := vm_pid(vm)) is not None}


def initrd_mtime_ns(cfg: dict[str, Any], vm_name: str) -> int | None:
    """Modification time of the VM's built initrd, or None when it boots a shared one."""
    try:
        return (Path(cfg["_base"]) / "vm" / "build" / f"initrd-{vm_name}.gz").stat().st_mtime_ns
    except OSError:
        return None


def write_booted(vm_name: str, cfg: dict[str, Any]) -> None:
    """Record what this launch boots, so `up` can later tell a rebuilt initrd or changed environment."""
    mtime = initrd_mtime_ns(cfg, vm_name)
    digest = env_digest(cfg["services"][vm_name])
    path = booted_file(vm_name)
    remove_share_entry(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(f"initrd_mtime_ns {'-' if mtime is None else mtime}\nenv {digest or '-'}\n")
    give_to_owner(path)


def read_booted(vm_name: str) -> dict[str, str | None]:
    """What the VM's current QEMU booted, as write_booted recorded it; empty when there is no record."""
    try:
        with open(booted_file(vm_name)) as f:
            lines = f.read().splitlines()
    except OSError:
        return {}
    record: dict[str, str | None] = {}
    for line in lines:
        key, _, value = line.partition(" ")
        record[key] = None if value == "-" else value
    return record


def booted_stale(vm_name: str, cfg: dict[str, Any]) -> bool:
    """Whether the VM's built initrd changed since its QEMU booted it."""
    mtime = initrd_mtime_ns(cfg, vm_name)
    if mtime is None:
        return False
    return read_booted(vm_name).get("initrd_mtime_ns") != str(mtime)


def env_changed(vm_name: str, cfg: dict[str, Any]) -> bool:
    return read_booted(vm_name).get("env") != env_digest(cfg["services"][vm_name])


# ── QEMU command builder ───────────────────────────────────────────────────────


def cid_for_vm(cfg: dict[str, Any], vm_name: str) -> int:
    """Return the vsock CID for a VM: the project's CID base plus its position in services.

    Positional whether or not the services before it have vsock, so enabling it on one never moves another.
    """
    return cfg.get("_cid_base", VSOCK_CID_BASE) + list(cfg["services"].keys()).index(vm_name)


def build_kernel_cmdline(vm_name: str, svc: dict[str, Any], cfg: dict[str, Any]) -> str:
    networks = svc.get("networks", {})
    kernel_args = svc.get("kernel_args", {})

    ip_entries = []
    gateway = None

    for iface_idx, (net_name, net_iface_cfg) in enumerate(networks.items()):
        eth = f"eth{iface_idx}"
        net_iface_cfg = net_iface_cfg or {}
        addr = net_iface_cfg.get("ipv4_address", "")
        net_subnet = cfg["networks"].get(net_name, {}).get("subnet", "")
        cidr = net_subnet.split("/")[1] if "/" in net_subnet else "24"
        if addr:
            ip_entries.append(f"{eth}:{addr}/{cidr}")
        if "gateway" in net_iface_cfg:
            gateway = net_iface_cfg["gateway"]

    parts = [
        "console=ttyS0",
        "net.ifnames=0",
        "rdinit=/init",
    ]

    if ip_entries:
        parts.append(f"net.ip={','.join(ip_entries)}")
    if gateway:
        parts.append(f"net.gw={gateway}")

    for key, val in kernel_args.items():
        parts.append(f"{key}={val}")

    return " ".join(parts)


def build_qemu_cmd(vm_name: str, svc: dict[str, Any], cfg: dict[str, Any]) -> list[str]:
    defaults = cfg.get("defaults", {})
    kernel = svc.get("kernel") or defaults.get("kernel", "")

    base = Path(cfg["_base"])
    per_vm_initrd = base / "vm" / "build" / f"initrd-{vm_name}.gz"
    initrd = str(per_vm_initrd) if per_vm_initrd.exists() else (svc.get("initrd") or defaults.get("initrd", ""))

    memory_mb = parse_memory(svc.get("memory", "256m"))
    cpus = svc.get("cpus", 1)
    networks = svc.get("networks", {})
    share = share_dir(vm_name)

    cmdline = build_kernel_cmdline(vm_name, svc, cfg)

    link_nets = cfg.get("_links", {})
    link_socks = cfg.get("_link_socks", {})

    netdev_args: list[str] = []
    for iface_idx, net_name in enumerate(networks.keys()):
        mac = mac_for_vm(vm_name, iface_idx)
        netdev_id = f"net{iface_idx}"
        if net_name in link_nets:
            if link_nets[net_name]["listener"] == vm_name:
                # QEMU takes pontoon's listening socket as is: it was bound and
                # listening before either end launched.
                netdev = f"stream,id={netdev_id},server=on,addr.type=fd,addr.str={link_socks[net_name].fileno()}"
            else:
                netdev = f"stream,id={netdev_id},server=off,addr.type=unix,addr.path={link_sock(net_name)}"
            netdev_args += ["-netdev", netdev, "-device", f"virtio-net-device,netdev={netdev_id},mac={mac}"]
        else:
            tap = cfg_tap(cfg, vm_name, iface_idx)
            netdev_args += [
                "-netdev",
                f"tap,id={netdev_id},ifname={tap},script=no,downscript=no",
                "-device",
                f"virtio-net-device,netdev={netdev_id},mac={mac}",
            ]
        capture = (networks[net_name] or {}).get("capture")
        if capture:
            # QEMU writes every frame this NIC sends or receives, as the user it runs as.
            dump = f"filter-dump,id=capture{iface_idx},netdev={netdev_id},file={capture_file(vm_name, net_name)}"
            if capture.get("snaplen"):
                dump += f",maxlen={capture['snaplen']}"
            netdev_args += ["-object", dump]

    sock = console_sock(vm_name)
    mcp = mcp_sock(vm_name)
    agent = agent_sock(vm_name)
    log = vm_log(vm_name)

    return [
        QEMU,
        "-name",
        f"guest={qemu_name(_active['project'], vm_name)}",
        "-pidfile",
        pid_file(vm_name),
        "-M",
        "microvm,acpi=off,pit=off,pic=off,rtc=off",
        "-enable-kvm",
        "-cpu",
        "host",
        "-m",
        str(memory_mb),
        "-smp",
        str(cpus),
        "-kernel",
        kernel,
        "-initrd",
        initrd,
        "-nographic",
        "-no-reboot",
        # Serial console (ttyS0) → unix socket + logfile
        "-chardev",
        f"socket,id=char0,path={sock},server=on,wait=off,logfile={log}",
        "-serial",
        "chardev:char0",
        # Secondary serial (virtio-console hvc0) → unix socket: the exec shell when the agent is absent
        "-chardev",
        f"socket,id=char1,path={mcp},server=on,wait=off",
        "-device",
        "virtio-serial-device",
        "-device",
        "virtconsole,chardev=char1",
        # Guest exec agent's port; the console above stays as its fallback.
        "-chardev",
        f"socket,id=char2,path={agent},server=on,wait=off",
        "-device",
        f"virtserialport,chardev=char2,name={AGENT_PORT_NAME}",
        # 9p virtio share for vm_cp
        "-fsdev",
        f"local,id=fs0,path={share},security_model=none",
        "-device",
        "virtio-9p-device,fsdev=fs0,mount_tag=hostshare",
        *netdev_args,
        *(["-device", f"vhost-vsock-device,guest-cid={cid_for_vm(cfg, vm_name)}"] if svc.get("vsock") else []),
        "-append",
        cmdline,
    ]


# ── guest environment ─────────────────────────────────────────────────────────


def remove_share_entry(path: str) -> None:
    """Remove whatever the guest may have left at `path`, never following a link it planted."""
    try:
        if os.path.isdir(path) and not os.path.islink(path):
            shutil.rmtree(path)
        else:
            os.unlink(path)
    except FileNotFoundError:
        pass


def copy_into_share(src: str, dest: str) -> int:
    """Copy a host file to `dest` in a VM's share, never following a link the guest planted there.

    Returns the file's permission bits.
    """
    remove_share_entry(dest)
    with open(src, "rb", opener=lambda p, f: os.open(p, f | os.O_NOFOLLOW)) as fin:
        st = os.fstat(fin.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{src} is not a regular file")
        fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, st.st_mode & 0o777)
        with os.fdopen(fd, "wb") as fout:
            ids = sudo_ids()
            if ids:
                os.fchown(fout.fileno(), *ids)
            shutil.copyfileobj(fin, fout)
    return st.st_mode & 0o777


def copy_from_share(src: str, dest: str) -> None:
    """Copy a file the guest left at `src` in its share to `dest` on the host.

    The guest controls the share, so a link, FIFO or directory it put at
    `src` is refused rather than followed or read.
    """
    fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as fin:
        st = os.fstat(fin.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("the guest did not leave a regular file in the share")
        out = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_CLOEXEC, st.st_mode & 0o777)
        with os.fdopen(out, "wb") as fout:
            shutil.copyfileobj(fin, fout)


def write_guest_env(vm_name: str, svc: dict[str, Any]) -> None:
    """Put the service's environment where its init reads it at boot, readable only by the user QEMU runs as.

    Written fresh on every launch, so a value changed in pontoon.yml or a
    dotenv file reaches the VM on its next start without a rebuild, and
    anything the guest wrote to the share in its place is discarded.
    """
    path = guest_env_file(vm_name)
    remove_share_entry(path)
    env = svc.get("environment") or {}
    if not env:
        return
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        ids = sudo_ids()
        if ids:
            os.fchown(f.fileno(), *ids)
        f.write(render_guest_env(env))


def env_digest(svc: dict[str, Any]) -> str | None:
    """A digest of the service's environment, for telling whether it changed since launch.

    Not keyed: it is kept in the VM's runtime directory, which only its user can read.
    """
    env = svc.get("environment") or {}
    if not env:
        return None
    return hashlib.sha256(render_guest_env(env).encode()).hexdigest()


# ── VM launch ─────────────────────────────────────────────────────────────────


def _qemu_preexec() -> None:
    """Make what QEMU creates (sockets, logs, captures) its user's alone, and drop back to that user under sudo."""
    os.umask(0o177)
    ids = sudo_ids()
    if ids:
        os.setgid(ids[1])
        os.setuid(ids[0])


# How long QEMU may take to parse its arguments and lock its pidfile, which
# it does before creating devices.
QEMU_START_TIMEOUT_S = 10.0

# Earlier logs a launch keeps, as <log>.1, for a post-mortem of the run before.
_ROTATED_SUFFIX = ".1"


class LaunchError(RuntimeError):
    """QEMU exited, or never took its pidfile lock, while starting."""


def _rotate(path: str) -> None:
    try:
        os.replace(path, path + _ROTATED_SUFFIX)
    except FileNotFoundError:
        pass


def prepare_vm_dirs(vm_name: str) -> None:
    for directory in (vm_dir(vm_name), share_dir(vm_name), vm_state_dir(vm_name)):
        ensure_dir(directory)


def launch_vm(vm_name: str, svc: dict[str, Any], cfg: dict[str, Any]) -> int:
    """Start the VM's QEMU detached and return its pid once it holds its pidfile lock.

    The previous run's console and QEMU logs are kept beside the new ones as
    *.log.1. A pcap is started afresh.
    """
    running = vm_pid(vm_name)
    if running is not None:
        raise LaunchError(f"VM {vm_name!r} is already running (pid={running})")
    prepare_vm_dirs(vm_name)
    write_guest_env(vm_name, svc)
    write_booted(vm_name, cfg)
    cmd = build_qemu_cmd(vm_name, svc, cfg)
    for path in (vm_log(vm_name), qemu_log(vm_name)):
        _rotate(path)
    log_path = qemu_log(vm_name)
    fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as log_f:
        give_to_owner(log_path)
        proc = subprocess.Popen(
            cmd,
            pass_fds=link_fds(vm_name, cfg),
            stdin=subprocess.DEVNULL,
            stdout=log_f,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            preexec_fn=_qemu_preexec,
        )
    deadline = time.monotonic() + QEMU_START_TIMEOUT_S
    while time.monotonic() < deadline:
        if lock_holder(pid_file(vm_name)) == proc.pid:
            return proc.pid
        status = proc.poll()
        if status is not None:
            tail = read_log_tail(log_path, 5).strip() or "(no output)"
            raise LaunchError(f"QEMU for {vm_name!r} exited with status {status} while starting: {tail}")
        time.sleep(0.02)
    proc.kill()
    proc.wait()
    raise LaunchError(f"QEMU for {vm_name!r} did not lock {pid_file(vm_name)} within {QEMU_START_TIMEOUT_S:g}s")


def open_link_sockets(cfg: dict[str, Any], only: list[str] | None = None) -> dict[str, socket.socket]:
    """A listening Unix socket for each link network with an end among `only` (default: every link).

    Bound and listening here, then handed to the listener's QEMU, so a
    connector launched first, or in an earlier depends_on tier, still
    connects. The socket lives in the project's 0700 runtime directory, so only
    its owner (and root) can reach it. The caller closes pontoon's copies once
    both ends have launched.
    """
    socks: dict[str, socket.socket] = {}
    links = {net: ends for net, ends in cfg.get("_links", {}).items() if only is None or set(ends.values()) & set(only)}
    if not links:
        return socks
    ensure_dir(links_dir())
    try:
        for net_name in links:
            path = link_sock(net_name)
            # Left by an earlier launch of both ends, neither of which runs now.
            with contextlib.suppress(FileNotFoundError):
                os.unlink(path)
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            socks[net_name] = s
            s.bind(path)
            os.chmod(path, 0o600)
            give_to_owner(path)
            s.listen(1)
    except OSError:
        close_link_sockets(socks)
        raise
    return socks


def close_link_sockets(socks: dict[str, socket.socket]) -> None:
    for s in socks.values():
        s.close()


def link_fds(vm_name: str, cfg: dict[str, Any]) -> tuple[int, ...]:
    """The listening sockets the VM's QEMU inherits: one per link network it listens on."""
    socks = cfg.get("_link_socks", {})
    return tuple(socks[net].fileno() for net, ends in cfg.get("_links", {}).items() if ends["listener"] == vm_name)


def launch_vms(cfg: dict[str, Any], only: list[str]) -> dict[str, int]:
    """Launch `only`, link-network listeners first; cfg["_link_socks"] must already be open.

    Both ends of a link network must be launched with the same allocation,
    even when depends_on puts them in different tiers.
    """
    listener_vms = {info["listener"] for info in cfg.get("_links", {}).values()}
    ordered = sorted(only, key=lambda vm: 0 if vm in listener_vms else 1)

    pids: dict[str, int] = {}
    for vm_name in ordered:
        pid = launch_vm(vm_name, cfg["services"][vm_name], cfg)
        pids[vm_name] = pid
        print(f"  [{vm_name}] launched (pid={pid})", flush=True)
    return pids


# ── host-wide process inspection ──────────────────────────────────────────────


def proc_cmdline(pid: int) -> list[str]:
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            raw = f.read()
    except OSError:
        return []
    return [a.decode(errors="replace") for a in raw.split(b"\0") if a]


def qemu_processes() -> dict[int, list[str]]:
    """Every QEMU process on the host, whichever project or pontoon version started it."""
    procs: dict[int, list[str]] = {}
    try:
        entries = os.listdir("/proc")
    except OSError:
        return procs
    for entry in entries:
        if not entry.isdigit():
            continue
        argv = proc_cmdline(int(entry))
        if argv and os.path.basename(argv[0]) == QEMU:
            procs[int(entry)] = argv
    return procs


def guest_cid(argv: list[str]) -> int | None:
    for arg in argv:
        if arg.startswith("vhost-vsock-device"):
            for opt in arg.split(","):
                if opt.startswith("guest-cid="):
                    try:
                        return int(opt.split("=", 1)[1])
                    except ValueError:
                        return None
    return None


def proc_uid(pid: int) -> int | None:
    try:
        return os.stat(f"/proc/{pid}").st_uid
    except OSError:
        return None


def named_qemus(project: str, uid: int) -> dict[int, str]:
    """pid → VM for every QEMU of `uid` on the host whose -name places it in `project`.

    Found from /proc alone, so it includes a QEMU whose runtime directory was
    removed under it (a session ending removes /run/user/<uid>).
    """
    prefix = qemu_name(project, "")
    found: dict[int, str] = {}
    for pid, argv in qemu_processes().items():
        name = qemu_name_of(argv)
        if name and name.startswith(prefix) and proc_uid(pid) == uid:
            found[pid] = name[len(prefix) :]
    return found
