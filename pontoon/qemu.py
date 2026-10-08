"""QEMU command builder, process lifecycle, and state management."""

from __future__ import annotations

import hmac
import json
import os
import secrets
import shutil
import signal
import subprocess
import time
from pathlib import Path
from typing import Any, BinaryIO

from pontoon.compose import parse_memory
from pontoon.environment import render_guest_env
from pontoon.network import cfg_tap, mac_for_vm

# Each project keeps its runtime state in RUN_ROOT/<project>.  LEGACY_DIR is
# where pontoon kept the state of its single global project before scoping;
# a range started that way keeps using it until its network is torn down.
# RUN_ROOT is deliberately not under LEGACY_DIR: an older pontoon removes
# LEGACY_DIR wholesale on up and down.
RUN_ROOT = "/tmp/pontoon-projects"
LEGACY_DIR = "/tmp/pontoon"
QEMU = "qemu-system-x86_64"

# CIDs 0=hypervisor, 1=local, 2=host — guests start at 3.
VSOCK_CID_BASE = 3

# The runtime directory and owner of the project this process operates on.
# One pontoon process serves one project; cli and mcp set it via
# pontoon.project.apply_project before any command runs.
_active: dict[str, str | None] = {"run_dir": None, "owner": None}


def set_active_project(run_dir: str, owner: str) -> None:
    _active["run_dir"] = run_dir
    _active["owner"] = owner


def run_dir() -> str:
    path = _active["run_dir"]
    if path is None:
        raise RuntimeError("no pontoon project is active")
    return path


# ── path helpers ───────────────────────────────────────────────────────────────


def console_sock(vm_name: str) -> str:
    return f"{run_dir()}/{vm_name}-console.sock"


def mcp_sock(vm_name: str) -> str:
    return f"{run_dir()}/{vm_name}-mcp.sock"


def vm_log(vm_name: str) -> str:
    return f"{run_dir()}/{vm_name}.log"


def share_dir(vm_name: str) -> str:
    return f"{run_dir()}/share/{vm_name}"


# The guest init sources this file from the VM's share and deletes it. It
# travels over 9p, not the kernel cmdline, because every host user can read a
# process's cmdline and values may be secrets.
GUEST_ENV_NAME = ".pontoon-env"


def guest_env_file(vm_name: str) -> str:
    return f"{share_dir(vm_name)}/{GUEST_ENV_NAME}"


def capture_dir() -> str:
    return f"{run_dir()}/capture"


def capture_file(vm_name: str, net_name: str) -> str:
    return f"{capture_dir()}/{vm_name}-{net_name}.pcap"


def captured_networks(svc: dict[str, Any]) -> list[str]:
    """The networks of a VM whose traffic QEMU writes to a pcap, in attachment order."""
    return [net for net, net_cfg in (svc.get("networks") or {}).items() if (net_cfg or {}).get("capture")]


def state_file() -> str:
    return f"{run_dir()}/state.json"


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


# ── state management ───────────────────────────────────────────────────────────


def read_state(path: str) -> dict[str, Any]:
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def load_state() -> dict[str, Any]:
    return read_state(state_file())


def save_state(state: dict[str, Any]) -> None:
    """Write the active project's state, stamped with its compose file as owner."""
    os.makedirs(run_dir(), exist_ok=True)
    with open(state_file(), "w") as f:
        json.dump({**state, "owner": _active["owner"]}, f, indent=2)


# ── process management ─────────────────────────────────────────────────────────


def kill_gracefully(pid: int, timeout: float = 3.0) -> None:
    try:
        os.kill(pid, signal.SIGTERM)
    except (ProcessLookupError, OSError):
        return
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            os.kill(pid, 0)
        except (ProcessLookupError, OSError):
            return
        time.sleep(0.1)
    try:
        os.kill(pid, signal.SIGKILL)
    except (ProcessLookupError, OSError):
        pass


def pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except (ProcessLookupError, OSError):
        return False


# ── QEMU command builder ───────────────────────────────────────────────────────


def cid_for_vm(cfg: dict[str, Any], vm_name: str) -> int:
    """Return the vsock CID for a VM: the project's CID base plus its position in services."""
    return cfg.get("_cid_base", VSOCK_CID_BASE) + list(cfg["services"].keys()).index(vm_name)


def build_kernel_cmdline(vm_name: str, svc: dict[str, Any], cfg: dict[str, Any]) -> str:
    networks = svc.get("networks", {})
    kernel_args = svc.get("kernel_args", {})

    ip_entries = []
    masquerade_iface = None
    gateway = None
    has_multiple_ifaces = len(networks) >= 2

    for iface_idx, (net_name, net_iface_cfg) in enumerate(networks.items()):
        eth = f"eth{iface_idx}"
        net_iface_cfg = net_iface_cfg or {}
        addr = net_iface_cfg.get("ipv4_address", "")
        net_subnet = cfg["networks"].get(net_name, {}).get("subnet", "")
        cidr = net_subnet.split("/")[1] if "/" in net_subnet else "24"
        if addr:
            ip_entries.append(f"{eth}:{addr}/{cidr}")
        if net_iface_cfg.get("masquerade"):
            masquerade_iface = eth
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
    if has_multiple_ifaces:
        parts.append("net.forward=1")
    if masquerade_iface:
        parts.append(f"net.masquerade={masquerade_iface}")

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
    cid = cid_for_vm(cfg, vm_name)

    cmdline = build_kernel_cmdline(vm_name, svc, cfg)

    link_nets = cfg.get("_links", {})
    link_ports = cfg.get("_link_ports", {})

    netdev_args: list[str] = []
    for iface_idx, net_name in enumerate(networks.keys()):
        mac = mac_for_vm(vm_name, iface_idx)
        netdev_id = f"net{iface_idx}"
        if net_name in link_nets:
            port = link_ports[net_name]
            if link_nets[net_name]["listener"] == vm_name:
                netdev_args += [
                    "-netdev",
                    f"socket,id={netdev_id},listen=:{port}",
                    "-device",
                    f"virtio-net-device,netdev={netdev_id},mac={mac}",
                ]
            else:
                netdev_args += [
                    "-netdev",
                    f"socket,id={netdev_id},connect=127.0.0.1:{port}",
                    "-device",
                    f"virtio-net-device,netdev={netdev_id},mac={mac}",
                ]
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
    log = vm_log(vm_name)

    return [
        QEMU,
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
        # Secondary serial (virtio-console hvc0) → unix socket (MCP agent exclusive)
        "-chardev",
        f"socket,id=char1,path={mcp},server=on,wait=off",
        "-device",
        "virtio-serial-device",
        "-device",
        "virtconsole,chardev=char1",
        # 9p virtio share for vm_cp
        "-fsdev",
        f"local,id=fs0,path={share},security_model=none",
        "-device",
        "virtio-9p-device,fsdev=fs0,mount_tag=hostshare",
        *netdev_args,
        "-device",
        f"vhost-vsock-device,guest-cid={cid}",
        "-append",
        cmdline,
    ]


# ── guest environment ─────────────────────────────────────────────────────────


def _remove_share_entry(path: str) -> None:
    """Remove whatever the guest may have left at `path`, never following a link it planted."""
    try:
        if os.path.isdir(path) and not os.path.islink(path):
            shutil.rmtree(path)
        else:
            os.unlink(path)
    except FileNotFoundError:
        pass


def _sudo_ids() -> tuple[int, int] | None:
    """The invoking user's uid and gid when running as root via sudo, as QEMU then runs (see _drop_privs_preexec)."""
    sudo_uid = os.environ.get("SUDO_UID")
    if os.getuid() != 0 or not sudo_uid:
        return None
    return int(sudo_uid), int(os.environ.get("SUDO_GID") or sudo_uid)


def write_guest_env(vm_name: str, svc: dict[str, Any]) -> None:
    """Put the service's environment where its init reads it at boot, readable only by the user QEMU runs as.

    Written fresh on every launch, so a value changed in pontoon.yml or a
    dotenv file reaches the VM on its next start without a rebuild, and
    anything the guest wrote to the share in its place is discarded.
    """
    path = guest_env_file(vm_name)
    _remove_share_entry(path)
    env = svc.get("environment") or {}
    if not env:
        return
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        ids = _sudo_ids()
        if ids:
            os.fchown(f.fileno(), *ids)
        f.write(render_guest_env(env))


def _env_key() -> bytes:
    """The project's key for env_digest, made on first use and readable only by its user."""
    path = f"{run_dir()}/env.key"
    os.makedirs(run_dir(), exist_ok=True)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        with open(path, "rb") as f:
            return f.read()
    key = secrets.token_bytes(32)
    with os.fdopen(fd, "wb") as f:
        f.write(key)
    return key


def env_digest(svc: dict[str, Any]) -> str | None:
    """A keyed digest of the service's environment, for telling whether it changed since launch.

    Keyed so the digest kept in the project state, which other host users can
    read, cannot be used to guess the values.
    """
    env = svc.get("environment") or {}
    if not env:
        return None
    return hmac.new(_env_key(), render_guest_env(env).encode(), "sha256").hexdigest()


# ── VM launch ─────────────────────────────────────────────────────────────────


def _drop_privs_preexec() -> None:
    """If running as root via sudo, drop back to the original user for QEMU."""
    sudo_uid = os.environ.get("SUDO_UID")
    sudo_gid = os.environ.get("SUDO_GID")
    if os.getuid() == 0 and sudo_uid:
        os.setgid(int(sudo_gid or sudo_uid))
        os.setuid(int(sudo_uid))


def launch_vm(vm_name: str, svc: dict[str, Any], cfg: dict[str, Any]) -> int:
    os.makedirs(share_dir(vm_name), exist_ok=True)
    write_guest_env(vm_name, svc)
    if captured_networks(svc):
        os.makedirs(capture_dir(), exist_ok=True)
    cmd = build_qemu_cmd(vm_name, svc, cfg)
    qemu_log = vm_log(vm_name) + ".qemu"
    with open(qemu_log, "w") as qemu_log_f:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=qemu_log_f,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            preexec_fn=_drop_privs_preexec,
        )
    return proc.pid


def _alloc_link_ports(cfg: dict[str, Any]) -> dict[str, int]:
    """Allocate an ephemeral host port for each link network."""
    import socket as _socket

    ports: dict[str, int] = {}
    for net_name in cfg.get("_links", {}):
        with _socket.socket() as s:
            s.bind(("", 0))
            ports[net_name] = s.getsockname()[1]
    return ports


def launch_vms(cfg: dict[str, Any], only: set[str] | None = None) -> dict[str, int]:
    cfg["_link_ports"] = _alloc_link_ports(cfg)

    # Start link-network listener VMs before their connectors so the socket
    # is bound before the connector side attempts to connect.
    listener_vms = {info["listener"] for info in cfg.get("_links", {}).values()}
    ordered = sorted(
        cfg["services"].keys(),
        key=lambda vm: 0 if vm in listener_vms else 1,
    )

    pids: dict[str, int] = {}
    for vm_name in ordered:
        if only is not None and vm_name not in only:
            continue
        svc = cfg["services"][vm_name]
        pid = launch_vm(vm_name, svc, cfg)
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
