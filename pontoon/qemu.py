"""QEMU command builder, process lifecycle, and state management."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import time
from pathlib import Path
from typing import Any, BinaryIO

from pontoon.compose import parse_memory
from pontoon.network import mac_for_vm, tap_name

PONTOON_DIR = "/tmp/pontoon"
STATE_FILE = f"{PONTOON_DIR}/state.json"
QEMU = "qemu-system-x86_64"

# CIDs 0=hypervisor, 1=local, 2=host — guests start at 3.
VSOCK_CID_BASE = 3


# ── path helpers ───────────────────────────────────────────────────────────────


def console_sock(vm_name: str) -> str:
    return f"{PONTOON_DIR}/{vm_name}-console.sock"


def mcp_sock(vm_name: str) -> str:
    return f"{PONTOON_DIR}/{vm_name}-mcp.sock"


def vm_log(vm_name: str) -> str:
    return f"{PONTOON_DIR}/{vm_name}.log"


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


def load_state() -> dict[str, Any]:
    if not os.path.exists(STATE_FILE):
        return {}
    with open(STATE_FILE) as f:
        return json.load(f)


def save_state(state: dict[str, Any]) -> None:
    os.makedirs(PONTOON_DIR, exist_ok=True)
    with open(STATE_FILE, "w") as f:
        json.dump(state, f, indent=2)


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
    """Return the vsock CID for a VM (deterministic, based on service order)."""
    return VSOCK_CID_BASE + list(cfg["services"].keys()).index(vm_name)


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
    share_dir = f"{PONTOON_DIR}/share/{vm_name}"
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
            tap = tap_name(vm_name, iface_idx)
            netdev_args += [
                "-netdev",
                f"tap,id={netdev_id},ifname={tap},script=no,downscript=no",
                "-device",
                f"virtio-net-device,netdev={netdev_id},mac={mac}",
            ]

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
        f"local,id=fs0,path={share_dir},security_model=none",
        "-device",
        "virtio-9p-device,fsdev=fs0,mount_tag=hostshare",
        *netdev_args,
        "-device",
        f"vhost-vsock-device,guest-cid={cid}",
        "-append",
        cmdline,
    ]


# ── VM launch ─────────────────────────────────────────────────────────────────


def _drop_privs_preexec() -> None:
    """If running as root via sudo, drop back to the original user for QEMU."""
    sudo_uid = os.environ.get("SUDO_UID")
    sudo_gid = os.environ.get("SUDO_GID")
    if os.getuid() == 0 and sudo_uid:
        os.setgid(int(sudo_gid or sudo_uid))
        os.setuid(int(sudo_uid))


def launch_vm(vm_name: str, svc: dict[str, Any], cfg: dict[str, Any]) -> int:
    share_dir = f"{PONTOON_DIR}/share/{vm_name}"
    os.makedirs(share_dir, exist_ok=True)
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
