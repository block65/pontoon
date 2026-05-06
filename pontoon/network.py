"""Host network setup: TAP devices and Linux bridges."""

from __future__ import annotations

import getpass
import hashlib
import os
import subprocess
from typing import Any

# ── naming helpers ─────────────────────────────────────────────────────────────


def mac_for_vm(vm_name: str, iface_idx: int) -> str:
    h = hashlib.sha1(vm_name.encode()).digest()
    return f"52:54:00:{h[0]:02x}:{h[1]:02x}:{iface_idx + 1:02x}"


def tap_name(vm_name: str, iface_idx: int) -> str:
    # Linux interface name limit: 15 chars.
    # Use a 2-hex-char hash suffix to disambiguate names that share the same
    # 6-char prefix (e.g. "gateway-perimeter" vs "gateway-office").
    # Format: "tap-" (4) + slug[:5] (5) + h2 (2) + "-e" (2) + digit (1) = 14 chars max.
    h = hashlib.sha1(vm_name.encode()).digest()
    h2 = f"{h[0]:02x}"
    slug = vm_name.replace("-", "")[:5]
    return f"tap-{slug}{h2}-e{iface_idx}"


def iface_exists(name: str) -> bool:
    return os.path.exists(f"/sys/class/net/{name}")


# ── network setup ──────────────────────────────────────────────────────────────


def _ip(*args: str, check: bool = True, **kwargs: Any) -> subprocess.CompletedProcess:
    """Run an ip command. Requires root."""
    if os.getuid() != 0:
        print("error: network setup requires root — run with sudo", flush=True)
        raise SystemExit(1)
    return subprocess.run(["ip", *args], check=check, **kwargs)


def check_network(cfg: dict[str, Any]) -> None:
    """Verify all required TAP interfaces exist. Call before launching VMs."""
    link_nets = set(cfg.get("_links", {}).keys())
    missing = [
        tap_name(vm_name, iface_idx)
        for vm_name, svc in cfg["services"].items()
        for iface_idx, net_name in enumerate((svc.get("networks") or {}).keys())
        if net_name not in link_nets and not iface_exists(tap_name(vm_name, iface_idx))
    ]
    if missing:
        import sys

        print("error: TAP interfaces not found — run: sudo pontoon network up", file=sys.stderr)
        for tap in missing:
            print(f"  missing: {tap}", file=sys.stderr)
        raise SystemExit(1)


def setup_network(cfg: dict[str, Any]) -> None:
    """Create Linux bridges and TAP devices for a topology. Requires root."""
    # When running under sudo, create TAPs owned by the original user
    # so QEMU (which drops back to that user) can open them.
    user = os.environ.get("SUDO_USER") or getpass.getuser()
    link_nets = set(cfg.get("_links", {}).keys())

    for net_name, net_cfg in cfg["networks"].items():
        if net_name in link_nets:
            continue  # link networks use socket netdev — no bridge needed
        br = f"br-{net_name}"
        subnet = net_cfg.get("subnet", "")
        if not iface_exists(br):
            _ip("link", "add", br, "type", "bridge")
            _ip("link", "set", br, "up")
            if subnet and not net_cfg.get("internal"):
                # Assign .254 host address so the host can reach VMs directly
                prefix = subnet.split("/")[0].rsplit(".", 1)[0]
                cidr = subnet.split("/")[1]
                _ip("addr", "add", f"{prefix}.254/{cidr}", "dev", br, check=False, capture_output=True)

    for vm_name, svc in cfg["services"].items():
        networks = svc.get("networks", {})
        for iface_idx, net_name in enumerate(networks.keys()):
            if net_name in link_nets:
                continue  # link networks use socket netdev — no TAP needed
            tap = tap_name(vm_name, iface_idx)
            br = f"br-{net_name}"
            if not iface_exists(tap):
                _ip("tuntap", "add", "dev", tap, "mode", "tap", "user", user)
                _ip("link", "set", tap, "master", br)
                _ip("link", "set", tap, "up")


def teardown_network(cfg: dict[str, Any]) -> None:
    """Remove TAP devices and Linux bridges. Requires root."""
    link_nets = set(cfg.get("_links", {}).keys())

    for vm_name, svc in cfg["services"].items():
        for iface_idx, net_name in enumerate(svc.get("networks", {}).keys()):
            if net_name in link_nets:
                continue
            tap = tap_name(vm_name, iface_idx)
            if iface_exists(tap):
                _ip("link", "del", tap, check=False, capture_output=True)

    for net_name in cfg["networks"]:
        if net_name in link_nets:
            continue
        br = f"br-{net_name}"
        if iface_exists(br):
            _ip("link", "del", br, check=False, capture_output=True)
