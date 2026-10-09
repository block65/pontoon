"""Host network setup: TAP devices and Linux bridges."""

from __future__ import annotations

import getpass
import hashlib
import ipaddress
import os
import subprocess
import sys
from typing import Any

# ── naming helpers ─────────────────────────────────────────────────────────────

# Linux IFNAMSIZ is 16, so interface names are at most 15 characters.
IFNAME_MAX = 15

# Prefix of the ifalias that marks an interface as created by pontoon for a
# given project; the rest is the project name and its compose file.
ALIAS_PREFIX = "pontoon"


def _hex(value: str, n: int) -> str:
    return hashlib.sha1(value.encode()).hexdigest()[:n]


def mac_for_vm(vm_idx: int, iface_idx: int) -> str:
    """MAC for a VM interface: the VM's position in services, then the interface index.

    Not project-scoped: each project has its own bridges, so equal MACs in
    two projects never share an L2 segment.
    """
    return f"52:54:00:{vm_idx >> 8:02x}:{vm_idx & 0xFF:02x}:{iface_idx:02x}"


def tap_name(scope: str, vm_idx: int, vm_name: str, iface_idx: int) -> str:
    """TAP device for a VM interface, scoped by project name.

    Format: "t" + project hash (4) + vm slug + "-" + vm position + "e" + index,
    the slug cut to fit 15 chars. The part after "-" is unique in the project.
    """
    suffix = f"-{vm_idx}e{iface_idx}"
    slug = "".join(c for c in vm_name if c.isalnum())[: max(0, IFNAME_MAX - 5 - len(suffix))]
    return f"t{_hex(scope, 4)}{slug}{suffix}"


def bridge_name(scope: str, net_name: str) -> str:
    """Host bridge for a network, scoped by project name.

    Format: "pb" + project hash (4) + "-" + network, where a network name
    longer than 8 chars becomes its first 5 chars plus a 3-char hash.
    """
    net = net_name if len(net_name) <= 8 else f"{net_name[:5]}{_hex(net_name, 3)}"
    return f"pb{_hex(scope, 4)}-{net}"


def iface_alias(cfg: dict[str, Any]) -> str:
    """ifalias written on every bridge and TAP, identifying its owner."""
    return f"{ALIAS_PREFIX} {cfg['_project']} {cfg['_path']}"[:255]


def vm_index(cfg: dict[str, Any], vm_name: str) -> int:
    return list(cfg["services"]).index(vm_name)


def cfg_mac(cfg: dict[str, Any], vm_name: str, iface_idx: int) -> str:
    return mac_for_vm(vm_index(cfg, vm_name), iface_idx)


def cfg_tap(cfg: dict[str, Any], vm_name: str, iface_idx: int) -> str:
    return tap_name(cfg["_project"], vm_index(cfg, vm_name), vm_name, iface_idx)


def cfg_bridge(cfg: dict[str, Any], net_name: str) -> str:
    return bridge_name(cfg["_project"], net_name)


def read_alias(name: str) -> str:
    try:
        with open(f"/sys/class/net/{name}/ifalias") as f:
            return f.read().strip()
    except OSError:
        return ""


def iface_exists(name: str) -> bool:
    return os.path.exists(f"/sys/class/net/{name}")


def iface_master(name: str) -> str:
    try:
        return os.path.basename(os.readlink(f"/sys/class/net/{name}/master"))
    except OSError:
        return ""


def owned_ifaces(cfg: dict[str, Any]) -> list[str]:
    """Every interface on the host carrying this project's alias, whatever its name."""
    ours = iface_alias(cfg)
    try:
        names = sorted(os.listdir("/sys/class/net"))
    except OSError:
        return []
    return [name for name in names if read_alias(name) == ours]


# ── network setup ──────────────────────────────────────────────────────────────


def _ip(*args: str, check: bool = True, **kwargs: Any) -> subprocess.CompletedProcess:
    """Run an ip command. Requires root."""
    if os.getuid() != 0:
        print("error: network setup requires root — run with sudo", flush=True)
        raise SystemExit(1)
    return subprocess.run(["ip", *args], check=check, **kwargs)


def _disable_ipv6(name: str) -> None:
    """Keep the host from taking an IPv6 address on an interface. Requires root.

    An interface the kernel brings up gets an fe80:: link-local address unless
    IPv6 is off on it, and the host answers on that address with every service
    bound to [::]. A host without IPv6 has no such knob and nothing to switch off.
    """
    try:
        with open(f"/proc/sys/net/ipv6/conf/{name}/disable_ipv6", "w") as f:
            f.write("1")
    except FileNotFoundError:
        pass


def _internal(cfg: dict[str, Any], net_name: str) -> bool:
    return bool((cfg["networks"].get(net_name) or {}).get("internal"))


def _bridged_networks(cfg: dict[str, Any]) -> list[str]:
    link_nets = set(cfg.get("_links", {}).keys())
    return [n for n in cfg["networks"] if n not in link_nets]


def _taps(cfg: dict[str, Any]) -> list[tuple[str, str, str]]:
    """(vm, network, tap) for every bridged interface in the topology."""
    link_nets = set(cfg.get("_links", {}).keys())
    return [
        (vm_name, net_name, cfg_tap(cfg, vm_name, iface_idx))
        for vm_name, svc in cfg["services"].items()
        for iface_idx, net_name in enumerate((svc.get("networks") or {}).keys())
        if net_name not in link_nets
    ]


def foreign_ifaces(cfg: dict[str, Any]) -> list[tuple[str, str]]:
    """Existing interfaces with this project's names but another owner's alias.

    Scoped names carry only a 4-hex project hash, so two projects can map to
    the same names; the alias is what tells them apart.
    """
    ours = iface_alias(cfg)
    names = [cfg_bridge(cfg, n) for n in _bridged_networks(cfg)] + [tap for _, _, tap in _taps(cfg)]
    return [(name, read_alias(name)) for name in names if iface_exists(name) and read_alias(name) != ours]


def _report_foreign(foreign: list[tuple[str, str]]) -> None:
    print(
        "error: interfaces exist that belong to another pontoon project or were not made by pontoon:", file=sys.stderr
    )
    for name, alias in foreign:
        print(f"  {name}: alias {alias!r}" if alias else f"  {name}: no pontoon alias", file=sys.stderr)
    print("  use a different project name (-p) or remove them", file=sys.stderr)


def check_network(cfg: dict[str, Any]) -> None:
    """Verify all required TAP interfaces exist and are ours. Call before launching VMs."""
    missing = [tap for _, _, tap in _taps(cfg) if not iface_exists(tap)]
    if missing:
        print("error: TAP interfaces not found — run: sudo pontoon network up", file=sys.stderr)
        for tap in missing:
            print(f"  missing: {tap}", file=sys.stderr)
        raise SystemExit(1)
    foreign = foreign_ifaces(cfg)
    if foreign:
        _report_foreign(foreign)
        raise SystemExit(1)
    # TAP names are positional, so reordering services can leave a TAP on another network's bridge.
    misplaced = [(tap, cfg_bridge(cfg, net)) for _, net, tap in _taps(cfg) if iface_master(tap) != cfg_bridge(cfg, net)]
    if misplaced:
        print("error: TAP interfaces on the wrong bridge — run: sudo pontoon network up", file=sys.stderr)
        for tap, br in misplaced:
            print(f"  {tap}: on {iface_master(tap) or 'no bridge'}, want {br}", file=sys.stderr)
        raise SystemExit(1)


def host_addresses() -> list[tuple[str, str]]:
    """(interface, address/prefix) for every IPv4 address on the host."""
    try:
        out = subprocess.run(["ip", "-o", "-4", "addr", "show"], capture_output=True, text=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        return []
    addrs = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[2] == "inet":
            addrs.append((parts[1].split("@")[0], parts[3]))
    return addrs


def subnet_conflicts(subnet: str, own_iface: str, addrs: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """Addresses on other interfaces that would take routing for subnet away from own_iface.

    A broader overlapping prefix (a VPN's 10.0.0.0/8, say) is not a conflict:
    the bridge's more specific route still wins.  An equal or narrower one is,
    which is what a second project, or a pre-scoping bridge, on the same
    subnet produces.
    """
    net = ipaddress.ip_network(subnet, strict=False)
    found = []
    for iface, cidr in addrs:
        if iface == own_iface:
            continue
        other = ipaddress.ip_interface(cidr).network
        if other.version == net.version and other.overlaps(net) and other.prefixlen >= net.prefixlen:
            found.append((iface, cidr))
    return found


def setup_network(cfg: dict[str, Any]) -> None:
    """Create Linux bridges and TAP devices for a topology. Requires root."""
    # When running under sudo, create TAPs owned by the original user
    # so QEMU (which drops back to that user) can open them.
    user = os.environ.get("SUDO_USER") or getpass.getuser()
    alias = iface_alias(cfg)

    foreign = foreign_ifaces(cfg)
    if foreign:
        _report_foreign(foreign)
        raise SystemExit(1)

    # Check every new bridge's host address before creating anything, so a
    # clash leaves the host untouched.
    addrs = host_addresses()
    host_addrs: dict[str, str] = {}
    for net_name in _bridged_networks(cfg):
        net_cfg = cfg["networks"][net_name] or {}
        br = cfg_bridge(cfg, net_name)
        subnet = net_cfg.get("subnet", "")
        if iface_exists(br) or not subnet or _internal(cfg, net_name):
            continue
        clashes = subnet_conflicts(subnet, br, addrs)
        if clashes:
            print(f"error: network {net_name!r} subnet {subnet} is already routed on this host:", file=sys.stderr)
            for iface, cidr in clashes:
                print(f"  {iface}: {cidr}", file=sys.stderr)
            print("  change the subnet, mark the network internal, or remove the other interface", file=sys.stderr)
            raise SystemExit(1)
        # .254 host address so the host can reach VMs directly
        prefix = subnet.split("/")[0].rsplit(".", 1)[0]
        host_addrs[br] = f"{prefix}.254/{subnet.split('/')[1]}"

    # An internal network gives the host no address on it, IPv4 or IPv6: the
    # bridge and its TAPs have IPv6 switched off before they come up, so no
    # link-local address appears for a guest to reach the host on.
    for net_name in _bridged_networks(cfg):
        br = cfg_bridge(cfg, net_name)
        if not iface_exists(br):
            _ip("link", "add", br, "type", "bridge")
            _ip("link", "set", "dev", br, "alias", alias)
            if _internal(cfg, net_name):
                _disable_ipv6(br)
            _ip("link", "set", br, "up")
            if br in host_addrs:
                _ip("addr", "add", host_addrs[br], "dev", br, check=False, capture_output=True)

    for _vm_name, net_name, tap in _taps(cfg):
        br = cfg_bridge(cfg, net_name)
        if not iface_exists(tap):
            _ip("tuntap", "add", "dev", tap, "mode", "tap", "user", user)
            _ip("link", "set", "dev", tap, "alias", alias)
            if _internal(cfg, net_name):
                _disable_ipv6(tap)
            _ip("link", "set", tap, "master", br)
            _ip("link", "set", tap, "up")
        elif iface_master(tap) != br:
            _ip("link", "set", tap, "master", br)


def teardown_network(cfg: dict[str, Any]) -> None:
    """Remove this project's TAP devices and Linux bridges. Requires root.

    Goes by alias rather than by name, so TAPs left by a different service
    order or an older naming scheme go too. An interface whose alias names
    another owner is left alone.
    """
    owned = owned_ifaces(cfg)
    bridges = [name for name in owned if os.path.isdir(f"/sys/class/net/{name}/bridge")]
    for name in [n for n in owned if n not in bridges] + bridges:
        _ip("link", "del", name, check=False, capture_output=True)
