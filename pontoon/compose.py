"""YAML topology parsing, JSON schema validation, and profile resolution."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import yaml

from pontoon.environment import (
    InterpolationError,
    Lookup,
    interpolate_tree,
    project_lookup,
    service_environment,
    warn_unset,
)
from pontoon.paths import NAME_RE, RESERVED_NAMES


def parse_compose(path: str) -> dict[str, Any]:
    """Load and validate a pontoon.yml, resolving paths relative to its location."""
    with open(path) as f:
        raw = yaml.safe_load(f)

    base = Path(path).parent
    try:
        lookup = project_lookup(base)
        raw = _interpolate(raw, lookup)
    except InterpolationError as e:
        print(f"error: {e}", file=sys.stderr)
        raise SystemExit(1) from None
    defaults = raw.get("defaults", {})

    # Resolve kernel/initrd paths relative to pontoon.yml location
    if "kernel" in defaults:
        defaults["kernel"] = str((base / defaults["kernel"]).resolve())
    if "initrd" in defaults:
        defaults["initrd"] = str((base / defaults["initrd"]).resolve())

    cfg: dict[str, Any] = {
        "defaults": defaults,
        "networks": raw.get("networks", {}),
        "services": raw.get("services", {}),
        "build": raw.get("build", {}),
        "vsock": raw.get("vsock", {}),
        "_name_key": raw.get("name"),
        "_base": str(base),
        "_path": str(Path(path).resolve()),
    }

    _validate_names(cfg)
    _resolve_environments(cfg, base, lookup)
    cfg["_links"] = _resolve_links(cfg)
    _reject_masquerade(cfg)
    _validate_captures(cfg)
    _validate_addresses(cfg)
    _validate_vsock(cfg)
    _validate_healthchecks(cfg)
    _validate_depends_on(cfg)
    cfg["_launch_order"] = _resolve_launch_order(cfg)
    return cfg


def _interpolate(raw: Any, lookup: Lookup) -> Any:
    """Expand `${VAR}` in every value of pontoon.yml, warning once per variable left blank, as compose does."""
    unset: set[str] = set()
    raw = interpolate_tree(raw, lookup, unset)
    warn_unset(unset)
    return raw


def _resolve_environments(cfg: dict[str, Any], base: Path, lookup: Lookup) -> None:
    """Replace each service's `environment` and `env_file` with the one environment its VM gets."""
    for vm_name, svc in cfg["services"].items():
        try:
            env = service_environment(svc, base, lookup, vm_name)
        except InterpolationError as e:
            print(f"error: {e}", file=sys.stderr)
            raise SystemExit(1) from None
        svc.pop("env_file", None)
        svc.pop("environment", None)
        if env:
            svc["environment"] = env


def _validate_names(cfg: dict[str, Any]) -> None:
    """Refuse service and network names that are not a plain path component, or that pontoon's own files take."""
    problems: list[str] = []
    networks = dict.fromkeys(cfg["networks"])
    for vm_name, svc in cfg["services"].items():
        networks.update(dict.fromkeys(svc.get("networks") or {}))
        if isinstance(vm_name, str) and vm_name in RESERVED_NAMES:
            problems.append(f"service name {vm_name!r} is reserved for pontoon's runtime files — rename the service")
    for kind, names in (("service", cfg["services"]), ("network", networks)):
        for name in names:
            if not isinstance(name, str) or not NAME_RE.fullmatch(name):
                problems.append(
                    f"invalid {kind} name {name!r}: must be lowercase letters, digits, '-' or '_', "
                    "starting with a letter or digit"
                )
    if problems:
        for problem in problems:
            print(f"error: {problem}", file=sys.stderr)
        raise SystemExit(1)


def _resolve_links(cfg: dict[str, Any]) -> dict[str, dict[str, str]]:
    """Validate link networks and return {net_name: {listener: vm, connector: vm}}.

    A link network is a direct point-to-point socket between exactly two VMs.
    No bridge or TAP is created; QEMU socket networking is used instead.
    """
    links: dict[str, dict[str, str]] = {}
    for net_name, net_cfg in cfg["networks"].items():
        if not (net_cfg or {}).get("link"):
            continue
        users = [vm_name for vm_name, svc in cfg["services"].items() if net_name in (svc.get("networks") or {})]
        if len(users) != 2:
            print(
                f"error: link network {net_name!r} must connect exactly 2 services, got {len(users)}: {users}",
                file=sys.stderr,
            )
            raise SystemExit(1)
        links[net_name] = {"listener": users[0], "connector": users[1]}
    return links


def _reject_masquerade(cfg: dict[str, Any]) -> None:
    """Refuse `masquerade`: forwarding and NAT are the router image's own configuration, not pontoon's."""
    for vm_name, svc in cfg["services"].items():
        for net_name, net_cfg in (svc.get("networks") or {}).items():
            if net_cfg and "masquerade" in net_cfg:
                print(
                    f"error: {vm_name}: networks.{net_name}.masquerade is not supported; pontoon does not "
                    "configure forwarding or NAT in guests. Enable them in the router's own layer, e.g. a start "
                    "script run through svc.pre that sets net.ipv4.ip_forward=1 and runs "
                    "`iptables -t nat -A POSTROUTING -o ethN -j MASQUERADE`, or pass kernel_args to a "
                    "project-supplied init.sh",
                    file=sys.stderr,
                )
                raise SystemExit(1)


def _validate_captures(cfg: dict[str, Any]) -> None:
    """Normalize each network attachment's `capture` to {"snaplen": int | None}, or drop it when off."""
    for vm_name, svc in cfg["services"].items():
        for net_name, net_cfg in (svc.get("networks") or {}).items():
            if not net_cfg or "capture" not in net_cfg:
                continue
            capture = net_cfg["capture"]
            where = f"{vm_name}: networks.{net_name}.capture"
            if capture is False or capture is None:
                del net_cfg["capture"]
                continue
            if capture is True:
                capture = {}
            if not isinstance(capture, dict) or set(capture) - {"snaplen"}:
                print(f"error: {where} must be true, false or {{snaplen: BYTES}}", file=sys.stderr)
                raise SystemExit(1)
            snaplen = capture.get("snaplen")
            if snaplen is not None and (isinstance(snaplen, bool) or not isinstance(snaplen, int) or snaplen < 1):
                print(f"error: {where}.snaplen must be a positive number of bytes, got {snaplen!r}", file=sys.stderr)
                raise SystemExit(1)
            net_cfg["capture"] = {"snaplen": snaplen}


def _validate_addresses(cfg: dict[str, Any]) -> None:
    seen: dict[tuple[str, str], str] = {}
    for vm_name, svc in cfg["services"].items():
        for net_name, net_cfg in (svc.get("networks") or {}).items():
            addr = (net_cfg or {}).get("ipv4_address")
            if not addr:
                continue
            if (net_name, addr) in seen:
                print(
                    f"error: {vm_name}: networks.{net_name}.ipv4_address {addr} is already {seen[net_name, addr]}'s",
                    file=sys.stderr,
                )
                raise SystemExit(1)
            seen[net_name, addr] = vm_name


def _validate_vsock(cfg: dict[str, Any]) -> None:
    for vm_name, svc in cfg["services"].items():
        if not isinstance(svc.get("vsock", False), bool):
            print(f"error: {vm_name}: vsock must be true or false, got {svc['vsock']!r}", file=sys.stderr)
            raise SystemExit(1)


def resolve_vm(cfg: dict[str, Any], name_or_ip: str) -> str | None:
    """Resolve a VM name or IP address to a VM name.  Returns None if not found."""
    if name_or_ip in cfg["services"]:
        return name_or_ip
    # Search by IP
    for vm_name, svc in cfg["services"].items():
        for net_cfg in (svc.get("networks") or {}).values():
            if (net_cfg or {}).get("ipv4_address") == name_or_ip:
                return vm_name
    return None


def parse_duration(val: str | int | float) -> float:
    """Parse a duration string like '5s', '1m', '1m30s' to seconds."""
    if isinstance(val, (int, float)):
        return float(val)
    import re

    s = str(val).strip().lower()
    m = re.fullmatch(r"(?:(\d+)m)?(?:(\d+)s)?", s)
    if m and (m.group(1) or m.group(2)):
        mins = int(m.group(1) or 0)
        secs = int(m.group(2) or 0)
        return mins * 60 + secs
    # Plain number = seconds
    try:
        return float(s)
    except ValueError as e:
        print(f"error: invalid duration {val!r}", file=sys.stderr)
        raise SystemExit(1) from e


def _validate_healthchecks(cfg: dict[str, Any]) -> None:
    """Normalize healthcheck configs with defaults."""
    for vm_name, svc in cfg["services"].items():
        hc = svc.get("healthcheck")
        if hc is None:
            continue
        if "test" not in hc:
            print(f"error: {vm_name}: healthcheck requires 'test'", file=sys.stderr)
            raise SystemExit(1)
        test = hc["test"]
        if isinstance(test, list):
            test = " ".join(test[1:]) if test and test[0] == "CMD" else " ".join(test)
        hc["test"] = test
        hc["interval"] = parse_duration(hc.get("interval", "10s"))
        hc["timeout"] = parse_duration(hc.get("timeout", "5s"))
        hc["retries"] = int(hc.get("retries", 3))
        hc["start_period"] = parse_duration(hc.get("start_period", "0s"))


def _validate_depends_on(cfg: dict[str, Any]) -> None:
    """Normalize depends_on configs and validate references."""
    for vm_name, svc in cfg["services"].items():
        deps = svc.get("depends_on")
        if deps is None:
            continue
        # Short form: list of names → long form with service_started
        if isinstance(deps, list):
            deps = {d: {"condition": "service_started"} for d in deps}
            svc["depends_on"] = deps
        for dep_name, dep_cfg in deps.items():
            if dep_name not in cfg["services"]:
                print(f"error: {vm_name}: depends_on references unknown service {dep_name!r}", file=sys.stderr)
                raise SystemExit(1)
            condition = dep_cfg.get("condition", "service_started")
            if condition == "service_completed_successfully":
                print(
                    f"error: {vm_name}: condition 'service_completed_successfully' not supported (VMs are long-running)",
                    file=sys.stderr,
                )
                raise SystemExit(1)
            if condition == "service_healthy" and "healthcheck" not in cfg["services"][dep_name]:
                print(
                    f"error: {vm_name}: depends_on {dep_name!r} with condition 'service_healthy' but {dep_name!r} has no healthcheck",
                    file=sys.stderr,
                )
                raise SystemExit(1)
            dep_cfg["condition"] = condition


def _resolve_launch_order(cfg: dict[str, Any]) -> list[list[str]]:
    """Topological sort of services by depends_on. Returns tiers of VM names.

    VMs within a tier can launch in parallel. Tier N+1 depends on tier N.
    Raises SystemExit on circular dependencies.
    """
    services = cfg["services"]
    # Build adjacency: vm → set of VMs it depends on
    deps: dict[str, set[str]] = {}
    for vm_name, svc in services.items():
        deps[vm_name] = set()
        for dep_name in svc.get("depends_on") or {}:
            deps[vm_name].add(dep_name)

    # Detect cycles via DFS (three-color)
    WHITE, GRAY, BLACK = 0, 1, 2
    color: dict[str, int] = {vm: WHITE for vm in services}
    path: list[str] = []

    def dfs(vm: str) -> None:
        color[vm] = GRAY
        path.append(vm)
        for dep in deps[vm]:
            if color[dep] == GRAY:
                cycle_start = path.index(dep)
                cycle = " -> ".join(path[cycle_start:] + [dep])
                print(f"error: circular dependency: {cycle}", file=sys.stderr)
                raise SystemExit(1)
            if color[dep] == WHITE:
                dfs(dep)
        path.pop()
        color[vm] = BLACK

    for vm in services:
        if color[vm] == WHITE:
            dfs(vm)

    # Build tiers: tier 0 = no deps, tier N = all deps in tier < N
    assigned: dict[str, int] = {}

    def tier_of(vm: str) -> int:
        if vm in assigned:
            return assigned[vm]
        if not deps[vm]:
            assigned[vm] = 0
            return 0
        t = max(tier_of(d) for d in deps[vm]) + 1
        assigned[vm] = t
        return t

    for vm in services:
        tier_of(vm)

    max_tier = max(assigned.values()) if assigned else 0
    tiers: list[list[str]] = []
    for t in range(max_tier + 1):
        tier = [vm for vm in services if assigned[vm] == t]
        if tier:
            tiers.append(tier)
    return tiers


def parse_memory(mem_str: str) -> int:
    """Parse memory string like '256m' or '1g' to integer MB."""
    s = str(mem_str).strip().lower()
    if s.endswith("m"):
        return int(s[:-1])
    if s.endswith("g"):
        return int(s[:-1]) * 1024
    return int(s)
