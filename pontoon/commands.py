"""High-level lifecycle commands: up, down, status, logs, etc."""

from __future__ import annotations

import json
import os
import posixpath
import resource
import secrets
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pontoon.color import bold, err, good, hi, warn
from pontoon.compose import parse_memory
from pontoon.layers import build_layers, runtime_memory_mb, started_layers
from pontoon.network import cfg_bridge, check_network, iface_exists, setup_network, teardown_network
from pontoon.paths import ensure_dir
from pontoon.project import (
    check_cids,
    claim_project,
    orphaned_vms,
    other_projects,
)
from pontoon.qemu import (
    EXITED,
    NOT_CREATED,
    audit_log,
    booted_stale,
    close_link_sockets,
    console_sock,
    copy_from_share,
    copy_into_share,
    env_changed,
    launch_vms,
    log_contains,
    open_link_sockets,
    qemu_log,
    read_log_tail,
    remove_share_entry,
    run_dir,
    running_vms,
    share_dir,
    state_dir,
    vm_dir,
    vm_log,
    vm_state_dir,
    vm_status,
)
from pontoon.serial import BOOT_TOKEN, mcp_disconnect, mcp_disconnect_all, wait_healthy, wait_ready
from pontoon.term import ConsoleFilter, printable


def _cleanup_stale_processes(cfg: dict[str, Any]) -> None:
    """Kill console clients left over from this project's previous run; other projects' are left alone."""
    subprocess.run(["pkill", "-f", f"socat.*UNIX-CONNECT.*{run_dir()}/"], capture_output=True)
    subprocess.run(["pkill", "-f", f"pontoon.* -p {cfg['_project']} console "], capture_output=True)


# Some kernels charge each QEMU io_uring against the per-user RLIMIT_MEMLOCK
# that every VM shares.  Observed ~370 KB per VM; 512 KB is the planning number.
MEMLOCK_PER_VM_BYTES = 512 * 1024

# Restarting one VM briefly runs its outgoing and incoming QEMU together, so
# peak demand is one VM above the topology size.
MEMLOCK_OVERLAP_VMS = 1


def memlock_required_bytes(vm_count: int) -> int:
    """Peak locked memory a topology of vm_count VMs is expected to need, including one restart overlap."""
    if vm_count <= 0:
        return 0
    return (vm_count + MEMLOCK_OVERLAP_VMS) * MEMLOCK_PER_VM_BYTES


def memlock_recommended_bytes(vm_count: int) -> int:
    """Limit to suggest for vm_count VMs: the estimate rounded up to a whole MB, plus 1 MB of headroom."""
    mb = 1024 * 1024
    return -(-memlock_required_bytes(vm_count) // mb) * mb + mb


def memlock_sufficient(soft_limit: int, vm_count: int) -> bool:
    """Whether an RLIMIT_MEMLOCK soft limit covers the estimate for vm_count VMs."""
    if soft_limit == resource.RLIM_INFINITY:
        return True
    return soft_limit >= memlock_required_bytes(vm_count)


def memlock_vm_capacity(soft_limit: int) -> int:
    """Largest topology an RLIMIT_MEMLOCK soft limit supports, restart overlap included.

    RLIM_INFINITY is -1 on Linux, so it has to be handled before the division.
    """
    if soft_limit == resource.RLIM_INFINITY:
        return sys.maxsize
    return max(0, soft_limit // MEMLOCK_PER_VM_BYTES - MEMLOCK_OVERLAP_VMS)


# Boot memory. The kernel takes ~22 MB (code + reserved) on a 64 MB VM. The
# initrd cpio is unpacked into the RAM root while the compressed initrd is
# still held, so both coexist at the boot peak; the compressed copy is freed
# afterwards. Observed: 11-13 MB headroom above that peak OOMs, 16 MB+ boots.
KERNEL_FIXED_MB = 22
MIN_HEADROOM_MB = 15
# Ratio of rootfs to compressed initrd, for an initrd whose gzip trailer gives no size.
DECOMPRESS_RATIO = 2.3


@dataclass(frozen=True)
class MemoryEstimate:
    rootfs_mb: float
    boot_free_mb: float
    serving_free_mb: float
    min_memory_mb: int

    @property
    def free_mb(self) -> float:
        return min(self.boot_free_mb, self.serving_free_mb)


def gzip_isize(path: Path) -> int | None:
    """Uncompressed size of a single-member gzip file, from its trailer (modulo 4 GiB)."""
    try:
        with open(path, "rb") as f:
            f.seek(-4, os.SEEK_END)
            return int.from_bytes(f.read(4), "little")
    except OSError:
        return None


def estimate_vm_memory(mem_mb: int, initrd_bytes: int, rootfs_bytes: int | None, runtime_mb: int) -> MemoryEstimate:
    """Memory left in a VM at its boot peak and once its services run.

    The root filesystem is RAM, so the rootfs costs its full size for the VM's
    lifetime, and whatever the started layers declare as `runtime_memory`
    (data they write, shared memory, process heap) comes on top once they run.
    """
    mb = 1024 * 1024
    initrd_mb = initrd_bytes / mb
    rootfs_mb = rootfs_bytes / mb if rootfs_bytes else initrd_mb * DECOMPRESS_RATIO
    boot_used = KERNEL_FIXED_MB + initrd_mb + rootfs_mb
    serving_used = KERNEL_FIXED_MB + rootfs_mb + runtime_mb
    return MemoryEstimate(
        rootfs_mb=rootfs_mb,
        boot_free_mb=mem_mb - boot_used,
        serving_free_mb=mem_mb - serving_used,
        min_memory_mb=int(max(boot_used, serving_used) + MIN_HEADROOM_MB) + 1,
    )


def cmd_doctor(cfg: dict[str, Any]) -> None:
    """Check all prerequisites and report their status."""
    ok = True

    def check(label: str, passed: bool, fix: str = "") -> None:
        nonlocal ok
        status = good("ok") if passed else err("FAIL")
        print(f"  [{status}] {label}", flush=True)
        if not passed:
            ok = False
            if fix:
                print(f"         {warn('→')} {fix}", flush=True)

    def note(label: str, *fixes: str) -> None:
        print(f"  [{warn('warn')}] {label}", flush=True)
        for fix in fixes:
            print(f"         {warn('→')} {fix}", flush=True)

    print(bold("doctor: system"), flush=True)
    check(
        "qemu-system-x86_64 in PATH",
        shutil.which("qemu-system-x86_64") is not None,
        "install qemu",
    )
    check("docker in PATH", shutil.which("docker") is not None, "install docker")
    check(
        "KVM device",
        os.path.exists("/dev/kvm"),
        "enable KVM or run on a KVM-capable host",
    )

    print(bold("doctor: build"), flush=True)
    kernel = cfg.get("defaults", {}).get("kernel", "")
    check("kernel built", bool(kernel) and os.path.exists(kernel), "pontoon build-kernel")

    base_dir = Path(cfg["_base"])
    vms_with_layers = [vm for vm, svc in cfg["services"].items() if svc.get("layers")]
    built = [vm for vm in vms_with_layers if (base_dir / "vm" / "build" / f"initrd-{vm}.gz").exists()]
    check(
        f"initrds built ({len(built)}/{len(vms_with_layers)})",
        len(built) == len(vms_with_layers),
        "pontoon build",
    )

    print(bold("doctor: memory"), flush=True)
    undeclared: list[str] = []
    for vm_name, svc in cfg["services"].items():
        mem_mb = parse_memory(svc.get("memory", "256m"))
        initrd = base_dir / "vm" / "build" / f"initrd-{vm_name}.gz"
        if not initrd.exists():
            continue
        runtime = runtime_memory_mb(cfg, svc)
        est = estimate_vm_memory(mem_mb, initrd.stat().st_size, gzip_isize(initrd), sum(runtime.values()))
        declared = "".join(f" + {mb}m {name}" for name, mb in runtime.items())
        label = (
            f"{vm_name}: {mem_mb}m ram, {est.rootfs_mb:.1f}m rootfs → ~{est.boot_free_mb:.0f}m free at boot, "
            f"~{est.serving_free_mb:.0f}m once serving (kernel + rootfs{declared})"
        )
        check(label, est.free_mb >= MIN_HEADROOM_MB, f"increase memory to at least {est.min_memory_mb}m")
        if any(name not in runtime for name in started_layers(svc)):
            undeclared.append(vm_name)
    if undeclared:
        # The root is RAM, so data a service writes and its shared memory come out of the free figure.
        print(
            f"  note: {', '.join(undeclared)} start layers that declare no runtime_memory; "
            "their free figures leave out data their services write once running",
            flush=True,
        )

    # Whether the io_uring rings are actually charged to RLIMIT_MEMLOCK depends
    # on the kernel version, so a shortfall is a warning rather than a failure.
    print(bold("doctor: memlock"), flush=True)
    soft, hard = resource.getrlimit(resource.RLIMIT_MEMLOCK)
    vm_count = len(cfg["services"])
    required = memlock_required_bytes(vm_count)
    suggested = memlock_recommended_bytes(vm_count)
    mb = 1024 * 1024
    soft_str = "unlimited" if soft == resource.RLIM_INFINITY else f"{soft / mb:.1f}m"
    hard_str = "unlimited" if hard == resource.RLIM_INFINITY else f"{hard / mb:.1f}m"
    label = (
        f"locked memory {soft_str} soft / {hard_str} hard, "
        f"~{required / mb:.1f}m needed for {vm_count} vms plus one restart overlap"
    )
    if memlock_sufficient(soft, vm_count):
        check(label, True)
    else:
        note(
            label,
            "qemu may fail at startup with 'Failed to initialize io_uring: Cannot allocate memory'",
            "a restart of a single vm can hit this too, not just up",
            f"current limit supports at most {memlock_vm_capacity(soft)} vms",
            f"sudo prlimit --pid $$ --memlock={suggested}:{suggested}",
            "or add a memlock entry to /etc/security/limits.conf to make it durable",
        )

    print(bold("doctor: network"), flush=True)
    link_nets = set(cfg.get("_links", {}).keys())
    for net_name in cfg["networks"]:
        if net_name in link_nets:
            check(f"link {net_name}", True)  # no host setup required
            continue
        br = cfg_bridge(cfg, net_name)
        check(f"bridge {br}", iface_exists(br), "sudo pontoon network up")

    msg = good("all ok") if ok else err("issues found")
    print(f"doctor: {msg}", flush=True)
    if not ok:
        raise SystemExit(1)


def cmd_build(cfg: dict[str, Any], vm_names: list[str] | None = None) -> None:
    """Build per-VM initrds from layer definitions."""
    for key, val in cfg.get("build", {}).get("env", {}).items():
        os.environ.setdefault(key, str(val))
    base_dir = Path(cfg["_base"])
    if not vm_names:
        build_layers(cfg, base_dir)
        return
    for vm in _resolve_vm_names(cfg, vm_names):
        build_layers(cfg, base_dir, only=vm)


def kernel_path(cfg: dict[str, Any]) -> Path:
    """Where the project boots its kernel from: defaults.kernel, else vm/build/vmlinuz next to pontoon.yml."""
    kernel = cfg.get("defaults", {}).get("kernel")
    return Path(kernel) if kernel else Path(cfg["_base"]) / "vm" / "build" / "vmlinuz"


def cmd_build_kernel(cfg: dict[str, Any], force: bool = False) -> None:
    """Build the Linux kernel to the path the project boots from, its config beside it as <name>.config."""
    import tempfile

    import pontoon as _pkg

    kernel_ctx = Path(_pkg.__file__).parent / "kernel"
    vmlinuz = kernel_path(cfg)

    if vmlinuz.exists() and not force:
        print(f"build-kernel: using cached kernel {vmlinuz} (use --no-cache to rebuild)", flush=True)
        return

    vmlinuz.parent.mkdir(parents=True, exist_ok=True)
    print("build-kernel: building (a cold build compiles Linux and takes a while)...", flush=True)
    # The old kernel stays in place until the new one is built.
    with tempfile.TemporaryDirectory(dir=vmlinuz.parent, prefix=".build-kernel-") as out_dir:
        subprocess.run(
            [
                "docker",
                "build",
                "-f",
                str(kernel_ctx / "Dockerfile"),
                "--output",
                f"type=local,dest={out_dir}",
                str(kernel_ctx),
            ],
            check=True,
        )
        os.replace(Path(out_dir) / "kernel.config", vmlinuz.with_name(vmlinuz.name + ".config"))
        os.replace(Path(out_dir) / "vmlinuz", vmlinuz)
    print(f"build-kernel: done → {vmlinuz}", flush=True)


def _resolve_vm_names(cfg: dict[str, Any], names: list[str] | None) -> list[str]:
    """Resolve VM names: None/empty means all, otherwise validate each name."""
    if not names:
        return list(cfg["services"].keys())
    for name in names:
        if name not in cfg["services"]:
            print(f"error: unknown VM {name!r}", file=sys.stderr)
            raise SystemExit(1)
    return names


def with_dependencies(cfg: dict[str, Any], vm_names: list[str]) -> list[str]:
    """`vm_names` and everything they depend on, transitively, in pontoon.yml order."""
    wanted: set[str] = set()
    pending = list(vm_names)
    while pending:
        vm = pending.pop()
        if vm not in wanted:
            wanted.add(vm)
            pending.extend(cfg["services"][vm].get("depends_on") or {})
    return [vm for vm in cfg["services"] if vm in wanted]


def _check_links(cfg: dict[str, Any], vms: list[str]) -> dict[str, int]:
    """Refuse to launch one end of a link network while its other end keeps running; returns the VMs left running.

    Each launch opens fresh link sockets, which the running end would never learn.
    """
    running = running_vms([vm for vm in cfg["services"] if vm not in vms])
    for net_name, link in cfg.get("_links", {}).items():
        ends = {link["listener"], link["connector"]}
        if ends & set(vms) and ends & running.keys():
            both = " ".join(sorted(ends))
            print(
                f"error: link network {net_name!r} would be split — "
                f"{', '.join(sorted(ends & running.keys()))} running, {', '.join(sorted(ends & set(vms)))} starting — "
                f"run `pontoon restart {both}` to start both ends together",
                file=sys.stderr,
            )
            raise SystemExit(1)
    return running


def _launch(cfg: dict[str, Any], vms: list[str], verb: str) -> None:
    """Launch `vms` in depends_on tiers, each booted and healthy before the next starts.

    Link networks get their sockets once for the whole launch, so ends in
    different tiers still meet.
    """
    if not vms:
        return
    running = _check_links(cfg, vms)
    orphans = {vm: pid for vm, pid in orphaned_vms(cfg).items() if vm in vms}
    if orphans:
        for vm, pid in sorted(orphans.items()):
            print(f"error: a QEMU for {vm} (pid={pid}) runs without its pidfile in {run_dir()}", file=sys.stderr)
        print("  its runtime directory was removed under it; `pontoon down` stops it", file=sys.stderr)
        raise SystemExit(1)
    check_cids(cfg, vms, set(running.values()))

    claim_project(cfg)
    cfg["_link_socks"] = open_link_sockets(cfg, vms)
    try:
        tiers = cfg.get("_launch_order", [list(cfg["services"].keys())])
        for tier in tiers:
            tier_vms = [vm for vm in tier if vm in vms]
            if not tier_vms:
                continue
            print(bold(f"{verb}: launching tier ({', '.join(tier_vms)})..."), flush=True)
            try:
                launch_vms(cfg, tier_vms)
                print(bold(f"{verb}: waiting for {len(tier_vms)} VMs to boot..."), flush=True)
                wait_ready(tier_vms, timeout=120)
                wait_healthy(cfg, tier_vms)
            except RuntimeError as e:
                print(f"error: {e}", file=sys.stderr)
                raise SystemExit(1) from e
    finally:
        # A listener's QEMU keeps the copy it inherited.
        close_link_sockets(cfg.pop("_link_socks"))


def _stop(running: dict[str, int], verb: str) -> None:
    for vm in running:
        mcp_disconnect(vm)
    if running:
        print(f"{verb}: stopping {len(running)} VMs...", flush=True)
        _kill_parallel(running)


def cmd_restart(cfg: dict[str, Any], vm_names: list[str] | None = None) -> None:
    targets = _resolve_vm_names(cfg, vm_names)
    _check_links(cfg, targets)
    _stop(running_vms(targets), "restart")
    _launch(cfg, targets, "restart")
    print(good(f"restart: {len(targets)} VMs ready"), flush=True)


def cmd_stop(cfg: dict[str, Any], vm_names: list[str] | None = None) -> None:
    targets = _resolve_vm_names(cfg, vm_names)
    running = running_vms(targets)
    if not running:
        print("stop: no VMs to stop", flush=True)
        return
    _stop(running, "stop")
    print(f"stop: {len(running)} VMs stopped", flush=True)


def cmd_start(cfg: dict[str, Any], vm_names: list[str] | None = None) -> None:
    targets = _resolve_vm_names(cfg, vm_names)

    check_network(cfg)

    running = running_vms(targets)
    to_start = [vm for vm in targets if vm not in running]
    if not to_start:
        print("start: all specified VMs already running", flush=True)
        return
    if running:
        print(f"start: {len(running)} already running, starting {len(to_start)}...", flush=True)

    _launch(cfg, to_start, "start")
    print(good(f"start: {len(to_start)} VMs ready"), flush=True)


def cmd_kill(cfg: dict[str, Any], vm_names: list[str] | None = None, sig: str = "KILL") -> None:
    targets = _resolve_vm_names(cfg, vm_names)

    sig_num = getattr(signal, f"SIG{sig.upper()}", None)
    if sig_num is None:
        print(f"error: unknown signal {sig!r}", file=sys.stderr)
        raise SystemExit(1)

    for vm, pid in running_vms(targets).items():
        mcp_disconnect(vm)
        print(f"kill: {vm} (pid={pid}) SIG{sig.upper()}", flush=True)
        try:
            os.kill(pid, sig_num)
        except (ProcessLookupError, OSError):
            pass


def cmd_top(cfg: dict[str, Any], vm_names: list[str] | None = None) -> None:
    from pontoon.serial import serial_send_recv

    targets = _resolve_vm_names(cfg, vm_names)
    running = running_vms(targets)

    for vm in targets:
        if vm not in running:
            print(f"{bold(vm)}: not running\n", flush=True)
            continue
        print(bold(vm), flush=True)
        try:
            output = serial_send_recv(vm, "ps -o pid,user,vsz,comm,args", timeout_s=5, user="root")
            print(printable(output), flush=True)
        except Exception as e:
            print(f"  error: {e}", flush=True)
        print(flush=True)


def cmd_check(cfg: dict[str, Any], vm_names: list[str] | None = None) -> None:
    from pontoon.serial import serial_send_recv

    targets = _resolve_vm_names(cfg, vm_names)
    running = running_vms(targets)
    ok_count = 0

    for vm in targets:
        if vm not in running:
            print(f"  {err(f'[{vm}]')} not running", flush=True)
            continue
        try:
            result = serial_send_recv(vm, "echo ok", timeout_s=5, user="root")
            if "ok" in result:
                print(f"  {good(f'[{vm}]')} ok", flush=True)
                ok_count += 1
            else:
                print(f"  {warn(f'[{vm}]')} unexpected: {result!r}", flush=True)
        except Exception as e:
            print(f"  {err(f'[{vm}]')} {e}", flush=True)

    print(f"check: {ok_count}/{len(targets)} responding", flush=True)


def cmd_config(cfg: dict[str, Any]) -> None:
    out = {"name": cfg.get("name"), **{k: v for k, v in cfg.items() if not k.startswith("_") and k != "name"}}
    print(json.dumps(out, indent=2), flush=True)


def cmd_version() -> None:
    from pontoon import __version__

    print(f"pontoon {__version__}", flush=True)


def cmd_setup_net(cfg: dict[str, Any]) -> None:
    """One-time host network setup (requires root). Creates bridges and TAPs."""
    setup_network(cfg)
    print("setup-net: bridges and TAPs ready", flush=True)


def cmd_teardown_net(cfg: dict[str, Any]) -> None:
    """Tear down host bridges and TAPs (requires root)."""
    teardown_network(cfg)
    print("teardown-net: done", flush=True)


def cmd_up(cfg: dict[str, Any], vm_names: list[str] | None = None) -> None:
    targets = with_dependencies(cfg, _resolve_vm_names(cfg, vm_names))
    kernel = cfg.get("defaults", {}).get("kernel", "")
    if not kernel or not os.path.exists(kernel):
        print(
            f"error: kernel not found at {kernel!r} — run `pontoon build-kernel` first",
            file=sys.stderr,
        )
        raise SystemExit(1)

    base_dir = Path(cfg["_base"])
    missing = [
        vm
        for vm, svc in cfg["services"].items()
        if vm in targets and svc.get("layers") and not (base_dir / "vm" / "build" / f"initrd-{vm}.gz").exists()
    ]
    if missing:
        print(
            f"error: initrds not built for: {', '.join(missing)} — run `pontoon build` first",
            file=sys.stderr,
        )
        raise SystemExit(1)

    check_network(cfg)

    running = running_vms(targets)

    stale = {vm: pid for vm, pid in running.items() if booted_stale(vm, cfg)}
    if stale:
        names = ", ".join(sorted(stale))
        print(f"up: recreating {len(stale)} VMs (initrd changed): {names}", flush=True)
        for vm in stale:
            running.pop(vm)
        _stop(stale, "up")

    # Unlike a rebuilt initrd, a changed environment does not recreate a
    # running VM: it may hold state nobody asked to lose. Say how to apply it.
    changed = sorted(vm for vm in running if env_changed(vm, cfg))
    if changed:
        names = " ".join(changed)
        print(
            warn(f"up: environment changed since launch for {names}; `pontoon restart {names}` applies it"), flush=True
        )

    unbooted = sorted(vm for vm in running if not log_contains(vm_log(vm), BOOT_TOKEN.encode()))
    if unbooted:
        names = " ".join(unbooted)
        print(warn(f"up: {names} running but never finished booting; `pontoon restart {names}` retries"), flush=True)

    to_start = [vm for vm in targets if vm not in running]

    if not to_start:
        print("up: all VMs up to date", flush=True)
        return

    if running:
        print(f"up: {len(running)} already running, starting {len(to_start)} new...", flush=True)
    elif len(targets) == len(cfg["services"]):
        # Nothing runs, so whatever the runtime directory holds is left over.
        _cleanup_stale_processes(cfg)
        shutil.rmtree(run_dir(), ignore_errors=True)

    _launch(cfg, to_start, "up")
    print(good("up: all VMs ready"), flush=True)


def _process_running(pid: int) -> bool:
    """Whether `pid` is a process that has not exited; a zombie awaiting its parent has."""
    try:
        with open(f"/proc/{pid}/stat", "rb") as f:
            stat = f.read()
    except OSError:
        return False
    state = stat[stat.rfind(b")") + 2 : stat.rfind(b")") + 3]
    return state not in (b"Z", b"X", b"")


def _kill_parallel(pids: dict[str, int], timeout: float = 3.0) -> None:
    """SIGTERM all PIDs, wait for them to exit, SIGKILL stragglers."""
    for pid in pids.values():
        try:
            os.kill(pid, signal.SIGTERM)
        except (ProcessLookupError, OSError):
            pass

    deadline = time.monotonic() + timeout
    alive = dict(pids)
    while alive and time.monotonic() < deadline:
        alive = {vm: pid for vm, pid in alive.items() if _process_running(pid)}
        if alive:
            time.sleep(0.1)

    for pid in alive.values():
        try:
            os.kill(pid, signal.SIGKILL)
        except (ProcessLookupError, OSError):
            pass
    deadline = time.monotonic() + timeout
    while alive and time.monotonic() < deadline:
        alive = {vm: pid for vm, pid in alive.items() if _process_running(pid)}
        if alive:
            time.sleep(0.05)


def cmd_down(cfg: dict[str, Any], purge: bool = False, vm_names: list[str] | None = None) -> None:
    if vm_names:
        _down_vms(cfg, _resolve_vm_names(cfg, vm_names), purge)
        return
    mcp_disconnect_all()

    to_kill = {
        **{f"orphan {vm}": pid for vm, pid in orphaned_vms(cfg).items()},
        **running_vms(list(cfg["services"])),
    }
    if to_kill:
        print(f"down: stopping {len(to_kill)} VMs...", flush=True)
        _kill_parallel(to_kill)

    shutil.rmtree(run_dir(), ignore_errors=True)

    print("down: all VMs stopped", flush=True)
    if purge:
        shutil.rmtree(state_dir(), ignore_errors=True)
        print(f"down: removed logs and captures in {state_dir()}", flush=True)
    elif os.path.isdir(state_dir()):
        print(f"down: logs and captures kept in {state_dir()} (`pontoon down --purge` removes them)", flush=True)


def _down_vms(cfg: dict[str, Any], vms: list[str], purge: bool) -> None:
    """Stop and remove only `vms`; links and runtime files the rest of the project shares are left in place."""
    to_kill = {
        **{f"orphan {vm}": pid for vm, pid in orphaned_vms(cfg).items() if vm in vms},
        **running_vms(vms),
    }
    _stop(to_kill, "down")
    for vm in vms:
        shutil.rmtree(vm_dir(vm), ignore_errors=True)
        if purge:
            shutil.rmtree(vm_state_dir(vm), ignore_errors=True)
    print(f"down: {', '.join(vms)} stopped and removed", flush=True)


def cmd_rm(cfg: dict[str, Any], vm_names: list[str] | None = None, stop: bool = False) -> None:
    """Remove stopped VMs' runtime directories; logs and captures are kept."""
    targets = _resolve_vm_names(cfg, vm_names)
    running = running_vms(targets)
    if running and stop:
        _stop(running, "rm")
    elif running and vm_names:
        names = " ".join(running)
        print(f"error: {names} running; `pontoon rm -s {names}` stops them first", file=sys.stderr)
        raise SystemExit(1)
    removed = [vm for vm in targets if vm_status(vm) == EXITED]
    if not removed:
        print("rm: no stopped VMs to remove", flush=True)
        return
    for vm in removed:
        shutil.rmtree(vm_dir(vm), ignore_errors=True)
    print(f"rm: removed {', '.join(removed)}", flush=True)


def _cp_endpoint(cfg: dict[str, Any], arg: str) -> tuple[str | None, str]:
    """Split `SERVICE:PATH` into its service and path; a host path has no service."""
    service, sep, path = arg.partition(":")
    if not sep or not service or "/" in service:
        return None, arg
    if service not in cfg["services"]:
        print(f"error: unknown VM {service!r}", file=sys.stderr)
        raise SystemExit(1)
    return service, path


def cmd_cp(cfg: dict[str, Any], src: str, dest: str) -> None:
    """Copy one file between the host and a VM through the VM's 9p share."""
    from pontoon.serial import serial_exec

    src_vm, src_path = _cp_endpoint(cfg, src)
    dest_vm, dest_path = _cp_endpoint(cfg, dest)
    if (src_vm is None) == (dest_vm is None):
        print("error: exactly one of SRC and DEST must be SERVICE:PATH", file=sys.stderr)
        raise SystemExit(1)
    vm = src_vm or dest_vm
    if not running_vms([vm]):
        print(f"error: {vm} is not running", file=sys.stderr)
        raise SystemExit(1)

    name = f".pontoon-cp-{secrets.token_hex(8)}"
    staged = os.path.join(share_dir(vm), name)
    try:
        if dest_vm:
            mode = copy_into_share(os.path.realpath(src_path), staged)
            target = shlex.quote(dest_path)
            basename = shlex.quote(os.path.basename(os.path.realpath(src_path)))
            command = (
                f'd={target}; if [ -d "$d" ]; then d="$d"/{basename}; fi; '
                f'cp /mnt/share/{name} "$d" && chmod {mode:o} "$d"'
            )
        else:
            command = f"cp {shlex.quote(src_path)} /mnt/share/{name}"
        output, status = serial_exec(vm, command, user="root")
        if status:
            print(f"error: cp in {vm} exited {status}: {printable(output.strip())}", file=sys.stderr)
            raise SystemExit(1)
        if src_vm:
            if os.path.isdir(dest_path):
                dest_path = os.path.join(dest_path, posixpath.basename(src_path.rstrip("/")))
            copy_from_share(staged, dest_path)
    except (OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        raise SystemExit(1) from e
    finally:
        remove_share_entry(staged)


def _exit_reason(vm: str, lines: int = 3) -> list[str]:
    """The last lines QEMU, or failing that the guest console, wrote before the VM exited."""
    for path in (qemu_log(vm), vm_log(vm)):
        try:
            tail = read_log_tail(path, lines).strip()
        except OSError:
            continue
        if tail:
            return [f"{os.path.basename(path)}: {printable(line)}" for line in tail.splitlines()]
    return []


def cmd_status(cfg: dict[str, Any], vm_names: list[str] | None = None) -> None:
    vms = _resolve_vm_names(cfg, vm_names)
    statuses = {vm: vm_status(vm) for vm in vms}
    running = running_vms(vms)
    orphans = {vm: pid for vm, pid in orphaned_vms(cfg).items() if vm in vms}

    link_nets = set(cfg.get("_links", {}).keys())
    others = other_projects(cfg)
    created = any(status != NOT_CREATED for status in statuses.values()) or orphans
    if not created and not any(iface_exists(cfg_bridge(cfg, n)) for n in cfg["networks"] if n not in link_nets):
        print(f"status: project {cfg['_project']} is down", flush=True)
        _print_other_projects(others)
        return

    print(f"status: project {cfg['_project']} ({run_dir()})\n", flush=True)
    print("  networks:", flush=True)
    for net_name in cfg["networks"]:
        if net_name in link_nets:
            print(f"    {good(f'[{net_name}]')} link (socket)", flush=True)
            continue
        br = cfg_bridge(cfg, net_name)
        up = iface_exists(br)
        print(
            f"    {good(f'[{net_name}]') if up else warn(f'[{net_name}]')} {'up' if up else 'missing'} bridge={br}",
            flush=True,
        )

    print("\n  vms:", flush=True)
    for vm_name in vms:
        label = f"[{vm_name}]"
        if vm_name in running:
            pid = running[vm_name]
            sock_ok = os.path.exists(console_sock(vm_name))
            line = f"    {good(label)} running pid={pid} console={'ok' if sock_ok else 'missing'}"
            if not log_contains(vm_log(vm_name), BOOT_TOKEN.encode()):
                line += " (not booted: no boot token on its console yet)"
            print(line, flush=True)
        elif vm_name in orphans:
            print(
                f"    {warn(label)} orphaned pid={orphans[vm_name]} "
                f"(no pidfile in {run_dir()}; `pontoon down` stops it)",
                flush=True,
            )
        elif statuses[vm_name] == EXITED:
            print(f"    {err(label)} exited", flush=True)
            for line in _exit_reason(vm_name):
                print(f"        {line}", flush=True)
        else:
            print(f"    {err(label)} not created", flush=True)

    _print_other_projects(others)


def _print_other_projects(others: list[tuple[str, str, int]]) -> None:
    if not others:
        return
    print("\n  other projects on this host (not managed by this invocation):", flush=True)
    for name, owner, live in others:
        print(f"    {hi(f'[{name}]')} {live} VMs running ({owner})", flush=True)


def cmd_logs(cfg: dict[str, Any], vm_names: list[str] | None = None, lines: int = 50) -> None:
    vms = _resolve_vm_names(cfg, vm_names)
    if len(vm_names or []) == 1:
        vm_name = vms[0]
        log_path = vm_log(vm_name)
        if not os.path.exists(log_path):
            print(f"no log found for {vm_name} at {log_path}", file=sys.stderr)
            return
        print(printable(read_log_tail(log_path, lines)), end="")
    else:
        targets = {vm: vm_log(vm) for vm in vms}
        audit = audit_log()
        if not vm_names and os.path.exists(audit):
            targets["mcp"] = audit

        if not any(os.path.exists(p) for p in targets.values()):
            print("no logs found — are VMs running?", file=sys.stderr)
            raise SystemExit(1)

        width = max(len(label) for label in targets)

        def tail(label: str, path: str) -> None:
            padded = label.ljust(width)
            prefix = warn(f"[{padded}]") if label == "mcp" else hi(f"[{padded}]")
            while not os.path.exists(path):
                time.sleep(0.2)
            with open(path, errors="replace") as f:
                # Seek to show only last `lines` lines
                f.seek(0, 2)
                size = f.tell()
                # Read tail by scanning backwards
                chunk = min(size, lines * 120)
                f.seek(max(0, size - chunk))
                initial = f.read().splitlines()[-lines:]
                for line in initial:
                    print(f"{prefix} {printable(line)}", flush=True)
                while True:
                    line = f.readline()
                    if line:
                        print(f"{prefix} {printable(line)}", end="", flush=True)
                    else:
                        time.sleep(0.1)

        threads = [threading.Thread(target=tail, args=(label, path), daemon=True) for label, path in targets.items()]
        for t in threads:
            t.start()
        try:
            for t in threads:
                t.join()
        except KeyboardInterrupt:
            pass


def cmd_tcpdump(cfg: dict[str, Any], network: str, filters: list[str]) -> None:
    if network not in cfg["networks"] or network in cfg.get("_links", {}):
        print(f"error: no bridged network {network!r} in this project", file=sys.stderr)
        raise SystemExit(1)
    br = cfg_bridge(cfg, network)
    if not iface_exists(br):
        print(f"error: bridge {br} not found", file=sys.stderr)
        raise SystemExit(1)
    cmd = ["sudo", "tcpdump", "-i", br, "-n"] + (filters or [])
    os.execvp("sudo", cmd)


def cmd_watch(cfg: dict[str, Any]) -> None:
    if subprocess.run(["which", "tmux"], capture_output=True).returncode != 0:
        print("error: tmux not installed", file=sys.stderr)
        raise SystemExit(1)

    session = f"pontoon-{cfg['_project']}"

    if subprocess.run(["tmux", "has-session", "-t", session], capture_output=True).returncode == 0:
        print("watch: attaching to existing dashboard (Ctrl-B d to detach)...", flush=True)
        subprocess.run(["tmux", "attach-session", "-t", session])
        return

    print("watch: creating new dashboard (Ctrl-B d to detach)...", flush=True)
    _cleanup_stale_processes(cfg)

    vms = list(cfg["services"].keys())
    networks = [n for n in cfg["networks"] if n not in cfg.get("_links", {})]

    script_path = os.path.realpath(sys.argv[0])

    def interactive_cmd(vm: str) -> str:
        return (
            f"while true; do echo {shlex.quote(f'Connecting to {vm}...')}; "
            f"{shlex.join([sys.executable, script_path, '-f', cfg['_path'], '-p', cfg['_project'], 'console', vm])}; "
            f"echo 'Disconnected. Reconnecting in 1s...'; sleep 1; done"
        )

    subprocess.run(
        [
            "tmux",
            "new-session",
            "-d",
            "-s",
            session,
            "-x",
            "240",
            "-y",
            "50",
            "bash",
            "-c",
            interactive_cmd(vms[0]),
        ]
    )
    subprocess.run(["tmux", "rename-window", "-t", f"{session}:0", vms[0]])

    for vm in vms[1:]:
        subprocess.run(
            [
                "tmux",
                "split-window",
                "-t",
                f"{session}:0",
                "-h",
                "bash",
                "-c",
                interactive_cmd(vm),
            ]
        )

    subprocess.run(["tmux", "select-layout", "-t", f"{session}:0", "even-horizontal"])

    for net in networks:
        subprocess.run(
            [
                "tmux",
                "split-window",
                "-t",
                f"{session}:0",
                "-h" if net != networks[0] else "-v",
                "tcpdump",
                "-i",
                cfg_bridge(cfg, net),
                "-n",
                "-l",
            ]
        )

    audit = audit_log()
    ensure_dir(state_dir())
    if not os.path.exists(audit):
        with open(audit, "w") as f:
            f.write("--- MCP Audit Log ---\n")
    subprocess.run(
        [
            "tmux",
            "split-window",
            "-t",
            f"{session}:0",
            "-v",
            "tail",
            "-f",
            audit,
        ]
    )

    subprocess.run(["tmux", "select-layout", "-t", f"{session}:0", "tiled"])
    subprocess.run(["tmux", "select-pane", "-t", f"{session}:0.0"])
    subprocess.run(["tmux", "attach-session", "-t", session])


def cmd_console(vm_name: str) -> None:
    """Interactive console client."""
    import select
    import termios
    import tty

    sock_path = console_sock(vm_name)
    if not os.path.exists(sock_path):
        print(f"console: socket not found for {vm_name}", file=sys.stderr)
        raise SystemExit(1)

    import socket as _socket

    s = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
    try:
        s.settimeout(5.0)
        s.connect(sock_path)
        s.settimeout(None)
    except Exception as e:
        print(f"console: failed to connect: {e}", file=sys.stderr)
        raise SystemExit(1) from e

    print(f"Connected to {vm_name}. Ctrl-] to exit.", flush=True)
    guest_output = ConsoleFilter()
    fd = sys.stdin.fileno()
    old_tty = termios.tcgetattr(fd)
    try:
        tty.setraw(fd)
        s.sendall(b"\n")
        while True:
            r, _, _ = select.select([s, fd], [], [])
            if s in r:
                try:
                    data = s.recv(4096)
                    if not data:
                        break
                    os.write(sys.stdout.fileno(), guest_output.feed(data))
                except OSError:
                    break
            if fd in r:
                try:
                    data = os.read(fd, 1024)
                    if not data or b"\x1d" in data:
                        break
                    s.sendall(data)
                except OSError:
                    break
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old_tty)
        s.close()
        print("\nconsole: disconnected")
