"""High-level lifecycle commands: up, down, status, logs, etc."""

from __future__ import annotations

import json
import os
import resource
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
from pontoon.compose import parse_memory, resolve_vm
from pontoon.layers import build_layers, runtime_memory_mb
from pontoon.network import cfg_bridge, cfg_tap, check_network, iface_exists, setup_network, teardown_network
from pontoon.project import check_cids, other_projects
from pontoon.qemu import (
    LEGACY_DIR,
    capture_file,
    captured_networks,
    console_sock,
    env_digest,
    launch_vm,
    launch_vms,
    load_state,
    log_contains,
    pid_alive,
    read_log_tail,
    run_dir,
    save_state,
    vm_log,
)
from pontoon.serial import BOOT_TOKEN, mcp_disconnect, mcp_disconnect_all, wait_healthy, wait_ready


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
        if not runtime:
            undeclared.append(vm_name)
    if undeclared:
        # The root is RAM, so data a service writes and its shared memory come out of the free figure.
        print(
            f"  note: no started layer declares runtime_memory for {', '.join(undeclared)}; "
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


def cmd_build(cfg: dict[str, Any], vm: str | None = None) -> None:
    """Build per-VM initrds from layer definitions."""
    for key, val in cfg.get("build", {}).get("env", {}).items():
        os.environ.setdefault(key, str(val))
    if vm and vm not in cfg["services"]:
        print(f"error: unknown VM {vm!r}", file=sys.stderr)
        raise SystemExit(1)
    base_dir = Path(cfg["_base"])
    build_layers(cfg, base_dir, only=vm)


def cmd_build_kernel(cfg: dict[str, Any], force: bool = False) -> None:
    """Build the Linux kernel image into vm/build/vmlinuz next to pontoon.yml."""
    import pontoon as _pkg

    pkg_root = Path(_pkg.__file__).parent
    kernel_ctx = pkg_root / "kernel"

    out_dir = Path(cfg["_base"]) / "vm" / "build"
    vmlinuz = out_dir / "vmlinuz"

    if vmlinuz.exists() and not force:
        print("build-kernel: using cached kernel (use --force to rebuild)", flush=True)
        return
    if vmlinuz.exists():
        vmlinuz.unlink()

    out_dir.mkdir(parents=True, exist_ok=True)
    print("build-kernel: building (this takes ~5 minutes)...", flush=True)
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


def _initrd_mtime(cfg: dict[str, Any], vm: str) -> float | None:
    initrd = Path(cfg["_base"]) / "vm" / "build" / f"initrd-{vm}.gz"
    return initrd.stat().st_mtime if initrd.exists() else None


def _with_launches(
    state: dict[str, Any], cfg: dict[str, Any], pids: dict[str, int], launched: list[str]
) -> dict[str, Any]:
    """The state after launching `launched`: the new pids, the initrd and environment each booted, every other key kept.

    `up` compares a running VM's initrd against the one recorded here to find
    VMs to recreate, so a launch that drops the record makes `up` recreate VMs
    whose initrd never changed.
    """
    mtimes = dict(state.get("build_mtimes", {}))
    digests = dict(state.get("env_digests", {}))
    for vm in launched:
        for record, value in ((mtimes, _initrd_mtime(cfg, vm)), (digests, env_digest(cfg["services"][vm]))):
            if value is None:
                record.pop(vm, None)
            else:
                record[vm] = value
    return {**state, "pids": pids, "build_mtimes": mtimes, "env_digests": digests}


def cmd_restart(cfg: dict[str, Any], vm_names: list[str] | None = None) -> None:
    targets = _resolve_vm_names(cfg, vm_names)

    state = load_state()
    pids = state.get("pids", {})

    # Stop
    to_kill: dict[str, int] = {}
    for vm in targets:
        mcp_disconnect(vm)
        pid = pids.get(vm)
        if pid and pid_alive(pid):
            to_kill[vm] = pid

    if to_kill:
        print(f"restart: stopping {len(to_kill)} VMs...", flush=True)
        _kill_parallel(to_kill)

    for vm in targets:
        log = vm_log(vm)
        if os.path.exists(log):
            open(log, "w").close()

    check_cids(cfg, targets, set(pids.values()))

    # Launch
    new_pids: dict[str, int] = {}
    for vm in targets:
        pid = launch_vm(vm, cfg["services"][vm], cfg)
        new_pids[vm] = pid
        pids[vm] = pid
        print(f"  [{vm}] launched (pid={pid})", flush=True)
    save_state(_with_launches(state, cfg, pids, list(new_pids)))

    print(bold(f"restart: waiting for {len(new_pids)} VMs to boot..."), flush=True)
    try:
        wait_ready(list(new_pids.keys()), timeout=120, pids=new_pids)
    except RuntimeError as e:
        print(f"error: {e}", file=sys.stderr)
        raise SystemExit(1) from e

    print(good(f"restart: {len(new_pids)} VMs ready"), flush=True)


def cmd_stop(cfg: dict[str, Any], vm_names: list[str] | None = None) -> None:
    targets = _resolve_vm_names(cfg, vm_names)

    state = load_state()
    pids = state.get("pids", {})

    to_kill: dict[str, int] = {}
    for vm in targets:
        mcp_disconnect(vm)
        pid = pids.get(vm)
        if pid and pid_alive(pid):
            to_kill[vm] = pid
        pids.pop(vm, None)

    if to_kill:
        print(f"stop: stopping {len(to_kill)} VMs...", flush=True)
        _kill_parallel(to_kill)
    else:
        print("stop: no VMs to stop", flush=True)

    save_state({**state, "pids": pids})
    print(f"stop: {len(to_kill)} VMs stopped", flush=True)


def cmd_start(cfg: dict[str, Any], vm_names: list[str] | None = None) -> None:
    targets = _resolve_vm_names(cfg, vm_names)

    check_network(cfg)

    state = load_state()
    pids = state.get("pids", {})

    to_start = [vm for vm in targets if not (pids.get(vm) and pid_alive(pids[vm]))]
    already = len(targets) - len(to_start)

    if not to_start:
        print("start: all specified VMs already running", flush=True)
        return

    if already:
        print(f"start: {already} already running, starting {len(to_start)}...", flush=True)

    check_cids(cfg, to_start, set(pids.values()))

    new_pids: dict[str, int] = {}
    for vm in to_start:
        log = vm_log(vm)
        if os.path.exists(log):
            open(log, "w").close()
        pid = launch_vm(vm, cfg["services"][vm], cfg)
        new_pids[vm] = pid
        pids[vm] = pid
        print(f"  [{vm}] launched (pid={pid})", flush=True)
    save_state(_with_launches(state, cfg, pids, list(new_pids)))

    print(bold(f"start: waiting for {len(new_pids)} VMs to boot..."), flush=True)
    try:
        wait_ready(list(new_pids.keys()), timeout=120, pids=new_pids)
    except RuntimeError as e:
        print(f"error: {e}", file=sys.stderr)
        raise SystemExit(1) from e

    print(good(f"start: {len(new_pids)} VMs ready"), flush=True)


def cmd_kill(cfg: dict[str, Any], vm_names: list[str] | None = None, sig: str = "KILL") -> None:
    targets = _resolve_vm_names(cfg, vm_names)

    sig_num = getattr(signal, f"SIG{sig.upper()}", None)
    if sig_num is None:
        print(f"error: unknown signal {sig!r}", file=sys.stderr)
        raise SystemExit(1)

    state = load_state()
    pids = state.get("pids", {})

    for vm in targets:
        mcp_disconnect(vm)
        pid = pids.get(vm)
        if pid and pid_alive(pid):
            print(f"kill: {vm} (pid={pid}) SIG{sig.upper()}", flush=True)
            try:
                os.kill(pid, sig_num)
            except (ProcessLookupError, OSError):
                pass
        pids.pop(vm, None)

    save_state({**state, "pids": pids})


def cmd_top(cfg: dict[str, Any], vm_names: list[str] | None = None) -> None:
    from pontoon.serial import serial_send_recv

    targets = _resolve_vm_names(cfg, vm_names)

    state = load_state()
    pids = state.get("pids", {})

    for vm in targets:
        pid = pids.get(vm)
        if not (pid and pid_alive(pid)):
            print(f"{bold(vm)}: not running\n", flush=True)
            continue
        print(bold(vm), flush=True)
        try:
            output = serial_send_recv(vm, "ps -o pid,user,vsz,comm,args", timeout_s=5, user="root")
            print(output, flush=True)
        except Exception as e:
            print(f"  error: {e}", flush=True)
        print(flush=True)


def cmd_check(cfg: dict[str, Any], vm_names: list[str] | None = None) -> None:
    from pontoon.serial import serial_send_recv

    targets = _resolve_vm_names(cfg, vm_names)
    state = load_state()
    pids = state.get("pids", {})
    ok_count = 0

    for vm in targets:
        pid = pids.get(vm)
        if not (pid and pid_alive(pid)):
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
    if cfg.get("_legacy"):
        live = [vm for vm, pid in load_state().get("pids", {}).items() if pid_alive(pid)]
        if live:
            print(f"teardown-net: {len(live)} VMs still running in {LEGACY_DIR}; it is kept", flush=True)
        else:
            shutil.rmtree(LEGACY_DIR, ignore_errors=True)
            print(
                f"teardown-net: removed pre-scoping state {LEGACY_DIR}; "
                "the next `network up` creates project-scoped names",
                flush=True,
            )
    print("teardown-net: done", flush=True)


def cmd_up(cfg: dict[str, Any]) -> None:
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
        if svc.get("layers") and not (base_dir / "vm" / "build" / f"initrd-{vm}.gz").exists()
    ]
    if missing:
        print(
            f"error: initrds not built for: {', '.join(missing)} — run `pontoon build` first",
            file=sys.stderr,
        )
        raise SystemExit(1)

    check_network(cfg)

    state = load_state()
    alive = {vm: pid for vm, pid in state.get("pids", {}).items() if pid_alive(pid)}

    # Distinguish truly running (booted) from zombie (QEMU alive, guest dead)
    running: dict[str, int] = {}
    zombie: dict[str, int] = {}
    for vm, pid in alive.items():
        if log_contains(vm_log(vm), BOOT_TOKEN.encode()):
            running[vm] = pid
        else:
            zombie[vm] = pid

    if zombie:
        names = ", ".join(sorted(zombie))
        print(f"up: killing {len(zombie)} zombie VMs (QEMU alive, guest dead): {names}", flush=True)
        _kill_parallel(zombie)
        for vm in zombie:
            log_path = vm_log(vm)
            if os.path.exists(log_path):
                open(log_path, "w").close()

    # Detect stale VMs whose initrd changed since launch
    build_mtimes = state.get("build_mtimes", {})
    stale: dict[str, int] = {}
    for vm, pid in running.items():
        initrd = base_dir / "vm" / "build" / f"initrd-{vm}.gz"
        if not initrd.exists():
            continue
        current_mtime = initrd.stat().st_mtime
        if build_mtimes.get(vm) != current_mtime:
            stale[vm] = pid

    if stale:
        names = ", ".join(sorted(stale))
        print(f"up: recreating {len(stale)} VMs (initrd changed): {names}", flush=True)
        for vm in stale:
            mcp_disconnect(vm)
            running.pop(vm)
        _kill_parallel(stale)
        for vm in stale:
            log_path = vm_log(vm)
            if os.path.exists(log_path):
                open(log_path, "w").close()

    # Unlike a rebuilt initrd, a changed environment does not recreate a
    # running VM: it may hold state nobody asked to lose. Say how to apply it.
    env_digests = state.get("env_digests", {})
    env_changed = sorted(
        vm for vm in running if vm in cfg["services"] and env_digests.get(vm) != env_digest(cfg["services"][vm])
    )
    if env_changed:
        names = " ".join(env_changed)
        print(
            warn(f"up: environment changed since launch for {names}; `pontoon restart {names}` applies it"), flush=True
        )

    to_start = [vm for vm in cfg["services"] if vm not in running]

    if not to_start:
        print("up: all VMs up to date", flush=True)
        return

    check_cids(cfg, to_start, set(alive.values()))

    if running:
        # A link network with one end running and one end not cannot be fixed
        # by starting the new VM — the port allocation is already gone.
        for net_name, link in cfg.get("_links", {}).items():
            listener, connector = link["listener"], link["connector"]
            half_running = {listener, connector} & running.keys()
            half_new = {listener, connector} & set(to_start)
            if half_running and half_new:
                print(
                    f"error: link network {net_name!r} is split — "
                    f"{', '.join(sorted(half_running))} running, "
                    f"{', '.join(sorted(half_new))} not — "
                    f"run pontoon down && pontoon up to restart both",
                    file=sys.stderr,
                )
                raise SystemExit(1)
        print(f"up: {len(running)} already running, starting {len(to_start)} new...", flush=True)
    else:
        _cleanup_stale_processes(cfg)
        shutil.rmtree(run_dir(), ignore_errors=True)

    os.makedirs(run_dir(), exist_ok=True)

    # Launch in tiers based on depends_on
    tiers = cfg.get("_launch_order", [list(cfg["services"].keys())])
    all_pids: dict[str, int] = {}
    # What the VMs left running were launched with; a fresh start has none.
    prior = state if running else {}
    launched: list[str] = []

    for tier in tiers:
        tier_vms = [vm for vm in tier if vm in to_start]
        if not tier_vms:
            continue

        print(bold(f"up: launching tier ({', '.join(tier_vms)})..."), flush=True)
        tier_pids = launch_vms(cfg, only=set(tier_vms))
        all_pids.update(tier_pids)

        # Save state incrementally so partial progress is recoverable
        running.update(tier_pids)
        launched += tier_vms
        save_state(_with_launches(prior, cfg, dict(running), launched))

        print(bold(f"up: waiting for {len(tier_pids)} VMs to boot..."), flush=True)
        try:
            wait_ready(list(tier_pids.keys()), timeout=120, pids=tier_pids)
        except RuntimeError as e:
            print(f"error: {e}", file=sys.stderr)
            raise SystemExit(1) from e

        # Run healthchecks for VMs in this tier that have them
        try:
            wait_healthy(cfg, tier_vms)
        except RuntimeError as e:
            print(f"error: {e}", file=sys.stderr)
            raise SystemExit(1) from e

    print(good("up: all VMs ready"), flush=True)


def _kill_parallel(pids: dict[str, int], timeout: float = 3.0) -> None:
    """SIGTERM all PIDs, wait for them to die, SIGKILL stragglers."""
    # Send SIGTERM to all at once
    for pid in pids.values():
        try:
            os.kill(pid, signal.SIGTERM)
        except (ProcessLookupError, OSError):
            pass

    # Wait for all to exit
    deadline = time.time() + timeout
    alive = dict(pids)
    while alive and time.time() < deadline:
        for vm, pid in list(alive.items()):
            try:
                os.kill(pid, 0)
            except (ProcessLookupError, OSError):
                del alive[vm]
        if alive:
            time.sleep(0.1)

    # SIGKILL any that didn't exit
    for pid in alive.values():
        try:
            os.kill(pid, signal.SIGKILL)
        except (ProcessLookupError, OSError):
            pass


def cmd_down(cfg: dict[str, Any]) -> None:
    mcp_disconnect_all()

    state = load_state()
    pids = {vm: pid for vm, pid in state.get("pids", {}).items()}

    if pids:
        print(f"down: stopping {len(pids)} VMs...", flush=True)
        _kill_parallel(pids)

    # Safety net: kill stray QEMU processes that use our TAP names.  The
    # trailing comma anchors the match so tap ...e1 does not also hit ...e10.
    link_nets = cfg.get("_links", {})
    for vm_name, svc in cfg["services"].items():
        for i, net_name in enumerate(svc.get("networks") or {}):
            if net_name not in link_nets:
                subprocess.run(["pkill", "-f", f"ifname={cfg_tap(cfg, vm_name, i)},"], capture_output=True)

    shutil.rmtree(run_dir(), ignore_errors=True)
    if cfg.get("_legacy"):
        # Keep the ownership stamp: the bridges and TAPs still carry
        # pre-scoping names, so this project stays on that layout until
        # `network down` removes them.
        save_state({"pids": {}})

    print("down: all VMs stopped", flush=True)


def _find_orphaned_qemu(cfg: dict[str, Any], known_pids: set[int]) -> dict[str, int]:
    """Find QEMU processes for our VMs that aren't in the state file."""
    orphans: dict[str, int] = {}
    try:
        out = subprocess.check_output(["pgrep", "-a", "-x", "qemu-system-x86_64"], text=True, stderr=subprocess.DEVNULL)
    except subprocess.CalledProcessError:
        return orphans
    for line in out.splitlines():
        parts = line.split(None, 1)
        if len(parts) < 2:
            continue
        pid, cmdline = int(parts[0]), parts[1]
        if pid in known_pids:
            continue
        for vm_name in cfg["services"]:
            if f"path={console_sock(vm_name)}," in cmdline:
                orphans[vm_name] = pid
                break
    return orphans


def cmd_status(cfg: dict[str, Any]) -> None:
    state = load_state()
    pids = state.get("pids", {})

    link_nets = set(cfg.get("_links", {}).keys())
    layout = "pre-scoping layout" if cfg.get("_legacy") else run_dir()
    others = other_projects(cfg)
    if not pids and not any(iface_exists(cfg_bridge(cfg, n)) for n in cfg["networks"] if n not in link_nets):
        print(f"status: project {cfg['_project']} is down", flush=True)
        _print_other_projects(others)
        return

    orphans = _find_orphaned_qemu(cfg, set(pids.values()))

    print(f"status: project {cfg['_project']} ({layout})\n", flush=True)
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
    for vm_name in cfg["services"]:
        pid = pids.get(vm_name)
        if pid and pid_alive(pid):
            if log_contains(vm_log(vm_name), BOOT_TOKEN.encode()):
                sock = console_sock(vm_name)
                sock_ok = os.path.exists(sock)
                print(
                    f"    {good(f'[{vm_name}]')} running pid={pid} console={'ok' if sock_ok else 'missing'}", flush=True
                )
            else:
                print(f"    {warn(f'[{vm_name}]')} zombie pid={pid} (QEMU alive, guest dead)", flush=True)
        elif vm_name in orphans:
            opid = orphans[vm_name]
            print(
                f"    {warn(f'[{vm_name}]')} orphaned pid={opid} (not in state — run pontoon restart {vm_name})",
                flush=True,
            )
        elif pid:
            print(f"    {err(f'[{vm_name}]')} dead pid={pid} gone", flush=True)
        else:
            print(f"    {err(f'[{vm_name}]')} not running", flush=True)

    _print_other_projects(others)


def _print_other_projects(others: list[tuple[str, str, int]]) -> None:
    if not others:
        return
    print("\n  other projects on this host (not managed by this invocation):", flush=True)
    for name, owner, live in others:
        print(f"    {hi(f'[{name}]')} {live} VMs running ({owner})", flush=True)


def cmd_logs(cfg: dict[str, Any], vm_name: str | None = None, lines: int = 50) -> None:
    if vm_name:
        log_path = vm_log(vm_name)
        if not os.path.exists(log_path):
            print(f"no log found for {vm_name} at {log_path}", file=sys.stderr)
            return
        print(read_log_tail(log_path, lines), end="")
    else:
        targets = {vm: vm_log(vm) for vm in cfg["services"]}
        audit = os.path.join(run_dir(), "mcp-audit.log")
        if os.path.exists(audit):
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
                    print(f"{prefix} {line}", flush=True)
                while True:
                    line = f.readline()
                    if line:
                        print(f"{prefix} {line}", end="", flush=True)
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


def resolve_capture(cfg: dict[str, Any], vm: str, network: str | None) -> str:
    """The pcap QEMU writes for a VM's network, or ValueError saying why there is none."""
    vm_name = resolve_vm(cfg, vm)
    if vm_name is None:
        raise ValueError(f"unknown VM or IP {vm!r}")
    captured = captured_networks(cfg["services"][vm_name])
    if network is None:
        if len(captured) != 1:
            if not captured:
                raise ValueError(
                    f"{vm_name} captures no network; set `capture: true` on one of its networks in pontoon.yml"
                )
            raise ValueError(f"{vm_name} captures {', '.join(captured)}; name one with --network")
        network = captured[0]
    elif network not in captured:
        if network not in (cfg["services"][vm_name].get("networks") or {}):
            raise ValueError(f"{vm_name} is not attached to network {network!r}")
        raise ValueError(f"{vm_name} does not capture {network}; set `capture: true` on it in pontoon.yml")
    path = capture_file(vm_name, network)
    if not os.path.exists(path):
        raise ValueError(f"no capture at {path}; is {vm_name} running?")
    return path


def cmd_capture(cfg: dict[str, Any], vm: str, network: str | None, path_only: bool, filters: list[str]) -> None:
    try:
        path = resolve_capture(cfg, vm, network)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        raise SystemExit(1) from e
    if path_only:
        print(path, flush=True)
        return
    if shutil.which("tcpdump") is None:
        print(f"error: tcpdump not in PATH; open {path} with another pcap reader", file=sys.stderr)
        raise SystemExit(1)
    # Reading a file needs no privileges, unlike capturing on the bridge.
    os.execvp("tcpdump", ["tcpdump", "-r", path, "-n", "-e", *filters])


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
            f"while true; do echo 'Connecting to {vm}...'; "
            f"{sys.executable} {script_path} -f {shlex.quote(cfg['_path'])} -p {cfg['_project']} console {vm}; "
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

    audit_log = os.path.join(run_dir(), "mcp-audit.log")
    os.makedirs(run_dir(), exist_ok=True)
    if not os.path.exists(audit_log):
        with open(audit_log, "w") as f:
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
            audit_log,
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
                    os.write(sys.stdout.fileno(), data)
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
