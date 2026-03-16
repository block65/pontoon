"""High-level lifecycle commands: up, down, status, logs, etc."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from pontoon.color import bold, err, good, hi, warn
from pontoon.layers import build_layers
from pontoon.network import iface_exists, setup_network, teardown_network, tap_name
from pontoon.qemu import (
    PONTOON_DIR,
    kill_gracefully,
    launch_vm,
    launch_vms,
    load_state,
    pid_alive,
    save_state,
    console_sock,
    vm_log,
)
from pontoon.serial import wait_ready


def _cleanup_stale_processes() -> None:
    subprocess.run(
        ["pkill", "-f", f"socat.*UNIX-CONNECT.*{PONTOON_DIR}"], capture_output=True
    )
    subprocess.run(["pkill", "-f", "pontoon.*console"], capture_output=True)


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
    check(
        "kernel built", bool(kernel) and os.path.exists(kernel), "pontoon build-kernel"
    )

    base_dir = Path(cfg["_base"])
    vms_with_layers = [vm for vm, svc in cfg["services"].items() if svc.get("layers")]
    built = [
        vm
        for vm in vms_with_layers
        if (base_dir / "vm" / "build" / f"initrd-{vm}.gz").exists()
    ]
    check(
        f"initrds built ({len(built)}/{len(vms_with_layers)})",
        len(built) == len(vms_with_layers),
        "pontoon build",
    )

    print(bold("doctor: network"), flush=True)
    for net_name in cfg["networks"]:
        br = f"br-{net_name}"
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


def cmd_build_kernel(cfg: dict[str, Any]) -> None:
    """Build the Linux kernel image into vm/build/vmlinuz next to pontoon.yml."""
    import pontoon as _pkg

    pkg_root = Path(_pkg.__file__).parent
    kernel_ctx = pkg_root / "kernel"

    out_dir = Path(cfg["_base"]) / "vm" / "build"
    vmlinuz = out_dir / "vmlinuz"

    if vmlinuz.exists():
        print("build-kernel: using cached kernel", flush=True)
        return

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


def cmd_restart_vm(cfg: dict[str, Any], vm_name: str) -> None:
    if vm_name not in cfg["services"]:
        print(f"error: unknown VM {vm_name!r}", file=sys.stderr)
        raise SystemExit(1)

    state = load_state()
    pid = state.get("pids", {}).get(vm_name)
    if pid and pid_alive(pid):
        print(f"restart: stopping {vm_name} (pid={pid})...", flush=True)
        kill_gracefully(pid)

    # Truncate old log so wait_ready sees a fresh BOOT_COMPLETE_V2
    log = vm_log(vm_name)
    if os.path.exists(log):
        open(log, "w").close()

    print(f"restart: launching {vm_name}...", flush=True)
    new_pid = launch_vm(vm_name, cfg["services"][vm_name], cfg)
    state.setdefault("pids", {})[vm_name] = new_pid
    save_state(state)

    print(f"restart: waiting for {vm_name} to boot...", flush=True)
    wait_ready([vm_name], timeout=120)
    print(f"restart: {vm_name} ready", flush=True)


def cmd_setup_net(cfg: dict[str, Any]) -> None:
    """One-time host network setup (requires root). Creates bridges and TAPs."""
    setup_network(cfg)
    print("setup-net: bridges and TAPs ready", flush=True)


def cmd_teardown_net(cfg: dict[str, Any]) -> None:
    """Tear down host bridges and TAPs (requires root)."""
    teardown_network(cfg)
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
    missing_initrds = [
        vm
        for vm, svc in cfg["services"].items()
        if svc.get("layers")
        and not (base_dir / "vm" / "build" / f"initrd-{vm}.gz").exists()
    ]
    if missing_initrds:
        print(
            f"error: initrds not built for: {', '.join(missing_initrds)} — run `pontoon build` first",
            file=sys.stderr,
        )
        raise SystemExit(1)

    state = load_state()
    already_running = any(pid_alive(p) for p in state.get("pids", {}).values())
    if already_running:
        print("up: VMs already running, stopping first...", flush=True)
        cmd_down(cfg)

    _cleanup_stale_processes()

    shutil.rmtree(PONTOON_DIR, ignore_errors=True)
    os.makedirs(PONTOON_DIR, exist_ok=True)

    print(bold("up: launching VMs..."), flush=True)
    pids = launch_vms(cfg)
    save_state({"pids": pids})

    print(bold(f"up: waiting for {len(pids)} VMs to boot..."), flush=True)
    try:
        wait_ready(list(pids.keys()), timeout=120)
    except RuntimeError as e:
        print(f"error: {e}", file=sys.stderr)
        raise SystemExit(1)

    print(good("up: all VMs ready"), flush=True)


def cmd_down(cfg: dict[str, Any]) -> None:
    state = load_state()

    for vm, pid in state.get("pids", {}).items():
        print(f"down: stopping {vm} (pid={pid})...", flush=True)
        kill_gracefully(pid)

    # Safety net: kill stray QEMU processes that use our TAP names
    for vm_name, svc in cfg["services"].items():
        for i in range(len(svc.get("networks", {}))):
            tap = tap_name(vm_name, i)
            subprocess.run(["pkill", "-f", tap], capture_output=True)

    if os.path.exists(PONTOON_DIR):
        shutil.rmtree(PONTOON_DIR, ignore_errors=True)

    print("down: all VMs stopped", flush=True)


def _find_orphaned_qemu(cfg: dict[str, Any], known_pids: set[int]) -> dict[str, int]:
    """Find QEMU processes for our VMs that aren't in the state file."""
    orphans: dict[str, int] = {}
    try:
        out = subprocess.check_output(
            ["pgrep", "-a", "-x", "qemu-system-x86_64"], text=True, stderr=subprocess.DEVNULL
        )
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
            if f"/{vm_name}-console.sock" in cmdline:
                orphans[vm_name] = pid
                break
    return orphans


def cmd_status(cfg: dict[str, Any]) -> None:
    state = load_state()
    pids = state.get("pids", {})

    if not pids and not any(iface_exists(f"br-{n}") for n in cfg["networks"]):
        print("status: range is down", flush=True)
        return

    orphans = _find_orphaned_qemu(cfg, set(pids.values()))

    print("status:\n", flush=True)
    print("  networks:", flush=True)
    for net_name in cfg["networks"]:
        br = f"br-{net_name}"
        up = iface_exists(br)
        print(f"    {good(f'[{net_name}]') if up else warn(f'[{net_name}]')} bridge={br} {'up' if up else 'missing'}", flush=True)

    print("\n  vms:", flush=True)
    for vm_name in cfg["services"]:
        pid = pids.get(vm_name)
        if pid and pid_alive(pid):
            sock = console_sock(vm_name)
            sock_ok = os.path.exists(sock)
            print(f"    {good(f'[{vm_name}]')} running pid={pid} console={'ok' if sock_ok else 'missing'}", flush=True)
        elif vm_name in orphans:
            opid = orphans[vm_name]
            print(f"    {warn(f'[{vm_name}]')} orphaned pid={opid} (not in state — run pontoon restart {vm_name})", flush=True)
        elif pid:
            print(f"    {err(f'[{vm_name}]')} dead pid={pid} gone", flush=True)
        else:
            print(f"    {err(f'[{vm_name}]')} not running", flush=True)


def cmd_logs(cfg: dict[str, Any], vm_name: str | None = None, lines: int = 50) -> None:
    if vm_name:
        log_path = vm_log(vm_name)
        if not os.path.exists(log_path):
            print(f"no log found for {vm_name} at {log_path}", file=sys.stderr)
            return
        with open(log_path) as f:
            all_lines = f.readlines()
        for line in all_lines[-lines:]:
            print(line, end="")
    else:
        import threading
        from pontoon.color import hi, warn

        targets = {vm: vm_log(vm) for vm in cfg["services"]}
        audit = os.path.join(PONTOON_DIR, "mcp-audit.log")
        if os.path.exists(audit):
            targets["mcp"] = audit

        if not any(os.path.exists(p) for p in targets.values()):
            print("no logs found — are VMs running?", file=sys.stderr)
            raise SystemExit(1)

        width = max(len(l) for l in targets)

        def tail(label: str, path: str) -> None:
            padded = label.ljust(width)
            prefix = warn(f"[{padded}]") if label == "mcp" else hi(f"[{padded}]")
            while not os.path.exists(path):
                import time; time.sleep(0.2)
            with open(path, "r", errors="replace") as f:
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
                        import time; time.sleep(0.1)

        threads = [
            threading.Thread(target=tail, args=(label, path), daemon=True)
            for label, path in targets.items()
        ]
        for t in threads:
            t.start()
        try:
            for t in threads:
                t.join()
        except KeyboardInterrupt:
            pass


def cmd_tcpdump(cfg: dict[str, Any], network: str, filters: list[str]) -> None:
    br = f"br-{network}"
    if not iface_exists(br):
        print(f"error: bridge {br} not found", file=sys.stderr)
        raise SystemExit(1)
    cmd = ["sudo", "tcpdump", "-i", br, "-n"] + (filters or [])
    os.execvp("sudo", cmd)


def cmd_watch(cfg: dict[str, Any]) -> None:
    if subprocess.run(["which", "tmux"], capture_output=True).returncode != 0:
        print("error: tmux not installed", file=sys.stderr)
        raise SystemExit(1)

    session = "pontoon"

    if (
        subprocess.run(
            ["tmux", "has-session", "-t", session], capture_output=True
        ).returncode
        == 0
    ):
        print(
            "watch: attaching to existing dashboard (Ctrl-B d to detach)...", flush=True
        )
        subprocess.run(["tmux", "attach-session", "-t", session])
        return

    print("watch: creating new dashboard (Ctrl-B d to detach)...", flush=True)
    _cleanup_stale_processes()

    vms = list(cfg["services"].keys())
    networks = list(cfg["networks"].keys())

    script_path = os.path.realpath(sys.argv[0])

    def interactive_cmd(vm: str) -> str:
        return (
            f"while true; do echo 'Connecting to {vm}...'; "
            f"{sys.executable} {script_path} console {vm}; "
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
                f"br-{net}",
                "-n",
                "-l",
            ]
        )

    audit_log = os.path.join(PONTOON_DIR, "mcp-audit.log")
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
        raise SystemExit(1)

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
