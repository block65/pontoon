"""CLI entry point: argument parsing and subcommand dispatch."""

from __future__ import annotations

import argparse
import logging
import os
import sys
from pathlib import Path

# `pontoon exec` exits with the guest command's status, so its own failures
# need a status a command rarely returns; ssh uses 255 for the same reason.
EXEC_FAILED_STATUS = 255


def _find_compose() -> str:
    """Walk up from CWD looking for pontoon.yml, like docker-compose."""
    here = Path.cwd()
    for directory in [here, *here.parents]:
        candidate = directory / "pontoon.yml"
        if candidate.exists():
            return str(candidate)
    return str(here / "pontoon.yml")


def main() -> None:
    ap = argparse.ArgumentParser(
        prog="pontoon",
        description="Pontoon — QEMU microVM orchestrator",
    )
    ap.add_argument(
        "--file",
        "--compose",
        "-f",
        metavar="FILE",
        dest="compose",
        help="Path to pontoon.yml (default: walk up from CWD)",
    )
    ap.add_argument(
        "--project-name",
        "-p",
        metavar="NAME",
        dest="project_name",
        help="Project name (default: PONTOON_PROJECT_NAME, then `name:` in pontoon.yml, then the directory name)",
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("doctor", help="Check all prerequisites")
    p_build = sub.add_parser("build", help="Build per-VM initrds from layer definitions")
    p_build.add_argument("vm", nargs="?", default=None, help="Build only this VM (default: all)")
    p_bk = sub.add_parser("build-kernel", help="Build Linux kernel image (one-time, cached)")
    p_bk.add_argument("--no-cache", action="store_true", help="Rebuild even if cached")
    sub.add_parser("up", help="Start all VMs (recreates VMs with changed initrds)")
    p_down = sub.add_parser("down", help="Stop all VMs and remove their runtime files (logs and captures are kept)")
    p_down.add_argument(
        "--purge",
        action="store_true",
        help="Also remove the project's console logs, QEMU logs, captures and MCP audit log",
    )

    p_restart = sub.add_parser("restart", help="Restart VMs (all if none specified)")
    p_restart.add_argument("vm", nargs="*", default=None, help="VMs to restart (default: all)")

    p_stop = sub.add_parser("stop", help="Stop VMs, keeping their runtime directories (ps shows them exited)")
    p_stop.add_argument("vm", nargs="*", default=None, help="VMs to stop (default: all)")

    p_start = sub.add_parser("start", help="Start previously stopped VMs")
    p_start.add_argument("vm", nargs="*", default=None, help="VMs to start (default: all)")

    p_kill = sub.add_parser("kill", help="Force-kill VMs")
    p_kill.add_argument("vm", nargs="*", default=None, help="VMs to kill (default: all)")
    p_kill.add_argument("-s", "--signal", default="KILL", help="Signal to send (default: KILL)")

    sub.add_parser("ps", help="Show VM status")

    p_top = sub.add_parser("top", help="Show processes running inside VMs")
    p_top.add_argument("vm", nargs="*", default=None, help="VMs to inspect (default: all)")

    p_network = sub.add_parser("network", help="Manage host bridges and TAPs")
    net_sub = p_network.add_subparsers(dest="net_cmd", required=True)
    net_sub.add_parser("up", help="Create host bridges and TAPs (requires root)")
    net_sub.add_parser("down", help="Remove host bridges and TAPs (requires root)")
    p_net_tcpdump = net_sub.add_parser("tcpdump", help="Capture traffic on a host bridge")
    p_net_tcpdump.add_argument("network")
    p_net_tcpdump.add_argument("filter", nargs=argparse.REMAINDER)

    p_capture = sub.add_parser("capture", help="Read the traffic QEMU captured on a VM's network (no root)")
    p_capture.add_argument("vm")
    p_capture.add_argument("--network", "-n", default=None, help="Captured network (default: the only one)")
    p_capture.add_argument("--path", action="store_true", help="Print the pcap's path instead of decoding it")
    p_capture.add_argument("filter", nargs="*", help="tcpdump filter expression")

    p_logs = sub.add_parser("logs", help="Stream VM logs (all VMs if no name given)")
    p_logs.add_argument("vm", nargs="?", default=None)
    p_logs.add_argument("--lines", type=int, default=50)

    p_exec = sub.add_parser("exec", help="Execute command in VM via serial")
    p_exec.add_argument("vm")
    p_exec.add_argument("command")
    p_exec.add_argument("--user", "-u", default="pontoon", help="User to run command as (default: pontoon)")
    p_exec.add_argument("--timeout", type=int, default=None, help="Seconds to wait for the command (default: 30)")

    sub.add_parser("watch", help="Open tmux dashboard")

    p_console = sub.add_parser("console", help="Interactive console client")
    p_console.add_argument("vm")

    p_check = sub.add_parser("check", help="Test MCP serial connectivity to VMs")
    p_check.add_argument("vm", nargs="*", default=None, help="VMs to check (default: all)")

    sub.add_parser("config", help="Validate and display parsed configuration")
    sub.add_parser("version", help="Show pontoon version")
    sub.add_parser("mcp", help="Start MCP stdio server")

    args = ap.parse_args()

    if os.environ.get("PONTOON_DEBUG"):
        logging.basicConfig(level=logging.DEBUG, stream=sys.stderr, format="%(asctime)s %(name)s: %(message)s")

    # version doesn't need a compose file
    if args.cmd == "version":
        from pontoon.commands import cmd_version

        cmd_version()
        return

    compose_path = args.compose if args.compose else _find_compose()

    # Lazy imports to keep startup fast
    from pontoon.compose import parse_compose
    from pontoon.paths import PathError
    from pontoon.project import apply_project, check_claim, needs_claim

    cfg = parse_compose(compose_path)
    apply_project(cfg, args.project_name)
    try:
        if needs_claim(args.cmd):
            check_claim(cfg)
        _dispatch(args, cfg, compose_path)
    except PathError as e:
        print(f"error: {e}", file=sys.stderr)
        raise SystemExit(1) from e


def _dispatch(args: argparse.Namespace, cfg: dict, compose_path: str) -> None:
    from pontoon.commands import (
        cmd_build,
        cmd_build_kernel,
        cmd_capture,
        cmd_check,
        cmd_config,
        cmd_console,
        cmd_doctor,
        cmd_down,
        cmd_kill,
        cmd_logs,
        cmd_restart,
        cmd_setup_net,
        cmd_start,
        cmd_status,
        cmd_stop,
        cmd_tcpdump,
        cmd_teardown_net,
        cmd_top,
        cmd_up,
        cmd_watch,
    )
    from pontoon.mcp import serve_mcp
    from pontoon.serial import EXEC_TIMEOUT_S, serial_exec

    if args.cmd == "doctor":
        cmd_doctor(cfg)
    elif args.cmd == "build":
        cmd_build(cfg, vm=args.vm)
    elif args.cmd == "build-kernel":
        cmd_build_kernel(cfg, force=args.no_cache)
    elif args.cmd == "network":
        if args.net_cmd == "up":
            cmd_setup_net(cfg)
        elif args.net_cmd == "down":
            cmd_teardown_net(cfg)
        elif args.net_cmd == "tcpdump":
            cmd_tcpdump(cfg, args.network, args.filter)
    elif args.cmd == "up":
        cmd_up(cfg)
    elif args.cmd == "down":
        cmd_down(cfg, purge=args.purge)
    elif args.cmd == "restart":
        cmd_restart(cfg, args.vm or None)
    elif args.cmd == "stop":
        cmd_stop(cfg, args.vm or None)
    elif args.cmd == "start":
        cmd_start(cfg, args.vm or None)
    elif args.cmd == "kill":
        cmd_kill(cfg, args.vm or None, sig=args.signal)
    elif args.cmd == "check":
        cmd_check(cfg, args.vm or None)
    elif args.cmd == "ps":
        cmd_status(cfg)
    elif args.cmd == "top":
        cmd_top(cfg, args.vm or None)
    elif args.cmd == "capture":
        cmd_capture(cfg, args.vm, args.network, args.path, args.filter)
    elif args.cmd == "logs":
        cmd_logs(cfg, args.vm, args.lines)
    elif args.cmd == "exec":
        try:
            timeout_s = EXEC_TIMEOUT_S if args.timeout is None else args.timeout
            output, status = serial_exec(args.vm, args.command, timeout_s=timeout_s, user=args.user)
        except Exception as e:
            print(f"error: {e}", file=sys.stderr)
            raise SystemExit(EXEC_FAILED_STATUS) from e
        print(output)
        if status:
            raise SystemExit(status)
    elif args.cmd == "watch":
        cmd_watch(cfg)
    elif args.cmd == "console":
        cmd_console(args.vm)
    elif args.cmd == "config":
        cmd_config(cfg)
    elif args.cmd == "mcp":
        serve_mcp(cfg, compose_path=compose_path)


if __name__ == "__main__":
    main()
