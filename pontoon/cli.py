"""CLI entry point: argument parsing and subcommand dispatch."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path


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
        "--file", "--compose", "-f",
        metavar="FILE",
        dest="compose",
        help="Path to pontoon.yml (default: walk up from CWD)",
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("doctor", help="Check all prerequisites")
    p_build = sub.add_parser("build", help="Build per-VM initrds from layer definitions")
    p_build.add_argument("vm", nargs="?", default=None, help="Build only this VM (default: all)")
    sub.add_parser("build-kernel", help="Build Linux kernel image (one-time, cached)")
    sub.add_parser("up", help="Start all VMs")
    sub.add_parser("down", help="Stop all VMs")
    sub.add_parser("ps", help="Show VM status")
    p_restart = sub.add_parser("restart", help="Restart a single VM")
    p_restart.add_argument("vm")

    p_network = sub.add_parser("network", help="Manage host bridges and TAPs")
    net_sub = p_network.add_subparsers(dest="net_cmd", required=True)
    net_sub.add_parser("up", help="Create host bridges and TAPs (requires root)")
    net_sub.add_parser("down", help="Remove host bridges and TAPs (requires root)")
    p_net_tcpdump = net_sub.add_parser("tcpdump", help="Capture traffic on a host bridge")
    p_net_tcpdump.add_argument("network")
    p_net_tcpdump.add_argument("filter", nargs=argparse.REMAINDER)

    p_logs = sub.add_parser("logs", help="Stream VM logs (all VMs if no name given)")
    p_logs.add_argument("vm", nargs="?", default=None)
    p_logs.add_argument("--lines", type=int, default=50)

    p_exec = sub.add_parser("exec", help="Execute command in VM via serial")
    p_exec.add_argument("vm")
    p_exec.add_argument("command")
    p_exec.add_argument("--user", "-u", default="pontoon", help="User to run command as (default: pontoon)")
    p_exec.add_argument("--timeout", type=int, default=10)

    sub.add_parser("watch", help="Open tmux dashboard")

    p_console = sub.add_parser("console", help="Interactive console client")
    p_console.add_argument("vm")

    sub.add_parser("mcp", help="Start MCP stdio server")

    args = ap.parse_args()

    compose_path = args.compose if args.compose else _find_compose()

    # Lazy imports to keep startup fast
    from pontoon.compose import parse_compose
    from pontoon.commands import (
        cmd_build,
        cmd_build_kernel,
        cmd_console,
        cmd_doctor,
        cmd_down,
        cmd_logs,
        cmd_restart_vm,
        cmd_setup_net,
        cmd_status,
        cmd_tcpdump,
        cmd_teardown_net,
        cmd_up,
        cmd_watch,
    )
    from pontoon.mcp import serve_mcp
    from pontoon.serial import serial_send_recv

    cfg = parse_compose(compose_path)

    if args.cmd == "doctor":
        cmd_doctor(cfg)
    elif args.cmd == "build":
        cmd_build(cfg, vm=args.vm)
    elif args.cmd == "build-kernel":
        cmd_build_kernel(cfg)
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
        cmd_down(cfg)
    elif args.cmd == "restart":
        cmd_restart_vm(cfg, args.vm)
    elif args.cmd == "ps":
        cmd_status(cfg)
    elif args.cmd == "logs":
        cmd_logs(cfg, args.vm, args.lines)
    elif args.cmd == "exec":
        try:
            print(serial_send_recv(args.vm, args.command, timeout_s=args.timeout, user=args.user))
        except Exception as e:
            print(f"error: {e}", file=sys.stderr)
            raise SystemExit(1)
    elif args.cmd == "watch":
        cmd_watch(cfg)
    elif args.cmd == "console":
        cmd_console(args.vm)
    elif args.cmd == "mcp":
        serve_mcp(cfg, compose_path=compose_path)


if __name__ == "__main__":
    main()
