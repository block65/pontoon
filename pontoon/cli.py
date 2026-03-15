"""CLI entry point: argument parsing and subcommand dispatch."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path


def main() -> None:
    ap = argparse.ArgumentParser(
        prog="pontoon",
        description="Pontoon — QEMU microVM orchestrator",
    )
    ap.add_argument(
        "--compose", "-f",
        metavar="FILE",
        help="Path to pontoon.yml (default: ./pontoon.yml)",
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_build = sub.add_parser("build", help="Build per-VM initrds from layer definitions")
    p_build.add_argument(
        "--set", metavar="KEY=VALUE", action="append", dest="set_vars", default=[],
        help="Set/override an environment variable for the build (e.g. --set EXAMPLE_BINARY=/path/to/example)",
    )
    sub.add_parser("setup-net", help="One-time host network setup (requires root)")
    sub.add_parser("teardown-net", help="Remove host bridges and TAPs (requires root)")
    sub.add_parser("up", help="Start all VMs")
    sub.add_parser("down", help="Stop all VMs")
    sub.add_parser("status", help="Show VM status")

    p_logs = sub.add_parser("logs", help="Show VM console log")
    p_logs.add_argument("vm")
    p_logs.add_argument("--lines", type=int, default=50)

    p_tcpdump = sub.add_parser("tcpdump", help="Run tcpdump on a network bridge")
    p_tcpdump.add_argument("network")
    p_tcpdump.add_argument("filter", nargs=argparse.REMAINDER)

    p_exec = sub.add_parser("exec", help="Execute command in VM via serial")
    p_exec.add_argument("vm")
    p_exec.add_argument("command")
    p_exec.add_argument("--timeout", type=int, default=10)

    sub.add_parser("watch", help="Open tmux dashboard")

    p_console = sub.add_parser("console", help="Interactive console client")
    p_console.add_argument("vm")

    sub.add_parser("mcp", help="Start MCP stdio server")

    args = ap.parse_args()

    # Resolve pontoon.yml
    if args.compose:
        compose_path = args.compose
    else:
        # Default: pontoon.yml next to the CLI invocation or current directory
        default = Path.cwd() / "pontoon.yml"
        compose_path = str(default)

    # Lazy imports to keep startup fast
    from pontoon.compose import parse_compose
    from pontoon.commands import (
        cmd_build,
        cmd_console,
        cmd_down,
        cmd_logs,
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

    if args.cmd == "build":
        for kv in args.set_vars:
            k, _, v = kv.partition("=")
            os.environ[k] = v
        cmd_build(cfg)
    elif args.cmd == "setup-net":
        cmd_setup_net(cfg)
    elif args.cmd == "teardown-net":
        cmd_teardown_net(cfg)
    elif args.cmd == "up":
        cmd_up(cfg)
    elif args.cmd == "down":
        cmd_down(cfg)
    elif args.cmd == "status":
        cmd_status(cfg)
    elif args.cmd == "logs":
        cmd_logs(cfg, args.vm, args.lines)
    elif args.cmd == "tcpdump":
        cmd_tcpdump(cfg, args.network, args.filter)
    elif args.cmd == "exec":
        try:
            print(serial_send_recv(args.vm, args.command, timeout_s=args.timeout))
        except Exception as e:
            print(f"error: {e}", file=sys.stderr)
            raise SystemExit(1)
    elif args.cmd == "watch":
        cmd_watch(cfg)
    elif args.cmd == "console":
        cmd_console(args.vm)
    elif args.cmd == "mcp":
        serve_mcp(cfg)


if __name__ == "__main__":
    main()
