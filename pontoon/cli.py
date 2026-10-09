"""CLI entry point: argument parsing and subcommand dispatch."""

from __future__ import annotations

import argparse
import logging
import os
import shlex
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


def guest_command(words: list[str]) -> str:
    """The shell command `pontoon exec` runs: one word as written, so it may use shell syntax; several quoted apart."""
    return words[0] if len(words) == 1 else shlex.join(words)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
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
    p_build.add_argument("vm", nargs="*", default=None, help="VMs to build (default: all)")
    p_bk = sub.add_parser("build-kernel", help="Build Linux kernel image (one-time, cached)")
    p_bk.add_argument("--no-cache", action="store_true", help="Rebuild even if cached")
    p_up = sub.add_parser("up", help="Start VMs and their dependencies (recreates VMs with changed initrds)")
    p_up.add_argument("vm", nargs="*", default=None, help="VMs to start, with their depends_on (default: all)")
    p_down = sub.add_parser("down", help="Stop VMs and remove their runtime files (logs and captures are kept)")
    p_down.add_argument("vm", nargs="*", default=None, help="VMs to take down (default: all)")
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

    p_rm = sub.add_parser("rm", help="Remove stopped VMs' runtime directories (logs and captures are kept)")
    p_rm.add_argument("vm", nargs="*", default=None, help="VMs to remove (default: all stopped)")
    p_rm.add_argument("-s", "--stop", action="store_true", help="Stop the VMs first if they are running")

    p_ps = sub.add_parser("ps", help="Show VM status")
    p_ps.add_argument("vm", nargs="*", default=None, help="VMs to show (default: all)")

    p_top = sub.add_parser("top", help="Show processes running inside VMs")
    p_top.add_argument("vm", nargs="*", default=None, help="VMs to inspect (default: all)")

    p_network = sub.add_parser("network", help="Manage host bridges and TAPs")
    net_sub = p_network.add_subparsers(dest="net_cmd", required=True)
    net_sub.add_parser("up", help="Create host bridges and TAPs (requires root)")
    net_sub.add_parser("down", help="Remove host bridges and TAPs (requires root)")
    p_net_tcpdump = net_sub.add_parser("tcpdump", help="Capture traffic on a host bridge")
    p_net_tcpdump.add_argument("network")
    p_net_tcpdump.add_argument("filter", nargs=argparse.REMAINDER)

    p_logs = sub.add_parser("logs", help="Show one VM's log, or stream several interleaved (default: all)")
    p_logs.add_argument("vm", nargs="*", default=None)
    p_logs.add_argument("--lines", type=int, default=50)

    p_exec = sub.add_parser("exec", help="Execute command in VM via serial")
    p_exec.add_argument("--user", "-u", default="pontoon", help="User to run command as (default: pontoon)")
    p_exec.add_argument("--timeout", type=int, default=None, help="Seconds to wait for the command (default: 30)")
    p_exec.add_argument("vm")
    p_exec.add_argument(
        "command",
        nargs=argparse.REMAINDER,
        help="Command and its arguments; a single argument is run as a shell command line",
    )

    p_cp = sub.add_parser("cp", help="Copy a file between the host and a VM (SERVICE:PATH on one side)")
    p_cp.add_argument("src", metavar="SRC")
    p_cp.add_argument("dest", metavar="DEST")

    sub.add_parser("watch", help="Open tmux dashboard")

    p_console = sub.add_parser("console", help="Interactive console client")
    p_console.add_argument("vm")

    p_check = sub.add_parser("check", help="Test MCP serial connectivity to VMs")
    p_check.add_argument("vm", nargs="*", default=None, help="VMs to check (default: all)")

    sub.add_parser("config", help="Validate and display parsed configuration")
    sub.add_parser("version", help="Show pontoon version")
    sub.add_parser("mcp", help="Start MCP stdio server")

    args = ap.parse_args(argv)
    if args.cmd == "exec" and not args.command:
        p_exec.error("the following arguments are required: command")
    return args


def main() -> None:
    args = parse_args()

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
        cmd_check,
        cmd_config,
        cmd_console,
        cmd_cp,
        cmd_doctor,
        cmd_down,
        cmd_kill,
        cmd_logs,
        cmd_restart,
        cmd_rm,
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
    from pontoon.term import printable

    if args.cmd == "doctor":
        cmd_doctor(cfg)
    elif args.cmd == "build":
        cmd_build(cfg, args.vm or None)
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
        cmd_up(cfg, args.vm or None)
    elif args.cmd == "down":
        cmd_down(cfg, purge=args.purge, vm_names=args.vm or None)
    elif args.cmd == "restart":
        cmd_restart(cfg, args.vm or None)
    elif args.cmd == "stop":
        cmd_stop(cfg, args.vm or None)
    elif args.cmd == "start":
        cmd_start(cfg, args.vm or None)
    elif args.cmd == "kill":
        cmd_kill(cfg, args.vm or None, sig=args.signal)
    elif args.cmd == "rm":
        cmd_rm(cfg, args.vm or None, stop=args.stop)
    elif args.cmd == "cp":
        cmd_cp(cfg, args.src, args.dest)
    elif args.cmd == "check":
        cmd_check(cfg, args.vm or None)
    elif args.cmd == "ps":
        cmd_status(cfg, args.vm or None)
    elif args.cmd == "top":
        cmd_top(cfg, args.vm or None)
    elif args.cmd == "logs":
        cmd_logs(cfg, args.vm or None, args.lines)
    elif args.cmd == "exec":
        try:
            timeout_s = EXEC_TIMEOUT_S if args.timeout is None else args.timeout
            output, status = serial_exec(args.vm, guest_command(args.command), timeout_s=timeout_s, user=args.user)
        except Exception as e:
            print(f"error: {e}", file=sys.stderr)
            raise SystemExit(EXEC_FAILED_STATUS) from e
        # Raw into a pipe; escaped on a terminal, which guest output could otherwise drive.
        print(printable(output) if sys.stdout.isatty() else output)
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
