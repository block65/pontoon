"""Serial console I/O: boot token detection and MCP shell protocol."""

from __future__ import annotations

import json
import os
import re
import socket
import time
from typing import Any

import shlex

from pontoon.color import good, hi, warn
from pontoon.qemu import PONTOON_DIR, console_sock, mcp_sock, vm_log


BOOT_TOKEN = "BOOT_COMPLETE_V2"


# ── boot readiness ─────────────────────────────────────────────────────────────


def wait_ready(vm_names: list[str], timeout: int = 90) -> None:
    """Poll VM log files until all VMs emit BOOT_COMPLETE_V2."""
    ready: set[str] = set()
    deadline = time.time() + timeout
    fds: dict[str, Any] = {}

    last_report = time.time()
    try:
        while time.time() < deadline and ready != set(vm_names):
            for vm in set(vm_names) - ready:
                if vm not in fds:
                    log_path = vm_log(vm)
                    if os.path.exists(log_path):
                        try:
                            fds[vm] = open(log_path, "r", errors="replace")
                        except OSError:
                            pass

                if vm in fds:
                    try:
                        lines = fds[vm].read()
                        if BOOT_TOKEN in lines:
                            ready.add(vm)
                            print(f"  {good(f'[{vm}]')} ready ({len(ready)}/{len(vm_names)})", flush=True)
                    except OSError:
                        pass

            now = time.time()
            if now - last_report >= 10:
                waiting = sorted(set(vm_names) - ready)
                print(f"  {warn('waiting')} ({len(ready)}/{len(vm_names)} ready): {hi(', '.join(waiting))}", flush=True)
                last_report = now

            time.sleep(0.5)
    finally:
        for f in fds.values():
            try:
                f.close()
            except OSError:
                pass

    not_ready = set(vm_names) - ready
    if not_ready:
        raise RuntimeError(f"VMs failed to boot in {timeout}s: {not_ready}")


# ── MCP audit log ──────────────────────────────────────────────────────────────


def _audit_log(vm_name: str, direction: str, content: str) -> None:
    log_path = os.path.join(PONTOON_DIR, "mcp-audit.log")
    timestamp = time.strftime("%H:%M:%S")
    try:
        with open(log_path, "a") as f:
            f.write(f"[{timestamp}] [{vm_name}] {direction} {content.strip()}\n")
    except OSError:
        pass


# ── serial console interaction ─────────────────────────────────────────────────


def serial_send_recv(vm_name: str, command: str, timeout_s: int = 30, user: str = "pontoon") -> str:
    """Send a command to a VM via the MCP serial channel and return its output."""
    sock_path = mcp_sock(vm_name)
    _audit_log(vm_name, "REQ", command)

    sentinel = f"__PONTOON_END_{int(time.time())}__"

    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.connect(sock_path)
        s.settimeout(0.1)

        # Clear any partial input
        s.sendall(b"\n")
        time.sleep(0.1)

        # Drain pending output
        try:
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
        except socket.timeout:
            pass
        except OSError:
            pass

        inner = (
            f"export TERM=dumb; "
            f"export PATH=/mnt/share/{vm_name}:/usr/local/bin:/usr/sbin:/sbin:/usr/bin:/bin; "
            f"{command}; "
            f"echo \"{sentinel}:$?\""
        )
        if user and user != "root":
            wrapped = f"su {user} -s /bin/sh -c {shlex.quote(inner)}"
        else:
            wrapped = inner
        full_cmd = f"stty -echo 2>/dev/null; {wrapped}; stty echo 2>/dev/null\n"
        s.sendall(full_cmd.encode())

        buf = b""
        deadline = time.time() + timeout_s

        while time.time() < deadline:
            try:
                chunk = s.recv(4096)
                if chunk:
                    buf += chunk
                    decoded = buf.decode(errors="replace")

                    # Filter CPR (Cursor Position Report) escape sequences
                    if "\x1b[" in decoded and "R" in decoded:
                        decoded = re.sub(r'\x1b\[\d+;\d+R', '', decoded)

                    match = re.search(re.escape(sentinel) + r':(\d+)', decoded)
                    if match:
                        output = decoded[:match.start()].strip()
                        _audit_log(vm_name, "RES", output)
                        return output
            except socket.timeout:
                pass
            except KeyboardInterrupt:
                print(f"\n[pontoon] sending interrupt to {vm_name}...", flush=True)
                s.sendall(b"\x03")
                time.sleep(0.5)
                raise

        # Send interrupt and drain so the console is left in a clean state
        s.sendall(b"\x03")
        time.sleep(0.3)
        try:
            s.settimeout(0.3)
            while s.recv(4096):
                pass
        except (socket.timeout, OSError):
            pass
        raise TimeoutError(f"vm_exec timeout after {timeout_s}s on {vm_name}")

    finally:
        s.close()


def serial_read_duration(vm_name: str, duration_s: int) -> str:
    """Read raw output from the primary console socket for a fixed duration."""
    sock_path = console_sock(vm_name)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.connect(sock_path)
        s.settimeout(0.1)
        buf = b""
        deadline = time.time() + duration_s
        while time.time() < deadline:
            try:
                chunk = s.recv(4096)
                if chunk:
                    buf += chunk
            except socket.timeout:
                pass
        return buf.decode(errors="replace")
