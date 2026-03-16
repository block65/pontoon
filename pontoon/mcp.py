"""MCP server: stdio JSON-RPC 2.0 with VM control tools."""

from __future__ import annotations

import concurrent.futures
import io
import json
import os
import shutil
import subprocess
import sys
from typing import Any

from pontoon.qemu import (
    PONTOON_DIR,
    load_state,
    pid_alive,
    vm_log,
)
from pontoon.serial import serial_read_duration, serial_send_recv


TOOLS: dict[str, dict[str, Any]] = {
    "topology_get": {
        "description": "Return parsed pontoon.yml topology as JSON",
        "inputSchema": {"type": "object", "properties": {}},
    },
    "range_up": {
        "description": "Start all VMs and wait for them to be ready (bridges must already exist via setup-net)",
        "inputSchema": {"type": "object", "properties": {}},
    },
    "range_down": {
        "description": "Stop all VMs (leaves bridges/TAPs intact)",
        "inputSchema": {"type": "object", "properties": {}},
    },
    "range_status": {
        "description": "Show status of all VMs",
        "inputSchema": {"type": "object", "properties": {}},
    },
    "vm_exec": {
        "description": (
            "Run a shell command inside a VM as the unprivileged 'pontoon' user. "
            "Cannot modify network interfaces, routing tables, iptables rules, or kill root-owned daemons. "
            "Use vm_exec_bg for long-running commands."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "vm": {"type": "string", "description": "VM name"},
                "command": {"type": "string", "description": "Shell command to run"},
                "timeout_s": {"type": "integer", "default": 10},
                "user": {"type": "string", "default": "pontoon", "description": "User to run command as. Default 'pontoon' (unprivileged). Use 'root' only for operations that require it (e.g. tcpdump inside a VM, reading protected files). Cannot modify network interfaces, routing, or iptables even as root — those are managed by pontoon."},
            },
            "required": ["vm", "command"],
        },
    },
    "vm_exec_bg": {
        "description": "Run a long-running command inside a VM in the background as the unprivileged 'pontoon' user. Output is written to /tmp/<log_tag>.log inside the VM. Use vm_tail to read it.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "vm": {"type": "string"},
                "command": {"type": "string"},
                "log_tag": {"type": "string"},
                "user": {"type": "string", "default": "pontoon"},
            },
            "required": ["vm", "command", "log_tag"],
        },
    },
    "vm_tail": {
        "description": "Read last N lines of a background command's log",
        "inputSchema": {
            "type": "object",
            "properties": {
                "vm": {"type": "string"},
                "log_tag": {"type": "string"},
                "lines": {"type": "integer", "default": 50},
            },
            "required": ["vm", "log_tag"],
        },
    },
    "vm_inject": {
        "description": "Copy a file from host into VM via 9p share",
        "inputSchema": {
            "type": "object",
            "properties": {
                "vm": {"type": "string"},
                "host_path": {"type": "string"},
                "vm_path": {"type": "string"},
            },
            "required": ["vm", "host_path", "vm_path"],
        },
    },
    "vm_logs": {
        "description": "Read the last N lines of a VM's console log from the HOST. Does not exec into the VM.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "vm": {"type": "string"},
                "lines": {"type": "integer", "default": 50},
            },
            "required": ["vm"],
        },
    },
    "vm_console_stream": {
        "description": "Read raw VM serial output for N seconds",
        "inputSchema": {
            "type": "object",
            "properties": {
                "vm": {"type": "string"},
                "duration_s": {"type": "integer", "default": 5},
            },
            "required": ["vm"],
        },
    },
    "network_tcpdump": {
        "description": (
            "Capture traffic on a HOST network bridge (not inside a VM). "
            "Sees all traffic on that network segment across all VMs. "
            "Use this to observe inter-VM traffic. "
            "To capture traffic from inside a specific VM use vm_exec with tcpdump and --user root."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "network": {"type": "string", "description": "Network name (e.g. 'perimeter')"},
                "duration_s": {"type": "integer", "default": 5},
                "filter": {"type": "string", "default": ""},
            },
            "required": ["network"],
        },
    },
    "vm_cp": {
        "description": "Copy a host file into a VM via the 9p share",
        "inputSchema": {
            "type": "object",
            "properties": {
                "vm": {"type": "string"},
                "src": {"type": "string", "description": "Host file path"},
                "dst": {"type": "string", "description": "Destination path inside VM"},
            },
            "required": ["vm", "src", "dst"],
        },
    },
    "vm_bulk_exec": {
        "description": "Run the same command on multiple VMs in parallel",
        "inputSchema": {
            "type": "object",
            "properties": {
                "vms": {"type": "array", "items": {"type": "string"}},
                "command": {"type": "string"},
                "timeout_s": {"type": "integer", "default": 10},
            },
            "required": ["vms", "command"],
        },
    },
    "vm_port_probe": {
        "description": "Test TCP connectivity from a VM to a host:port",
        "inputSchema": {
            "type": "object",
            "properties": {
                "vm": {"type": "string"},
                "host": {"type": "string"},
                "port": {"type": "integer"},
                "timeout_s": {"type": "integer", "default": 3},
            },
            "required": ["vm", "host", "port"],
        },
    },
    "vm_restart": {
        "description": "Restart a single VM — kills the QEMU process, relaunches it, and waits for boot. Use when a VM is unresponsive or needs a clean state.",
        "inputSchema": {
            "type": "object",
            "properties": {"vm": {"type": "string"}},
            "required": ["vm"],
        },
    },
    "vm_ps": {
        "description": "List running processes on a VM",
        "inputSchema": {
            "type": "object",
            "properties": {"vm": {"type": "string"}},
            "required": ["vm"],
        },
    },
    "vm_pkill": {
        "description": "Send a signal to processes matching a pattern on a VM",
        "inputSchema": {
            "type": "object",
            "properties": {
                "vm": {"type": "string"},
                "pattern": {"type": "string"},
                "signal": {"type": "string", "default": "TERM"},
            },
            "required": ["vm", "pattern"],
        },
    },
}


def _mcp_text(text: str) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": text}]}


def _capture_output(fn: Any) -> str:
    buf = io.StringIO()
    old_stdout = sys.stdout
    sys.stdout = buf
    try:
        fn()
    finally:
        sys.stdout = old_stdout
    return buf.getvalue()


def handle_tool_call(name: str, args: dict[str, Any], cfg: dict[str, Any]) -> dict[str, Any]:
    # Import here to avoid circular imports (cli → commands → mcp → cli)
    from pontoon.commands import cmd_down, cmd_status, cmd_up

    try:
        if name == "topology_get":
            return _mcp_text(json.dumps(cfg, indent=2))

        elif name == "range_up":
            out = _capture_output(lambda: cmd_up(cfg))
            return _mcp_text(out)

        elif name == "range_down":
            out = _capture_output(lambda: cmd_down(cfg))
            return _mcp_text(out)

        elif name == "range_status":
            out = _capture_output(lambda: cmd_status(cfg))
            return _mcp_text(out)

        elif name == "vm_exec":
            user = args.get("user", "pontoon")
            if user == "root" and cfg["services"].get(args["vm"], {}).get("deny_root"):
                return {"content": [{"type": "text", "text": f"error: root exec denied on {args['vm']}"}], "isError": True}
            result = serial_send_recv(
                args["vm"], args["command"],
                timeout_s=args.get("timeout_s", 10),
                user=user,
            )
            return _mcp_text(result)

        elif name == "vm_exec_bg":
            import shlex as _shlex
            user = args.get("user", "pontoon")
            if user == "root" and cfg["services"].get(args["vm"], {}).get("deny_root"):
                return {"content": [{"type": "text", "text": f"error: root exec denied on {args['vm']}"}], "isError": True}
            inner_cmd = args["command"]
            if user and user != "root":
                inner_cmd = f"su {user} -s /bin/sh -c {_shlex.quote(inner_cmd)}"
            bg_cmd = f"({inner_cmd} >/tmp/{args['log_tag']}.log 2>&1) &"
            serial_send_recv(args["vm"], bg_cmd, timeout_s=5, user="root")
            return _mcp_text(f"started background command, logging to /tmp/{args['log_tag']}.log")

        elif name == "vm_tail":
            result = serial_send_recv(
                args["vm"], f"tail -n {args.get('lines', 50)} /tmp/{args['log_tag']}.log",
                timeout_s=10,
            )
            return _mcp_text(result)

        elif name == "vm_inject":
            vm = args["vm"]
            if cfg["services"].get(vm, {}).get("deny_cp"):
                return {"content": [{"type": "text", "text": f"error: file injection denied on {vm}"}], "isError": True}
            share_dir = f"{PONTOON_DIR}/share/{vm}"
            os.makedirs(share_dir, exist_ok=True)
            dest_name = os.path.basename(args["vm_path"])
            shutil.copy2(args["host_path"], os.path.join(share_dir, dest_name))
            serial_send_recv(vm, f"cp /mnt/share/{vm}/{dest_name} {args['vm_path']}", timeout_s=5)
            return _mcp_text(f"injected {args['host_path']} → {vm}:{args['vm_path']}")

        elif name == "vm_logs":
            log_path = vm_log(args["vm"])
            if not os.path.exists(log_path):
                return _mcp_text(f"no log found at {log_path}")
            with open(log_path) as f:
                all_lines = f.readlines()
            return _mcp_text("".join(all_lines[-int(args.get("lines", 50)):]))

        elif name == "vm_console_stream":
            result = serial_read_duration(args["vm"], args.get("duration_s", 5))
            return _mcp_text(result)

        elif name == "network_tcpdump":
            br = f"br-{args['network']}"
            duration_s = args.get("duration_s", 5)
            filt = args.get("filter", "")
            cmd = ["sudo", "tcpdump", "-i", br, "-n", "-c", "200"]
            if filt:
                cmd += filt.split()
            try:
                result = subprocess.run(
                    cmd, capture_output=True, text=True, timeout=duration_s + 2,
                )
                return _mcp_text(result.stdout + result.stderr)
            except subprocess.TimeoutExpired as e:
                output = (e.stdout or b"").decode(errors="replace")
                return _mcp_text(output or "(no packets captured)")

        elif name == "vm_cp":
            vm = args["vm"]
            if cfg["services"].get(vm, {}).get("deny_cp"):
                return {"content": [{"type": "text", "text": f"error: file copy denied on {vm}"}], "isError": True}
            src = args["src"]
            dst = args["dst"]
            share_dir = f"{PONTOON_DIR}/share/{vm}"
            os.makedirs(share_dir, exist_ok=True)
            basename = os.path.basename(src)
            host_dest = os.path.join(share_dir, basename)
            shutil.copy2(src, host_dest)
            is_exec = os.access(src, os.X_OK)
            try:
                cp_cmd = f"cp /mnt/share/{basename} {dst}"
                if is_exec:
                    cp_cmd += f" && chmod +x {dst}"
                serial_send_recv(vm, cp_cmd, timeout_s=10)
            finally:
                try:
                    os.remove(host_dest)
                except OSError:
                    pass
            return _mcp_text(f"copied {src} → {vm}:{dst}")

        elif name == "vm_bulk_exec":
            vms = args["vms"]
            command = args["command"]
            timeout_s = args.get("timeout_s", 10)
            results: dict[str, str] = {}

            def _exec_one(vm_name: str) -> tuple[str, str]:
                try:
                    out = serial_send_recv(vm_name, command, timeout_s=timeout_s)
                    return vm_name, out.strip()
                except Exception as exc:
                    return vm_name, f"error: {exc}"

            with concurrent.futures.ThreadPoolExecutor(max_workers=len(vms)) as pool:
                futures = {pool.submit(_exec_one, vm): vm for vm in vms}
                for fut in concurrent.futures.as_completed(futures):
                    vm_name, out = fut.result()
                    results[vm_name] = out
            return _mcp_text(json.dumps(results, indent=2))

        elif name == "vm_port_probe":
            vm = args["vm"]
            host = args["host"]
            port = int(args["port"])
            timeout_s = args.get("timeout_s", 3)
            probe_cmd = f"nc -w{timeout_s} {host} {port} </dev/null 2>/dev/null; echo $?"
            result = serial_send_recv(vm, probe_cmd, timeout_s=timeout_s + 3)
            exit_code = result.strip().splitlines()[-1] if result.strip() else "1"
            return _mcp_text(json.dumps({"open": exit_code.strip() == "0", "host": host, "port": port}))

        elif name == "vm_restart":
            from pontoon.commands import cmd_restart_vm
            out = _capture_output(lambda: cmd_restart_vm(cfg, args["vm"]))
            return _mcp_text(out)

        elif name == "vm_ps":
            result = serial_send_recv(args["vm"], "ps -o pid,comm,args 2>/dev/null || ps aux", timeout_s=10)
            processes = []
            for line in result.strip().splitlines()[1:]:
                line = line.strip()
                if not line:
                    continue
                parts = line.split(None, 2)
                if len(parts) >= 2:
                    try:
                        pid = int(parts[0])
                    except ValueError:
                        continue
                    processes.append({
                        "pid": pid,
                        "name": parts[1] if len(parts) > 1 else "",
                        "args": parts[2] if len(parts) > 2 else "",
                    })
            return _mcp_text(json.dumps(processes, indent=2))

        elif name == "vm_pkill":
            vm = args["vm"]
            sig = args.get("signal", "TERM")
            kill_cmd = f"kill -{sig} $(pgrep {args['pattern']}) 2>/dev/null; echo $?"
            result = serial_send_recv(vm, kill_cmd, timeout_s=10)
            exit_code = result.strip().splitlines()[-1] if result.strip() else "1"
            return _mcp_text(json.dumps({"success": exit_code.strip() == "0", "pattern": args["pattern"], "signal": sig}))

        else:
            return {"content": [{"type": "text", "text": f"unknown tool: {name}"}], "isError": True}

    except Exception as e:
        return {"content": [{"type": "text", "text": f"error: {e}"}], "isError": True}


def serve_mcp(cfg: dict[str, Any], compose_path: str | None = None) -> None:
    """stdio MCP server — JSON-RPC 2.0."""

    def send(obj: dict[str, Any]) -> None:
        sys.stdout.write(json.dumps(obj) + "\n")
        sys.stdout.flush()

    tools_list = [
        {"name": name, "description": spec["description"], "inputSchema": spec["inputSchema"]}
        for name, spec in TOOLS.items()
    ]

    config_mtime = os.path.getmtime(compose_path) if compose_path else None
    config_stale = False

    for raw_line in sys.stdin:
        raw_line = raw_line.strip()
        if not raw_line:
            continue
        try:
            req = json.loads(raw_line)
        except json.JSONDecodeError:
            continue

        method = req.get("method", "")
        req_id = req.get("id")
        params = req.get("params", {})

        if method == "initialize":
            send({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "pontoon", "version": "0.1.0"},
                },
            })

        elif method == "initialized":
            pass  # notification — no response

        elif method == "tools/list":
            send({"jsonrpc": "2.0", "id": req_id, "result": {"tools": tools_list}})

        elif method == "tools/call":
            if compose_path and not config_stale:
                if os.path.getmtime(compose_path) != config_mtime:
                    config_stale = True
                    sys.stderr.write(f"[pontoon] warning: {compose_path} changed since MCP started — restart to pick up changes\n")
                    sys.stderr.flush()
            tool_name = params.get("name", "")
            tool_args = params.get("arguments", {})
            result = handle_tool_call(tool_name, tool_args, cfg)
            send({"jsonrpc": "2.0", "id": req_id, "result": result})

        elif req_id is not None:
            send({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"method not found: {method}"},
            })
