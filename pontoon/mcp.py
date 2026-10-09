"""MCP server: stdio JSON-RPC 2.0 with VM control tools."""

from __future__ import annotations

import concurrent.futures
import io
import json
import os
import shlex
import shutil
import stat
import sys
from typing import Any

from pontoon.compose import resolve_vm
from pontoon.paths import sudo_ids
from pontoon.qemu import read_log_tail, remove_share_entry, running_vms, share_dir, vm_log
from pontoon.serial import EXEC_TIMEOUT_S, serial_exec, serial_fire_forget, serial_read_duration, serial_send_recv

TOOLS: dict[str, dict[str, Any]] = {
    "helo": {
        "description": "Test MCP server connectivity and return version info",
        "inputSchema": {"type": "object", "properties": {}},
    },
    "vm_helo": {
        "description": "Test connectivity to a VM's MCP shell. Returns ok or error.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "vm": {
                    "type": "string",
                    "description": "VM IP address or hostname",
                    "oneOf": [{"format": "ipv4"}, {"format": "hostname"}],
                },
            },
            "required": ["vm"],
        },
    },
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
            "Run a shell command inside a VM, by default as the unprivileged 'pontoon' user. "
            "Returns its output, with '[exit status N]' appended when it fails. "
            "Use vm_exec_bg for long-running commands."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "vm": {
                    "type": "string",
                    "description": "VM IP address or hostname",
                    "oneOf": [{"format": "ipv4"}, {"format": "hostname"}],
                },
                "command": {"type": "string", "description": "Shell command to run"},
                "timeout_s": {"type": "integer", "default": EXEC_TIMEOUT_S},
                "user": {
                    "type": "string",
                    "default": "pontoon",
                    "description": "User to run command as. Default 'pontoon' (unprivileged). Use 'root' only for operations that require it, such as changing interfaces, routes or firewall rules, or running tcpdump.",
                },
            },
            "required": ["vm", "command"],
        },
    },
    "vm_exec_bg": {
        "description": "Run a long-running command inside a VM in the background as the unprivileged 'pontoon' user. Output is written to /tmp/<log_tag>.log inside the VM. Use vm_tail to read it.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "vm": {
                    "type": "string",
                    "description": "VM IP address or hostname",
                    "oneOf": [{"format": "ipv4"}, {"format": "hostname"}],
                },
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
                "vm": {
                    "type": "string",
                    "description": "VM IP address or hostname",
                    "oneOf": [{"format": "ipv4"}, {"format": "hostname"}],
                },
                "log_tag": {"type": "string"},
                "lines": {"type": "integer", "default": 50},
            },
            "required": ["vm", "log_tag"],
        },
    },
    "vm_logs": {
        "description": "Read the last N lines of a VM's console log from the HOST. Does not exec into the VM.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "vm": {
                    "type": "string",
                    "description": "VM IP address or hostname",
                    "oneOf": [{"format": "ipv4"}, {"format": "hostname"}],
                },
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
                "vm": {
                    "type": "string",
                    "description": "VM IP address or hostname",
                    "oneOf": [{"format": "ipv4"}, {"format": "hostname"}],
                },
                "duration_s": {"type": "integer", "default": 5},
            },
            "required": ["vm"],
        },
    },
    "vm_cp": {
        "description": "Copy a file from the project directory into a VM via the 9p share",
        "inputSchema": {
            "type": "object",
            "properties": {
                "vm": {
                    "type": "string",
                    "description": "VM IP address or hostname",
                    "oneOf": [{"format": "ipv4"}, {"format": "hostname"}],
                },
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
                "vm": {
                    "type": "string",
                    "description": "VM IP address or hostname",
                    "oneOf": [{"format": "ipv4"}, {"format": "hostname"}],
                },
                "pattern": {"type": "string"},
                "signal": {"type": "string", "default": "TERM"},
            },
            "required": ["vm", "pattern"],
        },
    },
}


def _redact_vm_names(cfg: dict[str, Any], text: str) -> str:
    """Replace VM names with generic labels to prevent topology leaks."""
    for vm_name in cfg["services"]:
        text = text.replace(vm_name, "vm")
    return text


def _mcp_text(text: str) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": text}]}


def _mcp_error(text: str) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": text}], "isError": True}


def _resolve_vm_arg(cfg: dict[str, Any], name_or_ip: str) -> tuple[str | None, dict[str, Any] | None]:
    """Resolve a vm arg (name or IP).

    Returns (vm_name, error_response).  If error_response is not None,
    return it directly to the caller.
    """
    vm_name = resolve_vm(cfg, name_or_ip)
    if vm_name is None:
        return None, _mcp_error(f"error: unknown VM or IP {name_or_ip!r}")
    return vm_name, None


def _topology_without_secrets(cfg: dict[str, Any]) -> dict[str, Any]:
    """The config with each environment's values blanked, keeping the variable names."""
    services = {}
    for vm_name, svc in cfg.get("services", {}).items():
        svc = {k: v for k, v in svc.items() if k != "env_file"}
        if "environment" in svc:
            svc["environment"] = dict.fromkeys(svc["environment"] or {}, "")
        services[vm_name] = svc
    return {**cfg, "services": services}


def _copy_into_share(src: str, dest: str) -> bool:
    """Copy a host file to `dest` in a VM's share, never following a link the guest planted there.

    Returns whether `src` is executable.
    """
    remove_share_entry(dest)
    with open(src, "rb", opener=lambda p, f: os.open(p, f | os.O_NOFOLLOW)) as fin:
        st = os.fstat(fin.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{src} is not a regular file")
        fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, st.st_mode & 0o777)
        with os.fdopen(fd, "wb") as fout:
            ids = sudo_ids()
            if ids:
                os.fchown(fout.fileno(), *ids)
            shutil.copyfileobj(fin, fout)
    return bool(st.st_mode & 0o111)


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

    hide_tools = set(cfg.get("defaults", {}).get("mcp", {}).get("hide_tools", []))
    if name in hide_tools:
        return {"content": [{"type": "text", "text": f"error: tool {name!r} is disabled"}], "isError": True}

    try:
        if name == "helo":
            from pontoon import __version__

            alive = len(running_vms(list(cfg.get("services", {}))))
            total = len(cfg.get("services", {}))
            return _mcp_text(
                json.dumps(
                    {
                        "status": "ok",
                        "version": __version__,
                        "vms": f"{alive}/{total} running",
                    }
                )
            )

        elif name == "vm_helo":
            vm, err = _resolve_vm_arg(cfg, args["vm"])
            if err:
                return err
            try:
                result = serial_send_recv(vm, "echo ok", timeout_s=5, user="root")
                return _mcp_text(json.dumps({"status": "ok", "vm": args["vm"]}))
            except Exception as e:
                return _mcp_error(f"error: VM {args['vm']} not responding: {e}")

        elif name == "topology_get":
            return _mcp_text(json.dumps(_topology_without_secrets(cfg), indent=2))

        elif name == "range_up":
            out = _capture_output(lambda: cmd_up(cfg))
            if hide_tools:
                out = _redact_vm_names(cfg, out)
            return _mcp_text(out)

        elif name == "range_down":
            out = _capture_output(lambda: cmd_down(cfg))
            if hide_tools:
                out = _redact_vm_names(cfg, out)
            return _mcp_text(out)

        elif name == "range_status":
            out = _capture_output(lambda: cmd_status(cfg))
            if hide_tools:
                out = _redact_vm_names(cfg, out)
            return _mcp_text(out)

        elif name == "vm_exec":
            vm, err = _resolve_vm_arg(cfg, args["vm"])
            if err:
                return err
            user = args.get("user", "pontoon")
            result, status = serial_exec(
                vm,
                args["command"],
                timeout_s=args.get("timeout_s", EXEC_TIMEOUT_S),
                user=user,
            )
            if status:
                # A failing command is a result, not a tool error: its output is still the answer.
                result = f"{result}\n[exit status {status}]" if result else f"[exit status {status}]"
            return _mcp_text(result)

        elif name == "vm_exec_bg":
            vm, err = _resolve_vm_arg(cfg, args["vm"])
            if err:
                return err
            user = args.get("user", "pontoon")
            inner_cmd = args["command"]
            log_path = shlex.quote(f"/tmp/{args['log_tag']}.log")
            # Check the binary exists before backgrounding (best-effort,
            # don't block if console is wedged)
            bin_name = inner_cmd.split()[0] if inner_cmd.strip() else ""
            try:
                check = serial_send_recv(
                    vm,
                    f"command -v {shlex.quote(bin_name)} >/dev/null 2>&1 && echo ok || echo missing",
                    timeout_s=3,
                    user=user,
                )
                if "missing" in check:
                    return _mcp_error(f"error: {bin_name!r} not found on VM")
            except (TimeoutError, ConnectionError, OSError):
                pass  # console may be wedged — try anyway
            bg_cmd = f"setsid sh -c {shlex.quote(inner_cmd)} </dev/null >{log_path} 2>&1 &"
            try:
                serial_fire_forget(vm, bg_cmd, user=user)
            except (TimeoutError, ConnectionError, OSError) as e:
                return _mcp_error(f"error: failed to send command to VM: {e}")
            return _mcp_text(f"started background command, log: /tmp/{args['log_tag']}.log (use vm_tail to read)")

        elif name == "vm_tail":
            vm, err = _resolve_vm_arg(cfg, args["vm"])
            if err:
                return err
            log_file = shlex.quote(f"/tmp/{args['log_tag']}.log")
            result = serial_send_recv(
                vm,
                f"if [ -f {log_file} ]; then tail -n {int(args.get('lines', 50))} {log_file}; else echo error: {log_file} not found; fi",
                timeout_s=10,
            )
            return _mcp_text(result)

        elif name == "vm_logs":
            vm, err = _resolve_vm_arg(cfg, args["vm"])
            if err:
                return err
            log_path = vm_log(vm)
            if not os.path.exists(log_path):
                return _mcp_text(f"no log found at {log_path}")
            return _mcp_text(read_log_tail(log_path, int(args.get("lines", 50))))

        elif name == "vm_console_stream":
            vm, err = _resolve_vm_arg(cfg, args["vm"])
            if err:
                return err
            result = serial_read_duration(vm, args.get("duration_s", 5))
            return _mcp_text(result)

        elif name == "vm_cp":
            vm, err = _resolve_vm_arg(cfg, args["vm"])
            if err:
                return err
            src = args["src"]
            dst = shlex.quote(args["dst"])
            base = os.path.realpath(cfg["_base"])
            real_src = os.path.realpath(os.path.join(base, src))
            if os.path.commonpath([base, real_src]) != base:
                return _mcp_error(f"error: {src} is outside the project directory {base}")
            share = share_dir(vm)
            os.makedirs(share, exist_ok=True)
            basename = os.path.basename(real_src)
            host_dest = os.path.join(share, basename)
            is_exec = _copy_into_share(real_src, host_dest)
            try:
                cp_cmd = f"cp {shlex.quote('/mnt/share/' + basename)} {dst}"
                if is_exec:
                    cp_cmd += f" && chmod +x {dst}"
                serial_send_recv(vm, cp_cmd, timeout_s=10, user="root")
            finally:
                remove_share_entry(host_dest)
            return _mcp_text(f"copied {src} → {vm}:{dst}")

        elif name == "vm_bulk_exec":
            raw_vms = args["vms"]
            if isinstance(raw_vms, str):
                try:
                    raw_vms = json.loads(raw_vms)
                except (json.JSONDecodeError, TypeError):
                    raw_vms = [raw_vms]
            # Resolve all VM IPs/names upfront, keep caller's key for response
            resolved: list[tuple[str, str]] = []  # (caller_key, vm_name)
            for v in raw_vms:
                vm, err = _resolve_vm_arg(cfg, v)
                if err:
                    return err
                resolved.append((v, vm))
            command = args["command"]
            timeout_s = args.get("timeout_s", 10)
            results: dict[str, str] = {}

            def _exec_one(caller_key: str, vm_name: str) -> tuple[str, str]:
                try:
                    out = serial_send_recv(vm_name, command, timeout_s=timeout_s)
                    return caller_key, out.strip()
                except Exception as exc:
                    return caller_key, f"error: {exc}"

            with concurrent.futures.ThreadPoolExecutor(max_workers=len(resolved)) as pool:
                futures = [pool.submit(_exec_one, key, vm) for key, vm in resolved]
                for fut in concurrent.futures.as_completed(futures):
                    key, out = fut.result()
                    results[key] = out
            return _mcp_text(json.dumps(results, indent=2))

        elif name == "vm_restart":
            from pontoon.commands import cmd_restart

            vm, err = _resolve_vm_arg(cfg, args["vm"])
            if err:
                return err
            out = _capture_output(lambda: cmd_restart(cfg, [vm]))
            return _mcp_text(out)

        elif name == "vm_ps":
            vm, err = _resolve_vm_arg(cfg, args["vm"])
            if err:
                return err
            result = serial_send_recv(vm, "ps -o pid,comm,args 2>/dev/null || ps aux", timeout_s=10)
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
                    processes.append(
                        {
                            "pid": pid,
                            "name": parts[1] if len(parts) > 1 else "",
                            "args": parts[2] if len(parts) > 2 else "",
                        }
                    )
            return _mcp_text(json.dumps(processes, indent=2))

        elif name == "vm_pkill":
            vm, err = _resolve_vm_arg(cfg, args["vm"])
            if err:
                return err
            sig = args.get("signal", "TERM")
            kill_cmd = f"kill {shlex.quote('-' + sig)} $(pgrep {shlex.quote(args['pattern'])}) 2>/dev/null; echo $?"
            result = serial_send_recv(vm, kill_cmd, timeout_s=10)
            exit_code = result.strip().splitlines()[-1] if result.strip() else "1"
            return _mcp_text(
                json.dumps({"success": exit_code.strip() == "0", "pattern": args["pattern"], "signal": sig})
            )

        else:
            return {"content": [{"type": "text", "text": f"unknown tool: {name}"}], "isError": True}

    except Exception as e:
        return {"content": [{"type": "text", "text": f"error: {e}"}], "isError": True}


def serve_mcp(cfg: dict[str, Any], compose_path: str | None = None) -> None:
    """stdio MCP server — JSON-RPC 2.0."""
    from pontoon import __version__

    def send(obj: dict[str, Any]) -> None:
        sys.stdout.write(json.dumps(obj) + "\n")
        sys.stdout.flush()

    hide_tools = set(cfg.get("defaults", {}).get("mcp", {}).get("hide_tools", []))

    tools_list = [
        {"name": name, "description": spec["description"], "inputSchema": spec["inputSchema"]}
        for name, spec in TOOLS.items()
        if name not in hide_tools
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
            send(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "pontoon", "version": __version__},
                    },
                }
            )

        elif method == "initialized":
            pass  # notification — no response

        elif method == "tools/list":
            send({"jsonrpc": "2.0", "id": req_id, "result": {"tools": tools_list}})

        elif method == "tools/call":
            if compose_path and not config_stale:
                if os.path.getmtime(compose_path) != config_mtime:
                    config_stale = True
                    sys.stderr.write(
                        f"[pontoon] warning: {compose_path} changed since MCP started — restart to pick up changes\n"
                    )
                    sys.stderr.flush()
            tool_name = params.get("name", "")
            tool_args = params.get("arguments", {})
            result = handle_tool_call(tool_name, tool_args, cfg)
            send({"jsonrpc": "2.0", "id": req_id, "result": result})

        elif req_id is not None:
            send(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"method not found: {method}"},
                }
            )
