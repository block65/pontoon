"""Serial console I/O: boot token detection and MCP shell protocol."""

from __future__ import annotations

import fcntl
import logging
import os
import re
import secrets
import shlex
import socket
import time
from typing import Any

from pontoon.agent_client import (
    EXIT_CODE,
    EXIT_SIGNAL,
    EXIT_TIMEOUT,
    AgentConnection,
    AgentUnavailable,
    exec_request,
)
from pontoon.agent_client import connect as agent_connect
from pontoon.color import err, good, hi, warn
from pontoon.qemu import (
    agent_sock,
    audit_log,
    console_sock,
    mcp_sock,
    qemu_log,
    read_log_tail,
    scan_log,
    vm_log,
    vm_pid,
)
from pontoon.term import printable

BOOT_TOKEN = "BOOT_COMPLETE_V2"

log = logging.getLogger(__name__)


# ── boot readiness ─────────────────────────────────────────────────────────────


def _read_qemu_log_tail(vm: str, lines: int = 5) -> str:
    path = qemu_log(vm)
    try:
        return read_log_tail(path, lines).strip()
    except OSError:
        return "(no qemu log)"


def wait_ready(vm_names: list[str], timeout: int = 90) -> None:
    """Poll VM log files until all VMs emit BOOT_COMPLETE_V2, failing as soon as one's QEMU exits."""
    ready: set[str] = set()
    deadline = time.time() + timeout
    fds: dict[str, Any] = {}
    carries: dict[str, bytes] = {}

    last_report = time.time()
    try:
        while time.time() < deadline and ready != set(vm_names):
            for vm in set(vm_names) - ready:
                # Detect QEMU crash before wasting the remaining timeout
                if vm_pid(vm) is None:
                    tail = _read_qemu_log_tail(vm)
                    print(
                        f"  {err(f'[{vm}]')} QEMU exited unexpectedly:\n    {tail.replace(chr(10), chr(10) + '    ')}",
                        flush=True,
                    )
                    raise RuntimeError(f"VM {vm!r} QEMU process exited unexpectedly — check {qemu_log(vm)}")

                if vm not in fds:
                    log_path = vm_log(vm)
                    if os.path.exists(log_path):
                        try:
                            fds[vm] = open(log_path, "rb")
                        except OSError:
                            pass

                if vm in fds:
                    try:
                        found, carries[vm] = scan_log(fds[vm], BOOT_TOKEN.encode(), carries.get(vm, b""))
                        if found:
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


def serial_check(vm_name: str, command: str, timeout_s: int = 5) -> bool:
    """Run a command in a VM and return True if exit code is 0."""
    # serial_exec kills a timed-out command; without that, one hung check
    # holds the console and every later check fails behind it.
    try:
        return serial_exec(vm_name, command, timeout_s=timeout_s, user="root")[1] == 0
    except (OSError, TimeoutError):
        return False


def wait_healthy(
    cfg: dict,
    vm_names: list[str],
    timeout: int = 120,
) -> None:
    """Poll healthchecks until all specified VMs are healthy."""
    import threading

    to_check = {
        vm: cfg["services"][vm]["healthcheck"] for vm in vm_names if "healthcheck" in cfg["services"].get(vm, {})
    }
    if not to_check:
        return

    errors: dict[str, str] = {}
    lock = threading.Lock()

    def _check_one(vm: str, hc: dict) -> None:
        start = time.time()
        failures = 0

        # Wait for start_period
        if hc["start_period"] > 0:
            time.sleep(hc["start_period"])

        while time.time() - start < timeout:
            try:
                if serial_check(vm, hc["test"], timeout_s=int(hc["timeout"])):
                    print(f"  {good(f'[{vm}]')} healthy", flush=True)
                    return
            except Exception:
                pass

            failures += 1
            if failures >= hc["retries"]:
                with lock:
                    errors[vm] = f"failed healthcheck after {hc['retries']} retries"
                print(f"  {err(f'[{vm}]')} unhealthy", flush=True)
                return

            time.sleep(hc["interval"])

        with lock:
            errors[vm] = f"healthcheck timed out after {timeout}s"
        print(f"  {err(f'[{vm}]')} healthcheck timeout", flush=True)

    threads = [threading.Thread(target=_check_one, args=(vm, hc)) for vm, hc in to_check.items()]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    if errors:
        names = ", ".join(sorted(errors))
        raise RuntimeError(f"VMs failed healthcheck: {names}")


# ── MCP audit log ──────────────────────────────────────────────────────────────


def _audit_log(vm_name: str, direction: str, content: str) -> None:
    timestamp = time.strftime("%H:%M:%S")
    try:
        with open(audit_log(), "a") as f:
            f.write(f"[{timestamp}] [{vm_name}] {direction} {printable(content.strip())}\n")
    except (OSError, RuntimeError):
        pass


# ── persistent MCP connections ────────────────────────────────────────────────

_mcp_sockets: dict[str, socket.socket] = {}
_mcp_locks: dict[str, int] = {}

MCP_CONNECT_TIMEOUT_S = 5.0
CONSOLE_PROBE_TIMEOUT_S = 2.0
EXEC_TIMEOUT_S = 30
DRAIN_MAX_SECONDS = 1.0
DRAIN_MAX_BYTES = 256 * 1024
# Exec output kept per command. A command can write for its whole timeout,
# and vm_bulk_exec runs one exec per VM at once, so this is what bounds host
# memory on a small router. The start and end of the output are kept; the
# middle is dropped and counted.
EXEC_OUTPUT_HEAD_BYTES = 16 * 1024
EXEC_OUTPUT_TAIL_BYTES = 48 * 1024
# Console output kept per vm_console_stream read, which a noisy guest can fill
# for as long as the caller asks. Same total as exec, weighted to the tail
# because the newest output is what a log read is for; the head keeps what the
# console was saying when the read began.
CONSOLE_READ_HEAD_BYTES = 4 * 1024
CONSOLE_READ_TAIL_BYTES = 60 * 1024


def _drain(s: socket.socket, until: bytes | None = None, max_seconds: float | None = None) -> tuple[int, bool]:
    """Read and discard pending data, bounded by wall time and bytes.

    Stops at the first quiet interval, or with `until` waits through quiet
    intervals for that marker. Returns (bytes read, marker seen). A VM
    streaming continuously on its console never goes quiet, so the caps are
    what guarantee this returns.
    """
    start = time.time()
    deadline = start + (DRAIN_MAX_SECONDS if max_seconds is None else max_seconds)
    seen = 0
    tail = b""
    try:
        while time.time() < deadline and seen < DRAIN_MAX_BYTES:
            try:
                chunk = s.recv(4096)
            except TimeoutError:
                if until is None:
                    break
                continue
            if not chunk:
                break
            seen += len(chunk)
            if until is not None:
                window = tail + chunk
                if until in window:
                    return seen, True
                tail = window[-len(until) :]
        else:
            log.debug("drain hit its cap after %.2fs, %d bytes", time.time() - start, seen)
    except OSError:
        pass
    return seen, False


class _CappedOutput:
    """Command output bounded to a head and a tail, counting what falls between."""

    def __init__(self, head_bytes: int, tail_bytes: int):
        self._head_cap = head_bytes
        self._tail_cap = tail_bytes
        self.head = bytearray()
        self.tail = bytearray()
        self.dropped = 0

    def add(self, data: bytes) -> None:
        room = self._head_cap - len(self.head)
        if room > 0:
            self.head += data[:room]
            data = data[room:]
        self.tail += data
        excess = len(self.tail) - self._tail_cap
        if excess > 0:
            del self.tail[:excess]
            self.dropped += excess

    def text(self) -> str:
        head = self.head.decode(errors="replace")
        tail = self.tail.decode(errors="replace")
        if self.dropped:
            return f"{head}\n[pontoon: {self.dropped} bytes of output truncated]\n{tail}"
        return head + tail


def _await_sentinel(s: socket.socket, sentinel: str, deadline: float, out: _CappedOutput | None) -> int | None:
    """Read until `sentinel:<status>` arrives or the deadline passes.

    Returns the exit status, or None on timeout. Output before the sentinel
    goes to `out` (discarded if None). Each chunk is searched together with
    only the few bytes before it that could start a split sentinel, so time
    and memory stay flat however much the command writes.
    """
    # The trailing non-digit makes a status split across reads wait for its last digit.
    pattern = re.compile(re.escape(sentinel.encode()) + rb":(\d+)\D")
    carry_len = len(sentinel) + 8
    pending = b""
    while time.time() < deadline:
        try:
            chunk = s.recv(4096)
        except TimeoutError:
            continue
        if not chunk:
            raise ConnectionError("console connection closed unexpectedly")
        window = pending + chunk
        match = pattern.search(window)
        if match:
            if out is not None:
                out.add(window[: match.start()])
            return int(match.group(1))
        if out is not None:
            out.add(window[:-carry_len])
        pending = window[-carry_len:]
    return None


def _marker(kind: str) -> str:
    """A marker the guest cannot predict, so guest output cannot forge one."""
    return f"__PONTOON_{kind}_{time.time_ns()}_{secrets.token_hex(16)}__"


def _probe(s: socket.socket, timeout_s: float) -> tuple[int, bool]:
    """Ask the guest shell to echo a marker. Returns (bytes read, answered).

    The quotes split the marker so an echoed command line cannot match it.
    """
    marker = _marker("PROBE")
    s.sendall(f'echo "{marker[:10]}""{marker[10:]}"\n'.encode())
    return _drain(s, until=marker.encode(), max_seconds=timeout_s)


def _console_busy(vm_name: str, cause: str, channel: str = "console") -> ConnectionError:
    return ConnectionError(f"{channel} busy: another pontoon process holds {vm_name}'s {channel} ({cause})")


def _lock_channel(vm_name: str, sock_path: str, channel: str) -> int:
    """Take this process's claim on a VM's console or agent port, waiting up to the connect timeout.

    The chardev serves one client and parks the next in its listen backlog,
    where connect() succeeds and the command then waits out the whole exec
    timeout. An flock beside the socket makes pontoon processes queue for
    the console, and refuse by holder pid, instead of racing into that
    backlog. The kernel drops it when the holder exits, however it exits.
    """
    path = sock_path + ".lock"
    try:
        fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o666)
    except PermissionError:
        # Created by another user (e.g. under sudo); a read-only fd still locks.
        fd = os.open(path, os.O_RDONLY)
    start = time.time()
    deadline = start + MCP_CONNECT_TIMEOUT_S
    contended = False
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            break
        except BlockingIOError:
            holder = os.pread(fd, 32, 0).decode(errors="replace").strip()
            who = f"pid {holder}" if holder.isdigit() else "another process"
            if time.time() >= deadline:
                os.close(fd)
                log.debug(
                    "%s: %s lock still held by %s after %.2fs, giving up", vm_name, channel, who, time.time() - start
                )
                raise _console_busy(
                    vm_name, f"lock held by {who} for over {MCP_CONNECT_TIMEOUT_S:g}s", channel
                ) from None
            if not contended:
                log.debug("%s: %s lock held by %s, waiting", vm_name, channel, who)
                contended = True
            time.sleep(0.1)
    log.debug("%s: %s lock acquired in %.2fs", vm_name, channel, time.time() - start)
    try:
        os.ftruncate(fd, 0)
        os.pwrite(fd, f"{os.getpid()}\n".encode(), 0)
    except OSError:
        pass
    return fd


def _mcp_open(vm_name: str) -> socket.socket:
    """Connect to a VM's MCP chardev and configure its shell."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(MCP_CONNECT_TIMEOUT_S)
    start = time.time()
    try:
        s.connect(mcp_sock(vm_name))
    except (TimeoutError, BlockingIOError) as e:
        # A timeout makes the socket non-blocking, and Linux reports a full
        # AF_UNIX accept queue as EAGAIN rather than ever timing out.
        s.close()
        cause = (
            f"connect timed out after {MCP_CONNECT_TIMEOUT_S:g}s"
            if isinstance(e, TimeoutError)
            else "connect refused: accept queue full"
        )
        log.debug("%s: console %s", vm_name, cause)
        raise _console_busy(vm_name, cause) from None
    except OSError:
        s.close()
        raise
    # connect() returning says nothing about QEMU having accepted; the
    # warmup and probe below are what show a shell is on the other end.
    log.debug("%s: console connected in %.2fs", vm_name, time.time() - start)
    s.settimeout(0.1)

    try:
        # Wait for shell to be ready, then set up the environment once
        s.sendall(b"\n")
        warmup_deadline = time.time() + CONSOLE_PROBE_TIMEOUT_S
        got_data = False
        while time.time() < warmup_deadline:
            try:
                chunk = s.recv(4096)
                if not chunk:
                    break
                got_data = True
            except TimeoutError:
                if got_data:
                    break
                s.sendall(b"\n")

        # Configure shell once: disable echo, set PATH and TERM.
        # HOME is set per-command based on user (root→/root, others→/home/$user).
        setup = f"stty -echo; export TERM=dumb PATH=/mnt/share/{vm_name}:/usr/local/bin:/usr/sbin:/sbin:/usr/bin:/bin\n"
        s.sendall(setup.encode())
        seen, answered = _probe(s, CONSOLE_PROBE_TIMEOUT_S)
    except OSError:
        s.close()
        raise
    log.debug(
        "%s: shell warmup output=%s, probe answered=%s (%d bytes), ready check %.2fs",
        vm_name,
        got_data,
        answered,
        seen,
        time.time() - start,
    )

    if not (got_data or seen or answered):
        # connect() also succeeds into the listen backlog of a chardev that
        # already has a client, so total silence is the only sign of a holder
        # outside the lock (another tool, an older pontoon). Nothing but the
        # warmup and setup lines has been queued, so a late accept is harmless.
        s.close()
        raise ConnectionError(
            f"console unresponsive: {vm_name} sent nothing in {2 * CONSOLE_PROBE_TIMEOUT_S:g}s "
            "(held by another client, or the guest shell is not running)"
        )
    return s


def _mcp_connect(vm_name: str) -> socket.socket:
    """Return a persistent MCP socket, reconnecting if needed.

    On first connect, configures the shell environment once (stty, PATH,
    TERM) so per-command overhead is minimal. The console lock is held for
    as long as the connection stays cached.
    """
    s = _mcp_sockets.get(vm_name)
    if s is not None:
        # Probe: non-blocking peek to detect dead connections
        try:
            s.setblocking(False)
            try:
                data = s.recv(1, socket.MSG_PEEK)
                if data == b"":
                    raise OSError("EOF")
            except BlockingIOError:
                pass  # no pending data — connection is alive
            finally:
                s.settimeout(0.1)
            return s
        except OSError:
            log.debug("%s: cached console is dead, reconnecting", vm_name)
            mcp_disconnect(vm_name)

    lock_fd = _lock_channel(vm_name, mcp_sock(vm_name), "console")
    try:
        s = _mcp_open(vm_name)
    except BaseException:
        os.close(lock_fd)
        raise
    _mcp_sockets[vm_name] = s
    _mcp_locks[vm_name] = lock_fd
    return s


def mcp_disconnect(vm_name: str) -> None:
    """Close a cached MCP connection (e.g. when a VM is stopped)."""
    s = _mcp_sockets.pop(vm_name, None)
    if s is not None:
        try:
            s.close()
        except OSError:
            pass
    lock_fd = _mcp_locks.pop(vm_name, None)
    if lock_fd is not None:
        os.close(lock_fd)


def mcp_disconnect_all() -> None:
    """Close all cached MCP connections."""
    for vm_name in list(_mcp_sockets):
        mcp_disconnect(vm_name)


# ── guest exec agent ──────────────────────────────────────────────────────────

# An agent answers at once; a guest without one (its own init, an initrd built
# before the agent) never does, and pays this once per QEMU before the console.
AGENT_HELLO_TIMEOUT_S = 2.0
# How long past the command's timeout, which the agent enforces, the host waits for its report.
AGENT_REPORT_GRACE_S = 5.0
# What the console shell's exec environment adds to the guest's.
AGENT_EXEC_ENV = {"PAGER": "cat", "TERM": "dumb"}
# Timeout for a command that only starts something in the background.
FIRE_FORGET_TIMEOUT_S = 5

# vm → pid of its QEMU whose guest did not answer on the agent port.
_agent_absent: dict[str, int] = {}


def _agent_exec(vm_name: str, command: str, timeout_s: float, user: str) -> tuple[str, int]:
    """Run a command through the VM's exec agent. Returns (output, exit status).

    Raises AgentUnavailable, before anything could have run, when the
    console must be used instead.
    """
    path = agent_sock(vm_name)
    if not os.path.exists(path):
        raise AgentUnavailable(f"no agent port at {path}")
    pid = vm_pid(vm_name)
    if pid is not None and _agent_absent.get(vm_name) == pid:
        raise AgentUnavailable("agent did not answer this boot")
    request = exec_request(command, user or "root", timeout_s, AGENT_EXEC_ENV)
    out = _CappedOutput(EXEC_OUTPUT_HEAD_BYTES, EXEC_OUTPUT_TAIL_BYTES)
    start = time.monotonic()
    lock_fd = _lock_channel(vm_name, path, "agent")
    try:
        sock = agent_connect(path, MCP_CONNECT_TIMEOUT_S)
        try:
            conn = AgentConnection(sock)
            try:
                conn.hello(AGENT_HELLO_TIMEOUT_S)
            except AgentUnavailable:
                if pid is not None:
                    _agent_absent[vm_name] = pid
                raise
            try:
                result = conn.run(request, out, time.monotonic() + timeout_s + AGENT_REPORT_GRACE_S)
            except TimeoutError:
                raise TimeoutError(f"vm_exec timeout after {timeout_s}s on {vm_name}: agent did not report") from None
        finally:
            sock.close()
    finally:
        os.close(lock_fd)

    received = len(out.head) + len(out.tail) + out.dropped
    log.debug(
        "%s: agent exit kind=%d value=%d after %.2fs, %d bytes",
        vm_name,
        result.kind,
        result.value,
        time.monotonic() - start,
        received,
    )
    output = out.text().rstrip("\n")
    _audit_log(vm_name, "RES", output)
    if result.kind == EXIT_CODE:
        return output, result.value
    if result.kind == EXIT_SIGNAL:
        return output, 128 + result.value
    if result.kind == EXIT_TIMEOUT:
        raise TimeoutError(f"vm_exec timeout after {timeout_s}s on {vm_name}: command killed")
    raise RuntimeError(f"{vm_name}: {result.message or 'agent could not run the command'}")


# ── serial console interaction ─────────────────────────────────────────────────


def serial_send_recv(vm_name: str, command: str, timeout_s: int = EXEC_TIMEOUT_S, user: str = "pontoon") -> str:
    """Send a command to a VM via the MCP serial channel and return its output, whatever its exit status."""
    return serial_exec(vm_name, command, timeout_s=timeout_s, user=user)[0]


def serial_exec(vm_name: str, command: str, timeout_s: int = EXEC_TIMEOUT_S, user: str = "pontoon") -> tuple[str, int]:
    """Run a command in a VM through its exec agent, or the MCP serial channel without one.

    Returns (output, exit status).
    """
    _audit_log(vm_name, "REQ", command)
    try:
        return _agent_exec(vm_name, command, timeout_s, user)
    except AgentUnavailable as e:
        log.debug("%s: %s; using the console", vm_name, e)

    sentinel = _marker("END")

    s = _mcp_connect(vm_name)
    _drain(s)

    # The MCP channel is a tty, so tools such as psql would open a pager and
    # wait for keys that never come. A subshell also keeps an `exit` in the
    # command from killing the console's root shell.
    home = f"/home/{user}" if user and user != "root" else "/root"
    inner = f'(export HOME={home} PAGER=cat; {command}) </dev/null; echo "{sentinel}:$?"'
    if user and user != "root":
        full_cmd = f"su {user} -s /bin/sh -c {shlex.quote(inner)}\n"
    else:
        full_cmd = f"{inner}\n"

    try:
        s.sendall(full_cmd.encode())
    except (BrokenPipeError, ConnectionResetError, OSError):
        # Connection died — drop it so next call reconnects
        mcp_disconnect(vm_name)
        raise

    out = _CappedOutput(EXEC_OUTPUT_HEAD_BYTES, EXEC_OUTPUT_TAIL_BYTES)
    start = time.time()
    log.debug("%s: command sent, waiting up to %ds for sentinel", vm_name, timeout_s)

    try:
        status = _await_sentinel(s, sentinel, start + timeout_s, out)
    except ConnectionError as e:
        mcp_disconnect(vm_name)
        raise ConnectionError(f"MCP connection to {vm_name} closed unexpectedly") from e
    except KeyboardInterrupt:
        print(f"\n[pontoon] sending interrupt to {vm_name}...", flush=True)
        s.sendall(b"\x03")
        time.sleep(0.5)
        raise

    received = len(out.head) + len(out.tail) + out.dropped
    if status is not None:
        # Filter CPR (Cursor Position Report) escape sequences
        output = re.sub(r"\x1b\[\d+;\d+R", "", out.text())
        # Strip echoed command if echo leaked through
        # (the echoed line contains the sentinel echo command)
        first_nl = output.find("\n")
        if first_nl != -1 and sentinel in output[:first_nl]:
            output = output[first_nl + 1 :]
        output = output.strip()
        log.debug("%s: sentinel after %.2fs, %d bytes, %d dropped", vm_name, time.time() - start, received, out.dropped)
        _audit_log(vm_name, "RES", output)
        return output, status

    log.debug("%s: no sentinel after %ds, %d bytes received", vm_name, timeout_s, received)

    # Timeout — kill the hung command.  Ctrl-C alone won't work if the
    # process trapped SIGINT or is in an uninterruptible state.
    drain_start = time.time()
    try:
        s.sendall(b"\x03")
        time.sleep(0.2)
        # Kill all direct children of this shell, preserving the shell itself
        s.sendall(b"kill -9 $(ps -o pid,ppid | awk -v me=$$ '$2==me{print $1}') 2>/dev/null\n")
        time.sleep(0.2)
        # The probe's reply also tells a slow command apart from a console
        # nobody is answering, which look identical until now.
        seen, answered = _probe(s, CONSOLE_PROBE_TIMEOUT_S)
    except (BrokenPipeError, ConnectionResetError, OSError):
        log.debug("%s: console connection lost during post-timeout drain", vm_name)
        mcp_disconnect(vm_name)
        raise TimeoutError(f"vm_exec timeout after {timeout_s}s on {vm_name}: console connection lost") from None

    log.debug(
        "%s: post-timeout drain %.2fs, %d bytes, probe answered=%s",
        vm_name,
        time.time() - drain_start,
        seen,
        answered,
    )
    if answered:
        cause = "command still running, interrupted"
    elif seen:
        cause = "guest still writing after interrupt, shell did not answer"
    else:
        # Nothing came back at all; reconnect next time rather than reuse it.
        mcp_disconnect(vm_name)
        cause = "console unresponsive, shell did not answer"
    raise TimeoutError(f"vm_exec timeout after {timeout_s}s on {vm_name}: {cause}")


def serial_fire_forget(vm_name: str, command: str, user: str = "root") -> None:
    """Send a command to a VM without waiting for output or a sentinel.

    Used for background commands where we don't need (or want) to track
    completion — the command is backgrounded with & and we just need the
    shell to receive it.
    """
    _audit_log(vm_name, "BG", command)
    try:
        _agent_exec(vm_name, command, FIRE_FORGET_TIMEOUT_S, user)
        return
    except AgentUnavailable as e:
        log.debug("%s: %s; using the console", vm_name, e)

    s = _mcp_connect(vm_name)
    _drain(s)

    if user and user != "root":
        command = f"su {user} -s /bin/sh -c {shlex.quote(command)}"
    full_cmd = f"{command}\n"

    try:
        s.sendall(full_cmd.encode())
    except (BrokenPipeError, ConnectionResetError, OSError):
        mcp_disconnect(vm_name)
        raise

    # Give the shell a moment to parse and background the command,
    # then drain any job-control output ([1] 1234) so it doesn't
    # pollute the next serial_send_recv call.
    time.sleep(0.2)
    _drain(s)


def serial_read_duration(vm_name: str, duration_s: int) -> str:
    """Read raw output from the primary console socket for a fixed duration."""
    sock_path = console_sock(vm_name)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.connect(sock_path)
        s.settimeout(0.1)
        out = _CappedOutput(CONSOLE_READ_HEAD_BYTES, CONSOLE_READ_TAIL_BYTES)
        deadline = time.time() + duration_s
        while time.time() < deadline:
            try:
                chunk = s.recv(4096)
                if not chunk:
                    break
                out.add(chunk)
            except TimeoutError:
                pass
        return out.text()
