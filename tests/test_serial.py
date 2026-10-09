"""Tests for bounded console draining and the busy-console connect path."""

import os
import re
import select
import socket
import string
import subprocess
import sys
import tempfile
import threading
import time
import tracemalloc

import pytest

from pontoon import cli, qemu, serial
from pontoon.mcp import handle_tool_call
from pontoon.serial import (
    _drain,
    _mcp_connect,
    mcp_disconnect,
    mcp_disconnect_all,
    serial_exec,
    serial_read_duration,
    serial_send_recv,
)


def _quiet_pair():
    a, b = socket.socketpair()
    a.settimeout(0.1)
    return a, b


class _Chatter:
    """Peer that writes to a socket until stopped."""

    def __init__(self, sock: socket.socket):
        self._sock = sock
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run)
        self._sock.settimeout(0.1)

    def _run(self):
        payload = b"x" * 1024
        while not self._stop.is_set():
            try:
                self._sock.sendall(payload)
            except (TimeoutError, OSError):
                continue

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._stop.set()
        self._thread.join(timeout=5)
        self._sock.close()


def test_drain_returns_on_quiet_socket():
    reader, peer = _quiet_pair()
    with reader, peer:
        start = time.time()
        _drain(reader)
        assert time.time() - start < 0.5


def test_drain_consumes_pending_then_exits():
    reader, peer = _quiet_pair()
    with reader, peer:
        peer.sendall(b"[1] 1234\n")
        start = time.time()
        _drain(reader)
        assert time.time() - start < 0.5
        with pytest.raises(TimeoutError):
            reader.recv(64)


def test_drain_returns_on_closed_peer():
    reader, peer = _quiet_pair()
    with reader:
        peer.close()
        start = time.time()
        _drain(reader)
        assert time.time() - start < 0.5


def test_drain_stops_on_continuously_writing_peer():
    reader, peer = _quiet_pair()
    with reader:
        with _Chatter(peer):
            start = time.time()
            _drain(reader)
            elapsed = time.time() - start
        assert elapsed < serial.DRAIN_MAX_SECONDS + 0.5


def test_drain_wall_clock_cap_applies_without_byte_cap(monkeypatch):
    monkeypatch.setattr(serial, "DRAIN_MAX_BYTES", 1 << 62)
    reader, peer = _quiet_pair()
    with reader:
        with _Chatter(peer):
            start = time.time()
            _drain(reader)
            elapsed = time.time() - start
        assert serial.DRAIN_MAX_SECONDS <= elapsed < serial.DRAIN_MAX_SECONDS + 0.5


def test_drain_byte_cap_applies_without_wall_clock_cap(monkeypatch):
    monkeypatch.setattr(serial, "DRAIN_MAX_SECONDS", 3600.0)
    monkeypatch.setattr(serial, "DRAIN_MAX_BYTES", 4096)
    reader, peer = _quiet_pair()
    with reader:
        with _Chatter(peer):
            start = time.time()
            _drain(reader)
            elapsed = time.time() - start
        assert elapsed < 1.0


def test_read_duration_returns_buffer_on_peer_eof(tmp_path, monkeypatch):
    sock_path = str(tmp_path / "console.sock")
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(sock_path)
    server.listen(1)

    def _serve():
        conn, _ = server.accept()
        conn.sendall(b"login: ")
        conn.close()

    monkeypatch.setattr(serial, "console_sock", lambda name: sock_path)
    thread = threading.Thread(target=_serve)
    thread.start()
    try:
        start = time.time()
        out = serial_read_duration("eof-vm", 10)
        elapsed = time.time() - start
    finally:
        thread.join(timeout=5)
        server.close()

    assert out == "login: "
    assert elapsed < 1.0


def test_read_duration_memory_stays_bounded_while_guest_streams(tmp_path, monkeypatch):
    sock_path = str(tmp_path / "console.sock")
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(sock_path)
    server.listen(1)
    # An odd period keeps the pattern from lining up with recv sizes or the caps,
    # so any misplaced byte in the head or tail shows up as a mismatch.
    block = _random_text(64 * 1024 + 7)
    sent = [0]
    stop = threading.Event()

    def _serve():
        conn, _ = server.accept()
        conn.settimeout(0.1)
        with conn:
            while not stop.is_set():
                try:
                    sent[0] += conn.send(block)
                except TimeoutError:
                    continue
                except OSError:
                    return

    def stream(start: int, end: int) -> bytes:
        return bytes(block[i % len(block)] for i in range(start, end))

    monkeypatch.setattr(serial, "console_sock", lambda name: sock_path)
    thread = threading.Thread(target=_serve)
    thread.start()
    tracemalloc.start()
    try:
        output = serial_read_duration("noisy-vm", 1)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
        stop.set()
        thread.join(timeout=5)
        server.close()

    head, tail = serial.CONSOLE_READ_HEAD_BYTES, serial.CONSOLE_READ_TAIL_BYTES
    cap = head + tail
    assert sent[0] > 20 * cap, f"guest only wrote {sent[0]} bytes; the cap was never exercised"
    assert peak < 4 * cap, f"peak {peak} bytes traced after the guest wrote {sent[0]}"
    match = re.search(r"\n\[pontoon: (\d+) bytes of output truncated\]\n", output)
    assert match, "no truncation marker"
    dropped = int(match.group(1))
    received = head + dropped + tail
    assert received <= sent[0]
    assert output[: match.start()] == stream(0, head).decode()
    assert output[match.end() :] == stream(head + dropped, received).decode()


def _busy_console(tmp_path, monkeypatch, vm_name):
    """Bind a unix socket whose accept queue is already full.

    listen(0) lets one connection queue; a second connect blocks in the
    kernel exactly as it does against a QEMU chardev that already has a
    client.
    """
    sock_path = str(tmp_path / f"{vm_name}.sock")
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(sock_path)
    server.listen(0)
    squatter = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    squatter.connect(sock_path)

    monkeypatch.setattr(serial, "mcp_sock", lambda name: sock_path)
    monkeypatch.setattr(serial, "MCP_CONNECT_TIMEOUT_S", 0.5)
    # The MCP audit log is written into the active project's runtime dir.
    monkeypatch.setitem(qemu._active, "run_dir", str(tmp_path))
    monkeypatch.setitem(qemu._active, "state_dir", str(tmp_path))
    monkeypatch.setattr(serial, "_mcp_sockets", {})
    monkeypatch.setattr(serial, "_mcp_locks", {})
    return server, squatter


def test_mcp_connect_reports_busy_console(tmp_path, monkeypatch):
    server, squatter = _busy_console(tmp_path, monkeypatch, "busy-vm")
    with server, squatter:
        start = time.time()
        with pytest.raises(ConnectionError) as excinfo:
            _mcp_connect("busy-vm")
        elapsed = time.time() - start

    assert str(excinfo.value).startswith("console busy: another pontoon process holds busy-vm's console (")
    assert elapsed < serial.MCP_CONNECT_TIMEOUT_S + 1.0


def test_mcp_connect_missing_socket_still_raises(tmp_path, monkeypatch):
    monkeypatch.setattr(serial, "mcp_sock", lambda name: str(tmp_path / "absent.sock"))
    monkeypatch.setattr(serial, "_mcp_sockets", {})
    with pytest.raises(FileNotFoundError):
        _mcp_connect("absent-vm")


def test_busy_message_reaches_mcp_tool_result(tmp_path, monkeypatch):
    server, squatter = _busy_console(tmp_path, monkeypatch, "busy-vm")
    cfg = {"services": {"busy-vm": {}}}
    with server, squatter:
        result = handle_tool_call("vm_exec", {"vm": "busy-vm", "command": "true"}, cfg)

    assert result["isError"]
    assert "console busy: another pontoon process holds busy-vm's console" in result["content"][0]["text"]


def test_non_vm_tools_work_while_a_console_is_busy(tmp_path, monkeypatch):
    server, squatter = _busy_console(tmp_path, monkeypatch, "busy-vm")
    cfg = {"services": {"busy-vm": {}}}
    with server, squatter:
        helo = handle_tool_call("helo", {}, cfg)
        topology = handle_tool_call("topology_get", {}, cfg)

    assert not helo.get("isError")
    assert not topology.get("isError")
    assert "busy-vm" in topology["content"][0]["text"]


class _PtyGuest:
    """Serve one client an interactive sh on a pty, as the guest init does on hvc0.

    A pty rather than a pipe so Ctrl-C is delivered as SIGINT by the line
    discipline, matching what the post-timeout interrupt relies on.
    """

    def __init__(self, sock_path: str, home: str):
        self._home = home
        self._server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._server.bind(sock_path)
        self._server.listen(1)
        self._server.settimeout(0.1)
        self._stop = threading.Event()
        self._proc: subprocess.Popen | None = None
        self._thread = threading.Thread(target=self._run)
        self._thread.start()

    def _run(self):
        while True:
            try:
                conn, _ = self._server.accept()
                break
            except TimeoutError:
                # Some tests never connect; keep close() from waiting on accept.
                if self._stop.is_set():
                    return
            except OSError:
                return
        master, slave = os.openpty()
        env = {"PATH": os.environ["PATH"], "HOME": self._home, "PS1": "$ ", "HISTFILE": "/dev/null"}
        self._proc = subprocess.Popen(
            ["setsid", "-c", "sh", "-i"], stdin=slave, stdout=slave, stderr=slave, env=env, cwd=self._home
        )
        os.close(slave)
        conn.settimeout(0.1)
        try:
            while not self._stop.is_set():
                ready, _, _ = select.select([conn, master], [], [], 0.1)
                if conn in ready:
                    data = conn.recv(4096)
                    if not data:
                        break
                    os.write(master, data)
                if master in ready:
                    data = os.read(master, 4096)
                    if not data:
                        break
                    self._send(conn, data)
        except OSError:
            pass
        finally:
            conn.close()
            os.close(master)

    def _send(self, conn: socket.socket, data: bytes):
        # A client that pauses reading must stall the shell, not drop the connection.
        while data and not self._stop.is_set():
            try:
                data = data[conn.send(data) :]
            except TimeoutError:
                continue

    def close(self):
        self._stop.set()
        if self._proc is not None:
            self._proc.kill()
            self._proc.wait(timeout=5)
        self._thread.join(timeout=5)
        self._server.close()


@pytest.fixture
def pty_guest(monkeypatch):
    # Short directory: AF_UNIX paths are capped near 108 bytes.
    with tempfile.TemporaryDirectory(prefix="pt-") as tmp:
        sock_path = os.path.join(tmp, "guest-mcp.sock")
        monkeypatch.setattr(serial, "mcp_sock", lambda name: sock_path)
        monkeypatch.setitem(qemu._active, "run_dir", tmp)
        monkeypatch.setitem(qemu._active, "state_dir", tmp)
        monkeypatch.setattr(serial, "_mcp_sockets", {})
        monkeypatch.setattr(serial, "_mcp_locks", {})
        guest = _PtyGuest(sock_path, tmp)
        try:
            yield "guest"
        finally:
            mcp_disconnect_all()
            guest.close()


def test_exec_runs_command_on_pty_guest(pty_guest):
    assert serial_send_recv(pty_guest, "echo hello", timeout_s=5, user="root") == "hello"


def test_exec_returns_guest_exit_status(pty_guest):
    assert serial_exec(pty_guest, "echo out; (exit 3)", timeout_s=5, user="root") == ("out", 3)
    assert serial_exec(pty_guest, "false", timeout_s=5, user="root") == ("", 1)
    assert serial_exec(pty_guest, "echo ok", timeout_s=5, user="root") == ("ok", 0)


def _exec_compose(tmp_path):
    compose = tmp_path / "pontoon.yml"
    compose.write_text(
        "networks:\n  lan:\n    subnet: 10.0.0.0/24\n"
        "services:\n  guest:\n    layers: [base]\n    networks:\n      lan:\n        ipv4_address: 10.0.0.2\n"
    )
    return compose


def test_cli_exec_exits_with_guest_exit_status(pty_guest, monkeypatch, capsys, tmp_path):
    argv = ["pontoon", "-f", str(_exec_compose(tmp_path)), "exec", "--user", "root", pty_guest]
    monkeypatch.setattr(sys, "argv", [*argv, "echo out; (exit 7)"])
    with pytest.raises(SystemExit) as excinfo:
        cli.main()
    assert excinfo.value.code == 7
    assert capsys.readouterr().out == "out\n"

    monkeypatch.setattr(sys, "argv", [*argv, "echo fine"])
    cli.main()
    assert capsys.readouterr().out == "fine\n"


def test_mcp_vm_exec_reports_nonzero_exit_status(pty_guest):
    cfg = {"services": {pty_guest: {}}}
    failed = handle_tool_call("vm_exec", {"vm": pty_guest, "command": "echo out; (exit 4)", "user": "root"}, cfg)
    assert failed["content"][0]["text"] == "out\n[exit status 4]"
    assert not failed.get("isError")
    silent = handle_tool_call("vm_exec", {"vm": pty_guest, "command": "false", "user": "root"}, cfg)
    assert silent["content"][0]["text"] == "[exit status 1]"
    ok = handle_tool_call("vm_exec", {"vm": pty_guest, "command": "echo out", "user": "root"}, cfg)
    assert ok["content"][0]["text"] == "out"


def test_exec_timeout_returns_while_guest_streams_through_interrupt(pty_guest):
    # The loop runs in the shell itself with SIGINT ignored, so neither the
    # Ctrl-C nor the kill of child processes stops the output.
    serial_send_recv(pty_guest, "true", timeout_s=5, user="root")
    start = time.time()
    with pytest.raises(TimeoutError) as excinfo:
        serial_send_recv(pty_guest, "trap '' INT; while :; do echo spam; done", timeout_s=1, user="root")
    elapsed = time.time() - start
    assert elapsed < 1 + 0.4 + serial.CONSOLE_PROBE_TIMEOUT_S + 1.0
    assert "guest still writing after interrupt" in str(excinfo.value)


def test_exec_timeout_reports_running_command(pty_guest):
    start = time.time()
    with pytest.raises(TimeoutError) as excinfo:
        serial_send_recv(pty_guest, "sleep 30", timeout_s=1, user="root")
    elapsed = time.time() - start
    assert str(excinfo.value) == "vm_exec timeout after 1s on guest: command still running, interrupted"
    assert elapsed < 1 + 0.4 + serial.CONSOLE_PROBE_TIMEOUT_S + 1.0
    # The interrupt left the shell usable for the next command.
    assert serial_send_recv(pty_guest, "echo after", timeout_s=5, user="root") == "after"


def test_exec_timeout_reports_unresponsive_console(pty_guest):
    # The shell stops itself, so nothing reads the console any more.
    with pytest.raises(TimeoutError) as excinfo:
        serial_send_recv(pty_guest, "kill -STOP $$", timeout_s=1, user="root")
    assert str(excinfo.value) == "vm_exec timeout after 1s on guest: console unresponsive, shell did not answer"
    assert "guest" not in serial._mcp_sockets


def test_drain_until_marker_spans_chunk_boundary():
    reader, peer = _quiet_pair()
    with reader, peer:
        peer.sendall(b"noise __PONTOON_PRO")
        threading.Timer(0.3, peer.sendall, args=(b"BE_1__ trailing",)).start()
        seen, found = _drain(reader, until=b"__PONTOON_PROBE_1__", max_seconds=2.0)
    assert found
    assert seen >= len(b"noise __PONTOON_PROBE_1__")


def test_drain_until_marker_gives_up_at_wall_clock():
    reader, peer = _quiet_pair()
    with reader, peer:
        start = time.time()
        seen, found = _drain(reader, until=b"never", max_seconds=0.5)
        elapsed = time.time() - start
    assert (seen, found) == (0, False)
    assert 0.5 <= elapsed < 1.0


_HOLD_LOCK = """
import fcntl, os, sys, time
fd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT, 0o666)
fcntl.flock(fd, fcntl.LOCK_EX)
os.write(fd, str(os.getpid()).encode())
print("held", flush=True)
time.sleep(float(sys.argv[2]))
"""


def _hold_console_lock(vm_name: str, seconds: float) -> subprocess.Popen:
    """Hold a VM's console lock from a separate process, as a second pontoon would."""
    proc = subprocess.Popen(
        [sys.executable, "-c", _HOLD_LOCK, serial.mcp_sock(vm_name) + ".lock", str(seconds)],
        stdout=subprocess.PIPE,
        text=True,
    )
    assert proc.stdout.readline() == "held\n"
    return proc


def _lock_is_free(vm_name: str) -> bool:
    probe = "import fcntl, os, sys; fcntl.flock(os.open(sys.argv[1], os.O_RDONLY), fcntl.LOCK_EX | fcntl.LOCK_NB)"
    result = subprocess.run([sys.executable, "-c", probe, serial.mcp_sock(vm_name) + ".lock"], capture_output=True)
    return result.returncode == 0


def test_locked_console_fails_fast_naming_the_holder(pty_guest, monkeypatch):
    monkeypatch.setattr(serial, "MCP_CONNECT_TIMEOUT_S", 0.5)
    holder = _hold_console_lock(pty_guest, 30)
    try:
        start = time.time()
        with pytest.raises(ConnectionError) as excinfo:
            serial_send_recv(pty_guest, "true", timeout_s=5, user="root")
        elapsed = time.time() - start
    finally:
        holder.kill()
        holder.wait()
    assert str(excinfo.value) == (
        f"console busy: another pontoon process holds guest's console (lock held by pid {holder.pid} for over 0.5s)"
    )
    assert elapsed < 1.0


def test_console_lock_queues_behind_a_short_holder(pty_guest):
    holder = _hold_console_lock(pty_guest, 0.5)
    try:
        assert serial_send_recv(pty_guest, "echo queued", timeout_s=5, user="root") == "queued"
    finally:
        holder.wait(timeout=5)


def test_console_lock_held_while_cached_and_released_on_disconnect(pty_guest):
    serial_send_recv(pty_guest, "true", timeout_s=5, user="root")
    assert not _lock_is_free(pty_guest)
    mcp_disconnect(pty_guest)
    assert _lock_is_free(pty_guest)


def test_connect_into_chardev_backlog_reports_unresponsive(tmp_path, monkeypatch):
    # A listener that never accepts: connect() succeeds into its backlog, as
    # it does against a chardev whose client is not a pontoon process.
    sock_path = str(tmp_path / "held-mcp.sock")
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(sock_path)
    server.listen(1)
    monkeypatch.setattr(serial, "mcp_sock", lambda name: sock_path)
    monkeypatch.setattr(serial, "CONSOLE_PROBE_TIMEOUT_S", 0.3)
    monkeypatch.setattr(serial, "_mcp_sockets", {})
    monkeypatch.setattr(serial, "_mcp_locks", {})
    with server:
        start = time.time()
        with pytest.raises(ConnectionError) as excinfo:
            _mcp_connect("held")
        elapsed = time.time() - start
    assert str(excinfo.value).startswith("console unresponsive: held sent nothing in 0.6s")
    assert elapsed < 0.6 + 0.5
    assert serial._mcp_sockets == {}
    assert serial._mcp_locks == {}
    assert _lock_is_free("held")


def test_cli_exec_fails_fast_on_locked_console(pty_guest, monkeypatch, capsys, tmp_path):
    compose = tmp_path / "pontoon.yml"
    compose.write_text(
        "networks:\n  lan:\n    subnet: 10.0.0.0/24\n"
        "services:\n  guest:\n    layers: [base]\n    networks:\n      lan:\n        ipv4_address: 10.0.0.2\n"
    )
    monkeypatch.setattr(serial, "MCP_CONNECT_TIMEOUT_S", 0.5)
    monkeypatch.setattr(sys, "argv", ["pontoon", "-f", str(compose), "exec", pty_guest, "true"])
    holder = _hold_console_lock(pty_guest, 30)
    try:
        start = time.time()
        with pytest.raises(SystemExit) as excinfo:
            cli.main()
        elapsed = time.time() - start
    finally:
        holder.kill()
        holder.wait()
    assert excinfo.value.code == cli.EXEC_FAILED_STATUS
    assert capsys.readouterr().err.startswith("error: console busy: another pontoon process holds guest's console")
    assert elapsed < 1.0


class _ScriptedConsole:
    """Guest end of a cached console: reads one exec command, then runs `script`.

    `script(conn, sentinel, stop)` writes whatever the command would print.
    """

    def __init__(self, monkeypatch, vm_name: str, script):
        host, self._conn = socket.socketpair()
        host.settimeout(0.1)
        self._conn.settimeout(0.1)
        monkeypatch.setattr(serial, "_mcp_sockets", {vm_name: host})
        monkeypatch.setattr(serial, "_mcp_locks", {})
        self._script = script
        self.stop = threading.Event()
        self._thread = threading.Thread(target=self._run)

    def _run(self):
        line = b""
        while b"\n" not in line and not self.stop.is_set():
            try:
                line += self._conn.recv(4096)
            except TimeoutError:
                continue
        match = re.search(rb"__PONTOON_END_\w+?__", line)
        if match:
            self._script(self._conn, match.group().decode(), self.stop)

    def send(self, data: bytes):
        # A host that stops reading must stall the guest, not wedge the test.
        while data and not self.stop.is_set():
            try:
                data = data[self._conn.send(data) :]
            except TimeoutError:
                continue

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self.stop.set()
        self._thread.join(timeout=5)
        mcp_disconnect_all()
        self._conn.close()


def _random_text(n: int) -> bytes:
    alphabet = string.ascii_letters.encode() + b"0123456789 \n"
    return bytes(alphabet[b % len(alphabet)] for b in os.urandom(n))


_EXEC_CAP = serial.EXEC_OUTPUT_HEAD_BYTES + serial.EXEC_OUTPUT_TAIL_BYTES


def test_exec_memory_stays_bounded_while_guest_streams_until_timeout(monkeypatch):
    monkeypatch.setitem(qemu._active, "run_dir", tempfile.gettempdir())
    monkeypatch.setitem(qemu._active, "state_dir", tempfile.gettempdir())
    monkeypatch.setattr(serial, "CONSOLE_PROBE_TIMEOUT_S", 0.3)
    payload = _random_text(64 * 1024)
    sent = [0]
    console: _ScriptedConsole

    def stream(conn, sentinel, stop):
        while not stop.is_set():
            console.send(payload)
            sent[0] += len(payload)

    with _ScriptedConsole(monkeypatch, "vm", stream) as console:
        tracemalloc.start()
        try:
            start = time.time()
            with pytest.raises(TimeoutError) as excinfo:
                serial_send_recv("vm", "yes", timeout_s=2, user="root")
            elapsed = time.time() - start
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()

    assert "guest still writing after interrupt" in str(excinfo.value)
    assert sent[0] > 20 * _EXEC_CAP, f"guest only wrote {sent[0]} bytes; the cap was never exercised"
    assert peak < 3 * _EXEC_CAP, f"peak {peak} bytes traced after the guest wrote {sent[0]}"
    assert elapsed < 2 + 0.4 + serial.CONSOLE_PROBE_TIMEOUT_S + 1.0


def test_exec_finds_split_sentinel_after_output_past_the_cap(monkeypatch):
    monkeypatch.setitem(qemu._active, "run_dir", tempfile.gettempdir())
    monkeypatch.setitem(qemu._active, "state_dir", tempfile.gettempdir())
    total = 20 * _EXEC_CAP + int.from_bytes(os.urandom(2), "big")
    body = b"<" + _random_text(total - 2) + b">"
    cut = 1 + int.from_bytes(os.urandom(1), "big") % 20
    console: _ScriptedConsole

    def emit(conn, sentinel, stop):
        for i in range(0, len(body), 3001):
            console.send(body[i : i + 3001])
        tail = f"{sentinel}:0\n".encode()
        console.send(tail[:cut])
        time.sleep(0.3)
        console.send(tail[cut:])

    with _ScriptedConsole(monkeypatch, "vm", emit) as console:
        tracemalloc.start()
        try:
            output = serial_send_recv("vm", "cat big", timeout_s=10, user="root")
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()

    head, tail = serial.EXEC_OUTPUT_HEAD_BYTES, serial.EXEC_OUTPUT_TAIL_BYTES
    dropped = total - head - tail
    expected = f"{body[:head].decode()}\n[pontoon: {dropped} bytes of output truncated]\n{body[-tail:].decode()}"
    assert output == expected, f"total={total} cut={cut}"
    assert peak < 6 * _EXEC_CAP, f"peak {peak} bytes traced for {total} bytes of output"


def test_exec_output_under_the_cap_is_returned_whole(monkeypatch):
    monkeypatch.setitem(qemu._active, "run_dir", tempfile.gettempdir())
    monkeypatch.setitem(qemu._active, "state_dir", tempfile.gettempdir())
    body = b"<" + _random_text(_EXEC_CAP - 2) + b">"
    console: _ScriptedConsole

    def emit(conn, sentinel, stop):
        console.send(body + f"{sentinel}:0\n".encode())

    with _ScriptedConsole(monkeypatch, "vm", emit) as console:
        assert serial_send_recv("vm", "cat file", timeout_s=5, user="root") == body.decode()


def test_guest_cannot_forge_the_exec_sentinel(monkeypatch):
    monkeypatch.setitem(qemu._active, "run_dir", tempfile.gettempdir())
    monkeypatch.setitem(qemu._active, "state_dir", tempfile.gettempdir())
    # What a guest knowing the clock could print before its real exit status.
    now = time.time()
    forged = "".join(
        f"__PONTOON_END_{guess}__:0\n" for guess in (int(now), int(now) + 1, time.time_ns(), int(now * 1e9) + 1)
    )
    console: _ScriptedConsole

    def emit(conn, sentinel, stop):
        console.send(f"{forged}{sentinel}:5\n".encode())

    with _ScriptedConsole(monkeypatch, "vm", emit) as console:
        assert serial_exec("vm", "false", timeout_s=5, user="root") == (forged.strip(), 5)


def test_sentinel_status_split_across_reads():
    reader, peer = _quiet_pair()
    with reader, peer:
        peer.sendall(b"out\n__PONTOON_END_1__:1")
        threading.Timer(0.3, peer.sendall, args=(b"27\n",)).start()
        out = serial._CappedOutput(64, 64)
        status = serial._await_sentinel(reader, "__PONTOON_END_1__", time.time() + 2, out)
    assert status == 127
    assert out.text() == "out\n"


def _wait_ready_on(monkeypatch, log, between_polls=None) -> None:
    """Run wait_ready for one VM whose log is `log`, calling `between_polls` instead of sleeping."""
    monkeypatch.setattr(serial, "vm_log", lambda name: str(log))
    monkeypatch.setattr(serial, "vm_pid", lambda name: 4242)
    polls = iter(between_polls or [])

    def sleep(_seconds):
        step = next(polls, None)
        if step is not None:
            step()
        else:
            time.sleep(0.01)

    monkeypatch.setattr(
        serial, "time", type("_Clock", (), {"time": staticmethod(time.time), "sleep": staticmethod(sleep)})
    )
    serial.wait_ready(["vm"], timeout=2)


def test_wait_ready_finds_a_boot_token_split_across_reads(tmp_path, monkeypatch, capsys):
    token = serial.BOOT_TOKEN.encode()
    log = tmp_path / "vm.log"
    log.write_bytes(b"booting...\n" + token[:5])

    def finish_line():
        with open(log, "ab") as f:
            f.write(token[5:] + b"\n")

    _wait_ready_on(monkeypatch, log, [finish_line])
    assert "ready (1/1)" in capsys.readouterr().out


def test_wait_ready_memory_does_not_grow_with_the_log(tmp_path, monkeypatch, capsys):
    log = tmp_path / "vm.log"
    noise = b"guest console noise " + b"z" * 100 + b"\n"
    with open(log, "wb") as f:
        for _ in range(200):
            f.write(noise * 1000)
        f.write(serial.BOOT_TOKEN.encode() + b"\n")
    assert log.stat().st_size > 100 * qemu.LOG_SCAN_CHUNK_BYTES

    tracemalloc.start()
    try:
        _wait_ready_on(monkeypatch, log)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert "ready (1/1)" in capsys.readouterr().out
    assert peak < 4 * qemu.LOG_SCAN_CHUNK_BYTES, f"peak {peak} bytes traced for a {log.stat().st_size} byte log"
