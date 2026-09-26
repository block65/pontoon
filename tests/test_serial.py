"""Tests for bounded console draining and the busy-console connect path."""

import os
import select
import socket
import subprocess
import tempfile
import threading
import time

import pytest

from pontoon import serial
from pontoon.mcp import handle_tool_call
from pontoon.serial import _drain, _mcp_connect, mcp_disconnect_all, serial_read_duration, serial_send_recv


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
    monkeypatch.setattr(serial, "PONTOON_DIR", str(tmp_path))
    monkeypatch.setattr(serial, "_mcp_sockets", {})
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
        self._server.settimeout(5)
        self._stop = threading.Event()
        self._proc: subprocess.Popen | None = None
        self._thread = threading.Thread(target=self._run)
        self._thread.start()

    def _run(self):
        try:
            conn, _ = self._server.accept()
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
        monkeypatch.setattr(serial, "PONTOON_DIR", tmp)
        monkeypatch.setattr(serial, "_mcp_sockets", {})
        guest = _PtyGuest(sock_path, tmp)
        try:
            yield "guest"
        finally:
            mcp_disconnect_all()
            guest.close()


def test_exec_runs_command_on_pty_guest(pty_guest):
    assert serial_send_recv(pty_guest, "echo hello", timeout_s=5, user="root") == "hello"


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
