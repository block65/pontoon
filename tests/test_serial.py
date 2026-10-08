"""Tests for bounded console draining and the busy-console connect path."""

import socket
import threading
import time

import pytest

from pontoon import qemu, serial
from pontoon.mcp import handle_tool_call
from pontoon.serial import _drain, _mcp_connect, serial_read_duration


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
    # The MCP audit log is written into the active project's runtime dir.
    monkeypatch.setitem(qemu._active, "run_dir", str(tmp_path))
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
