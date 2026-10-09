"""Host side of the guest exec agent: framing, hostile replies, and the console fallback."""

import os
import socket
import struct
import tempfile
import threading
import time
import tracemalloc

import pytest

from pontoon import agent_client as ac
from pontoon import qemu, serial
from pontoon.serial import serial_exec


def _frame(kind: int, payload: bytes) -> bytes:
    return struct.pack(">BI", kind, len(payload)) + payload


def _exit(kind: int, value: int = 0, message: bytes = b"") -> bytes:
    return _frame(ac.EXIT, struct.pack(">Bi", kind, value) + message)


def _read_frame(conn: socket.socket) -> tuple[int, bytes]:
    def exactly(n: int) -> bytes:
        data = b""
        while len(data) < n:
            chunk = conn.recv(n - len(data))
            if not chunk:
                raise ConnectionError
            data += chunk
        return data

    kind, length = struct.unpack(">BI", exactly(5))
    return kind, exactly(length)


def _parse_exec(payload: bytes) -> dict:
    timeout_ms = struct.unpack_from(">I", payload)[0]
    rest = payload[4:]
    fields = []
    for _ in range(2):
        (n,) = struct.unpack_from(">I", rest)
        fields.append(rest[4 : 4 + n].decode())
        rest = rest[4 + n :]
    (count,) = struct.unpack_from(">I", rest)
    rest = rest[4:]
    env = {}
    for _ in range(count):
        (n,) = struct.unpack_from(">I", rest)
        key, _, value = rest[4 : 4 + n].decode().partition("=")
        env[key] = value
        rest = rest[4 + n :]
    return {"timeout_ms": timeout_ms, "user": fields[0], "command": fields[1], "env": env}


class _FakeAgent:
    """A Unix socket at the VM's agent path; `script(conn, request)` plays the agent after the greeting."""

    def __init__(self, path: str, script, greet: bool = True, preamble: bytes = b""):
        self.requests: list[dict] = []
        self._server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._server.bind(path)
        self._server.listen(1)
        self._server.settimeout(0.1)
        self._script = script
        self._greet = greet
        self._preamble = preamble
        self.stop = threading.Event()
        self._thread = threading.Thread(target=self._run)
        self._thread.start()

    def _run(self):
        while not self.stop.is_set():
            try:
                conn, _ = self._server.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            with conn:
                try:
                    kind, nonce = _read_frame(conn)
                    assert kind == ac.HELLO
                    if not self._greet:
                        self.stop.wait(5)
                        return
                    conn.sendall(self._preamble + _frame(ac.HELLO, ac.VERSION + nonce))
                    kind, payload = _read_frame(conn)
                    assert kind == ac.EXEC
                    request = _parse_exec(payload)
                    self.requests.append(request)
                    self._script(conn, request, self.stop)
                except (ConnectionError, OSError):
                    pass

    def close(self):
        self.stop.set()
        self._thread.join(timeout=5)
        self._server.close()


@pytest.fixture
def agent_dir(monkeypatch):
    with tempfile.TemporaryDirectory(prefix="ag-") as tmp:
        monkeypatch.setitem(qemu._active, "run_dir", tmp)
        monkeypatch.setitem(qemu._active, "state_dir", tmp)
        monkeypatch.setitem(qemu._active, "project", "test")
        monkeypatch.setattr(serial, "_agent_absent", {})
        os.makedirs(qemu.vm_dir("vm"))
        yield tmp


@pytest.fixture
def fake_agent(agent_dir):
    agents = []

    def start(script, **kwargs):
        agent = _FakeAgent(qemu.agent_sock("vm"), script, **kwargs)
        agents.append(agent)
        return agent

    yield start
    for agent in agents:
        agent.close()


def test_exec_streams_both_outputs_and_returns_the_exit_code(fake_agent):
    def script(conn, request, stop):
        conn.sendall(_frame(ac.STDOUT, b"out\n") + _frame(ac.STDERR, b"err\n") + _exit(ac.EXIT_CODE, 3))

    agent = fake_agent(script)
    assert serial_exec("vm", "do it", timeout_s=7, user="pontoon") == ("out\nerr", 3)
    [request] = agent.requests
    assert request["command"] == "do it" and request["user"] == "pontoon"
    assert request["timeout_ms"] == 7000
    assert request["env"]["PAGER"] == "cat"


def test_greeting_is_found_after_bytes_an_earlier_connection_left_queued(fake_agent):
    stale = _frame(ac.STDOUT, b"from before") + b"\x05\x00partial"
    fake_agent(lambda conn, req, stop: conn.sendall(_exit(ac.EXIT_CODE, 0)), preamble=stale)
    assert serial_exec("vm", "true", timeout_s=5, user="root") == ("", 0)


def test_signal_maps_to_shell_status_and_agent_timeout_raises(fake_agent):
    replies = iter([_exit(ac.EXIT_SIGNAL, 9), _exit(ac.EXIT_TIMEOUT), _exit(ac.EXIT_FAILED, 0, b"unknown user")])
    fake_agent(lambda conn, req, stop: conn.sendall(next(replies)))
    assert serial_exec("vm", "x", timeout_s=5, user="root") == ("", 137)
    with pytest.raises(TimeoutError, match="command killed"):
        serial_exec("vm", "x", timeout_s=5, user="root")
    with pytest.raises(RuntimeError, match="unknown user"):
        serial_exec("vm", "x", timeout_s=5, user="nobody")


def test_oversized_frame_is_refused_not_buffered(fake_agent):
    fake_agent(lambda conn, req, stop: conn.sendall(struct.pack(">BI", ac.STDOUT, 0xFFFFFFFF)))
    with pytest.raises(ConnectionError, match="malformed frame"):
        serial_exec("vm", "x", timeout_s=5, user="root")


def test_silent_agent_times_out_on_the_host_deadline(fake_agent, monkeypatch):
    monkeypatch.setattr(serial, "AGENT_REPORT_GRACE_S", 0.2)
    fake_agent(lambda conn, req, stop: stop.wait(5))
    start = time.monotonic()
    with pytest.raises(TimeoutError, match="agent did not report"):
        serial_exec("vm", "x", timeout_s=1, user="root")
    assert time.monotonic() - start < 3


def test_memory_stays_bounded_while_the_agent_streams(fake_agent):
    chunk = _frame(ac.STDOUT, b"0123456789abcde\n" * 1024)
    total = 20 * 1024 * 1024

    def script(conn, request, stop):
        for _ in range(total // (16 * 1024)):
            conn.sendall(chunk)
        conn.sendall(_exit(ac.EXIT_CODE, 0))

    fake_agent(script)
    tracemalloc.start()
    try:
        output, status = serial_exec("vm", "head -c 20M /dev/urandom", timeout_s=30, user="root")
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert status == 0
    assert "bytes of output truncated" in output
    cap = serial.EXEC_OUTPUT_HEAD_BYTES + serial.EXEC_OUTPUT_TAIL_BYTES
    assert peak < 8 * cap, f"peak {peak} bytes traced for {total} bytes of output"


def test_no_answer_falls_back_to_the_console_and_is_remembered(fake_agent, monkeypatch):
    monkeypatch.setattr(serial, "AGENT_HELLO_TIMEOUT_S", 0.3)
    monkeypatch.setattr(serial, "vm_pid", lambda vm: 4242)
    console = []

    def fake_mcp_connect(vm):
        console.append(vm)
        raise ConnectionError("console reached")

    monkeypatch.setattr(serial, "_mcp_connect", fake_mcp_connect)
    fake_agent(lambda conn, req, stop: None, greet=False)
    for _ in range(2):
        with pytest.raises(ConnectionError, match="console reached"):
            serial_exec("vm", "x", timeout_s=5, user="root")
    assert console == ["vm", "vm"]
    assert serial._agent_absent == {"vm": 4242}


def test_missing_agent_port_goes_straight_to_the_console(agent_dir, monkeypatch):
    def fake_mcp_connect(vm):
        raise ConnectionError("console reached")

    monkeypatch.setattr(serial, "_mcp_connect", fake_mcp_connect)
    with pytest.raises(ConnectionError, match="console reached"):
        serial_exec("vm", "x", timeout_s=5, user="root")
