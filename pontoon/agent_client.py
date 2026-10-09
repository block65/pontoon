"""Host side of the guest exec agent protocol (pontoon/agent/src/proto.rs).

Every byte from the guest is treated as hostile: frame sizes and the bytes
searched for the greeting are bounded, every read has a deadline, and output
goes to a caller-supplied sink that caps what it keeps.
"""

from __future__ import annotations

import secrets
import socket
import struct
import time
from dataclasses import dataclass
from typing import Protocol

HELLO = 1
EXEC = 2
STDOUT = 3
STDERR = 4
EXIT = 5

EXIT_CODE = 0
EXIT_SIGNAL = 1
EXIT_TIMEOUT = 2
EXIT_FAILED = 3

VERSION = b"pontoon-agent/1"
_HEADER = struct.Struct(">BI")
# The agent sends output in chunks of at most 16 KiB.
MAX_FRAME_BYTES = 64 * 1024
# Matches the agent's MAX_REQUEST.
MAX_REQUEST_BYTES = 128 * 1024
# A reconnect can deliver what an earlier connection left queued before the
# greeting; at most this much is skipped looking for it.
HELLO_SCAN_MAX_BYTES = 256 * 1024
RECV_BYTES = 64 * 1024


class AgentUnavailable(ConnectionError):
    """No agent answered. Nothing was sent that could run a command."""


class OutputSink(Protocol):
    def add(self, data: bytes) -> None: ...


@dataclass
class AgentExit:
    kind: int
    value: int
    message: str


def _frame(kind: int, payload: bytes) -> bytes:
    return _HEADER.pack(kind, len(payload)) + payload


def _string(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def exec_request(command: str, user: str, timeout_s: float, env: dict[str, str]) -> bytes:
    timeout_ms = max(0, min(int(timeout_s * 1000), 0xFFFFFFFF))
    payload = struct.pack(">I", timeout_ms) + _string(user.encode()) + _string(command.encode())
    payload += struct.pack(">I", len(env)) + b"".join(_string(f"{k}={v}".encode()) for k, v in env.items())
    if len(payload) > MAX_REQUEST_BYTES:
        raise ValueError(f"command too long for the agent ({len(payload)} bytes, max {MAX_REQUEST_BYTES})")
    return _frame(EXEC, payload)


class AgentConnection:
    """One exec on one connection to a VM's agent port."""

    def __init__(self, sock: socket.socket) -> None:
        self._sock = sock
        self._buf = bytearray()

    def _recv(self, deadline: float) -> bytes:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        self._sock.settimeout(min(remaining, 1.0))
        try:
            data = self._sock.recv(RECV_BYTES)
        except TimeoutError:
            return b""
        if not data:
            raise ConnectionError("agent connection closed")
        return data

    def hello(self, timeout_s: float) -> None:
        """Greet the agent and wait for its echo of a fresh nonce, skipping anything queued before it."""
        nonce = secrets.token_bytes(16)
        expected = _frame(HELLO, VERSION + nonce)
        deadline = time.monotonic() + timeout_s
        try:
            self._sock.sendall(_frame(HELLO, nonce))
            scanned = 0
            window = b""
            while True:
                data = self._recv(deadline)
                scanned += len(data)
                window += data
                at = window.find(expected)
                if at != -1:
                    self._buf += window[at + len(expected) :]
                    return
                if scanned > HELLO_SCAN_MAX_BYTES:
                    raise AgentUnavailable("no agent greeting in what the port sent")
                window = window[-(len(expected) - 1) :]
        except TimeoutError:
            raise AgentUnavailable(f"agent did not answer within {timeout_s:g}s") from None
        except AgentUnavailable:
            raise
        except OSError as e:
            raise AgentUnavailable(str(e)) from None

    def _frame(self, deadline: float) -> tuple[int, bytes]:
        while True:
            if len(self._buf) >= _HEADER.size:
                kind, length = _HEADER.unpack_from(self._buf)
                if kind not in (STDOUT, STDERR, EXIT) or length > MAX_FRAME_BYTES:
                    raise ConnectionError(f"agent sent a malformed frame (kind {kind}, {length} bytes)")
                end = _HEADER.size + length
                if len(self._buf) >= end:
                    payload = bytes(self._buf[_HEADER.size : end])
                    del self._buf[:end]
                    return kind, payload
            self._buf += self._recv(deadline)

    def run(self, request: bytes, out: OutputSink, deadline: float) -> AgentExit:
        """Send an EXEC and stream its output into `out` until its EXIT frame or `deadline`."""
        self._sock.sendall(request)
        while True:
            kind, payload = self._frame(deadline)
            if kind == EXIT:
                if len(payload) < 5:
                    raise ConnectionError("agent sent a short exit frame")
                exit_kind, value = struct.unpack_from(">Bi", payload)
                return AgentExit(exit_kind, value, payload[5:].decode(errors="replace"))
            out.add(payload)


def connect(path: str, timeout_s: float) -> socket.socket:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout_s)
    try:
        s.connect(path)
    except OSError as e:
        s.close()
        raise AgentUnavailable(f"cannot connect to {path}: {e}") from None
    return s
