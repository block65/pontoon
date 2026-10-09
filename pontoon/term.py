"""Guest output made safe for the host's terminal."""

from __future__ import annotations

import re

# C0 controls but newline and tab, DEL, and C1 controls.
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def printable(text: str) -> str:
    """`text` with each control character a terminal would act on shown as a `\\xNN` escape."""
    return _CONTROL.sub(lambda m: f"\\x{ord(m.group()):02x}", text.replace("\r\n", "\n"))


_ESC = 0x1B
# OSC, DCS, SOS, PM and APC: strings that set the title or clipboard, query the terminal, or pass through it.
_STRING_OPENERS = frozenset(b"]PX^_")
# BEL ends an OSC; CAN and SUB abort any string.
_STRING_ENDS = frozenset(b"\x07\x18\x1a")
_TEXT, _AFTER_ESC, _STRING, _STRING_ESC = range(4)


class ConsoleFilter:
    """Drops control strings from an interactive console's output, across reads.

    CSI sequences and other escapes pass, so line editing, colours and
    full-screen programs in the guest still work.
    """

    def __init__(self) -> None:
        self._state = _TEXT

    def feed(self, data: bytes) -> bytes:
        if self._state == _TEXT and _ESC not in data:
            return data
        out = bytearray()
        for b in data:
            if self._state == _STRING_ESC:
                # ESC \ ends the string; ESC anything else ends it and starts a new escape.
                self._state = _TEXT if b == 0x5C else _AFTER_ESC
                if b == 0x5C:
                    continue
            if self._state == _TEXT:
                if b == _ESC:
                    self._state = _AFTER_ESC
                else:
                    out.append(b)
            elif self._state == _AFTER_ESC:
                if b in _STRING_OPENERS:
                    self._state = _STRING
                elif b != _ESC:
                    out += bytes((_ESC, b))
                    self._state = _TEXT
                else:
                    out.append(_ESC)
            elif b == _ESC:
                self._state = _STRING_ESC
            elif b in _STRING_ENDS:
                self._state = _TEXT
        return bytes(out)
