"""Tests for keeping guest output from driving the host's terminal."""

import pytest

from pontoon import commands, serial
from pontoon.term import ConsoleFilter, printable

# Window title, clipboard write (OSC 52), a DCS request and an APC, as a guest could send them.
TITLE = b"\x1b]0;owned\x07"
CLIPBOARD = b"\x1b]52;c;ZWNobyBvd25lZA==\x1b\\"
DCS = b"\x1bP$qm\x1b\\"
APC = b"\x1b_payload\x1b\\"


def test_printable_escapes_controls_but_keeps_lines_and_tabs():
    text = "ok\tcol\r\nnext\x1b[2J\x1b]0;t\x07\rspoof\x9b31m\x7f\n"
    assert printable(text) == "ok\tcol\nnext\\x1b[2J\\x1b]0;t\\x07\\x0dspoof\\x9b31m\\x7f\n"


def test_printable_keeps_unicode_text():
    assert printable("café → ✓\n") == "café → ✓\n"


def _feed_bytewise(data: bytes) -> bytes:
    f = ConsoleFilter()
    return b"".join(f.feed(data[i : i + 1]) for i in range(len(data)))


@pytest.mark.parametrize("feed", [lambda d: ConsoleFilter().feed(d), _feed_bytewise], ids=["whole", "bytewise"])
def test_console_filter_drops_control_strings_and_keeps_line_editing(feed):
    editing = b"\x1b[1;32mroot\x1b[0m:~# ls\x1b[K\r\n\x1b[6n\x1b7\x1b8\x1bM"
    data = b"a" + TITLE + b"b" + CLIPBOARD + b"c" + DCS + b"d" + APC + editing
    assert feed(data) == b"abcd" + editing


def test_console_filter_ends_a_string_at_any_new_escape():
    # xterm ends an OSC at an ESC that does not form ST; what follows is a normal escape.
    assert ConsoleFilter().feed(b"\x1b]0;t\x1b[31mred") == b"\x1b[31mred"


@pytest.mark.parametrize("abort", [b"\x18", b"\x1a"])
def test_console_filter_ends_a_string_at_can_or_sub(abort):
    assert ConsoleFilter().feed(b"\x1bPdata" + abort + b"after") == b"after"


def test_logs_escape_guest_console_output(tmp_path, monkeypatch, capsys):
    log = tmp_path / "console.log"
    log.write_bytes(b"boot\r\n" + TITLE + b"\x1b[2Jhello\r\n")
    monkeypatch.setattr(commands, "vm_log", lambda vm: str(log))
    commands.cmd_logs({"services": {"vm": {}}}, ["vm"], lines=10)
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\x07" not in out
    assert out == "boot\n\\x1b]0;owned\\x07\\x1b[2Jhello\n"


def test_audit_log_escapes_guest_output(tmp_path, monkeypatch):
    # The audit log is what `watch` tails in a pane and `logs` follows.
    audit = tmp_path / "mcp-audit.log"
    monkeypatch.setattr(serial, "audit_log", lambda: str(audit))
    serial._audit_log("vm", "RES", "out" + TITLE.decode() + "\nmore")
    assert audit.read_text().endswith("] [vm] RES out\\x1b]0;owned\\x07\nmore\n")
