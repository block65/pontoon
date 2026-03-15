"""Minimal ANSI colour helpers — only emits codes when stdout is a TTY."""

from __future__ import annotations

import sys

_TTY = sys.stdout.isatty()

_RESET  = "\033[0m"  if _TTY else ""
GREEN   = "\033[32m" if _TTY else ""
YELLOW  = "\033[33m" if _TTY else ""
RED     = "\033[31m" if _TTY else ""
CYAN    = "\033[36m" if _TTY else ""
BOLD    = "\033[1m"  if _TTY else ""
RESET   = _RESET


def good(s: str) -> str:
    return f"{GREEN}{s}{RESET}"


def warn(s: str) -> str:
    return f"{YELLOW}{s}{RESET}"


def err(s: str) -> str:
    return f"{RED}{s}{RESET}"


def hi(s: str) -> str:
    return f"{CYAN}{s}{RESET}"


def bold(s: str) -> str:
    return f"{BOLD}{s}{RESET}"
