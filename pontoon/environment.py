"""Compose-style variables: `${VAR}` interpolation, dotenv files, and each service's environment."""

from __future__ import annotations

import os
import re
import sys
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

Lookup = Callable[[str], str | None]

_NAME = re.compile(r"[_A-Za-z][_A-Za-z0-9]*")
# What a guest shell can export; compose accepts more, a VM's sh cannot carry it.
_EXPORTABLE = re.compile(r"[_A-Za-z][_A-Za-z0-9]*\Z")


class InterpolationError(ValueError):
    pass


def interpolate(text: str, lookup: Lookup, unset: set[str] | None = None) -> str:
    """Expand `$VAR`, `${VAR}` and the compose modifiers in `text`; `$$` is a literal `$`.

    `${VAR:-d}` / `${VAR-d}` default when unset or empty / unset, `${VAR:?m}` /
    `${VAR?m}` fail likewise, `${VAR:+r}` / `${VAR+r}` replace when set and
    non-empty / set. Defaults and replacements may hold further `${...}`. A
    variable with no value and no modifier becomes an empty string and its
    name is added to `unset`, which compose reports as a warning.
    """
    out, _ = _expand(text, 0, lookup, unset, None)
    return out


def _expand(text: str, i: int, lookup: Lookup, unset: set[str] | None, stop: str | None) -> tuple[str, int]:
    """Expand from `i` until `stop` (a closing brace of an enclosing `${}`) or the end; returns (text, index after)."""
    out: list[str] = []
    n = len(text)
    while i < n:
        c = text[i]
        if stop is not None and c == stop:
            return "".join(out), i + 1
        if c != "$":
            out.append(c)
            i += 1
            continue
        nxt = text[i + 1] if i + 1 < n else ""
        if nxt == "$":
            out.append("$")
            i += 2
            continue
        if nxt == "{":
            value, i = _braced(text, i + 2, lookup, unset)
            out.append(value)
            continue
        m = _NAME.match(text, i + 1)
        if not m:
            raise InterpolationError(f"invalid interpolation format in {text!r}: escape a literal $ as $$")
        out.append(_get(m.group(0), lookup, unset))
        i = m.end()
    if stop is not None:
        raise InterpolationError(f"unterminated ${{ in {text!r}")
    return "".join(out), i


def _braced(text: str, i: int, lookup: Lookup, unset: set[str] | None) -> tuple[str, int]:
    m = _NAME.match(text, i)
    if not m:
        raise InterpolationError(f"invalid interpolation format in {text!r}: bad variable name after ${{")
    name = m.group(0)
    i = m.end()
    if text.startswith("}", i):
        return _get(name, lookup, unset), i + 1
    for op in (":-", ":?", ":+", "-", "?", "+"):
        if text.startswith(op, i):
            break
    else:
        raise InterpolationError(
            f"invalid interpolation format in {text!r}: unexpected {text[i : i + 1]!r} in ${{{name}"
        )
    # The operand is expanded whichever branch is taken, so a malformed one is
    # an error even while unused; its unset variables count only if it is used.
    operand_unset: set[str] = set()
    operand, end = _expand(text, i + len(op), lookup, operand_unset, "}")
    value = lookup(name)
    present = value is not None and (value != "" or ":" not in op)
    used = (op[-1] == "-" and not present) or (op[-1] == "+" and present)
    if used and unset is not None:
        unset |= operand_unset
    if op[-1] == "-":
        return (value if present else operand), end
    if op[-1] == "?":
        if not present:
            raise InterpolationError(f"required variable {name} is missing a value: {operand}")
        return value, end
    return (operand if present else ""), end


def _get(name: str, lookup: Lookup, unset: set[str] | None) -> str:
    value = lookup(name)
    if value is None:
        if unset is not None:
            unset.add(name)
        return ""
    return value


def interpolate_tree(node: Any, lookup: Lookup, unset: set[str], where: str = "") -> Any:
    """Interpolate every string value in a parsed YAML tree; keys are left as written, as compose does."""
    if isinstance(node, dict):
        return {k: interpolate_tree(v, lookup, unset, f"{where}.{k}" if where else str(k)) for k, v in node.items()}
    if isinstance(node, list):
        return [interpolate_tree(v, lookup, unset, f"{where}[{i}]") for i, v in enumerate(node)]
    if isinstance(node, str):
        try:
            return interpolate(node, lookup, unset)
        except InterpolationError as e:
            raise InterpolationError(f"{where}: {e}") from None
    return node


# ── dotenv ────────────────────────────────────────────────────────────────────

_DQ_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "\\": "\\", '"': '"', "$": "$$"}


def parse_dotenv(text: str, lookup: Lookup, source: str = ".env") -> dict[str, str]:
    """Parse compose's dotenv format.

    `KEY=VALUE` per line, an optional `export ` prefix, `#` comments (inline
    only after whitespace when unquoted). Single quotes are literal; double
    quotes take `\\n \\r \\t \\\\ \\" \\$` escapes; both may span lines. Unquoted
    and double-quoted values are interpolated against the keys above them,
    then `lookup`. A bare `KEY` takes its value from `lookup` and is skipped if
    that has none.
    """
    values: dict[str, str] = {}

    def resolve(name: str) -> str | None:
        return values[name] if name in values else lookup(name)

    lines = text.splitlines()
    i = 0
    while i < len(lines):
        lineno = i + 1
        line = lines[i].strip()
        i += 1
        if not line or line.startswith("#"):
            continue
        if line.startswith("export ") or line.startswith("export\t"):
            line = line[7:].lstrip()
        key, eq, rest = line.partition("=")
        key = key.strip()
        if not key or any(ch.isspace() for ch in key):
            raise InterpolationError(f"{source}:{lineno}: expected KEY=VALUE, got {lines[lineno - 1]!r}")
        if not eq:
            inherited = lookup(key)
            if inherited is not None:
                values[key] = inherited
            continue
        rest = rest.lstrip()
        try:
            if rest[:1] in ("'", '"'):
                quote = rest[0]
                body = rest[1:]
                while True:
                    end = _closing_quote(body, quote)
                    if end != -1 or i >= len(lines):
                        break
                    body += "\n" + lines[i]
                    i += 1
                if end == -1:
                    raise InterpolationError(f"{source}:{lineno}: unterminated {quote} quote")
                trailing = body[end + 1 :].strip()
                if trailing and not trailing.startswith("#"):
                    raise InterpolationError(f"{source}:{lineno}: unexpected {trailing!r} after closing quote")
                raw = body[:end]
                if quote == "'":
                    value = raw
                else:
                    value = interpolate(_unescape_double(raw), resolve)
            else:
                value = interpolate(re.split(r"\s#", rest, maxsplit=1)[0].rstrip(), resolve)
        except InterpolationError as e:
            msg = str(e)
            raise InterpolationError(msg if msg.startswith(source) else f"{source}:{lineno}: {msg}") from None
        values[key] = value
    return values


def _closing_quote(body: str, quote: str) -> int:
    j = 0
    while j < len(body):
        if quote == '"' and body[j] == "\\":
            j += 2
            continue
        if body[j] == quote:
            return j
        j += 1
    return -1


def _unescape_double(raw: str) -> str:
    """Resolve backslash escapes, leaving `\\$` as `$$` so interpolation keeps it literal."""
    out: list[str] = []
    j = 0
    while j < len(raw):
        c = raw[j]
        if c == "\\" and j + 1 < len(raw) and raw[j + 1] in _DQ_ESCAPES:
            out.append(_DQ_ESCAPES[raw[j + 1]])
            j += 2
            continue
        out.append(c)
        j += 1
    return "".join(out)


# ── project and service environment ───────────────────────────────────────────


def project_lookup(base: Path, environ: Mapping[str, str] | None = None) -> Lookup:
    """Variables for interpolating pontoon.yml: the shell environment, then `.env` beside it."""
    shell = os.environ if environ is None else environ
    dotenv_path = base / ".env"
    dotenv: dict[str, str] = {}
    if dotenv_path.is_file():
        dotenv = parse_dotenv(dotenv_path.read_text(), shell.get, str(dotenv_path))

    def lookup(name: str) -> str | None:
        return shell[name] if name in shell else dotenv.get(name)

    return lookup


def _env_files(spec: Any, where: str) -> list[tuple[str, bool]]:
    """`env_file` as (path, required) pairs: a path, a list of paths, or a list of {path, required}."""
    if spec is None:
        return []
    items = spec if isinstance(spec, list) else [spec]
    files: list[tuple[str, bool]] = []
    for item in items:
        if isinstance(item, str):
            files.append((item, True))
        elif isinstance(item, dict) and isinstance(item.get("path"), str) and set(item) <= {"path", "required"}:
            files.append((item["path"], bool(item.get("required", True))))
        else:
            raise InterpolationError(f"{where}: each entry must be a path or {{path, required}}, got {item!r}")
    return files


def _scalar(value: Any, where: str) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float, str)):
        return str(value)
    raise InterpolationError(f"{where}: value must be a string, number or boolean, got {value!r}")


def service_environment(svc: dict[str, Any], base: Path, lookup: Lookup, where: str) -> dict[str, str]:
    """A service's resolved environment: its env_file entries in order, then `environment`, later winning.

    A key given without a value (`- KEY`, or `KEY:` with nothing after it)
    takes the value of that variable in the project lookup, and is left out
    if it has none.
    """
    env: dict[str, str] = {}
    for rel, required in _env_files(svc.get("env_file"), f"{where}.env_file"):
        path = base / rel
        if not path.is_file():
            if required:
                raise InterpolationError(f"{where}.env_file: {path} not found")
            continue
        env.update(parse_dotenv(path.read_text(), lookup, str(path)))

    spec = svc.get("environment")
    if spec is None:
        pairs: list[tuple[str, str | None]] = []
    elif isinstance(spec, dict):
        pairs = [(str(k), None if v is None else _scalar(v, f"{where}.environment.{k}")) for k, v in spec.items()]
    elif isinstance(spec, list):
        pairs = []
        for item in spec:
            if not isinstance(item, str):
                raise InterpolationError(f"{where}.environment: list entries must be KEY=VALUE, got {item!r}")
            key, eq, value = item.partition("=")
            pairs.append((key, value if eq else None))
    else:
        raise InterpolationError(f"{where}.environment must be a map or a list of KEY=VALUE")
    for key, value in pairs:
        if value is None:
            value = lookup(key)
            if value is None:
                env.pop(key, None)
                continue
        env[key] = value

    bad = [k for k in env if not _EXPORTABLE.match(k)]
    if bad:
        raise InterpolationError(f"{where}: environment names a guest shell cannot export: {', '.join(bad)}")
    nul = [k for k, v in env.items() if "\0" in v]
    if nul:
        raise InterpolationError(f"{where}: environment values cannot hold a NUL byte: {', '.join(nul)}")
    return env


def render_guest_env(env: Mapping[str, str]) -> str:
    """The environment as a script the guest init sources: one single-quoted export per variable."""
    quoted = {k: v.replace("'", "'\\''") for k, v in env.items()}
    return "".join(f"export {k}='{v}'\n" for k, v in quoted.items())


def warn_unset(names: set[str]) -> None:
    for name in sorted(names):
        print(f'warning: the "{name}" variable is not set, defaulting to a blank string', file=sys.stderr)
