"""Tests for the stdlib guest init: route installation and init resolution.

The route block is extracted verbatim from the shipped init.sh and run against a
fake `ip` that refuses routes for the first N attempts per destination, which is
how the real kernel behaves while the gateway's connected route is not up yet.
"""

from __future__ import annotations

import random
import re
import subprocess
from pathlib import Path

import pytest

import pontoon
from pontoon.layers import resolve_init

STDLIB_INIT = Path(pontoon.__file__).parent / "profiles" / "stdlib" / "init.sh"

# Fake `ip`. `route replace DEST via GW` exits 2 ("Network is unreachable")
# until it has been called $IP_FAIL_UNTIL times for DEST, then replaces DEST's
# FIB entry. `route show DEST` prints DEST's entry in iproute2's format.
FAKE_IP = r"""#!/bin/sh
state="$IP_STATE"
key=$(printf '%s' "$3" | tr './' '__')
case "$2" in
  replace)
    n=$(cat "$state/att_$key" 2>/dev/null || echo 0); n=$((n + 1)); echo "$n" > "$state/att_$key"
    if [ "$n" -lt "${IP_FAIL_UNTIL:-1}" ]; then
      echo "RTNETLINK answers: Network is unreachable" >&2; exit 2
    fi
    printf '%s via %s dev eth0 \n' "${3%/32}" "$5" > "$state/fib_$key"
    ;;
  show)
    cat "$state/fib_$key" 2>/dev/null || true
    ;;
esac
"""


def _route_block() -> str:
    text = STDLIB_INIT.read_text()
    m = re.search(r"^# >>> route apply.*?$\n(.*?)^# <<< route apply", text, re.S | re.M)
    assert m, "route apply markers missing from stdlib init.sh"
    return m.group(1)


@pytest.fixture
def run_routes(tmp_path: Path):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "ip").write_text(FAKE_IP)
    (bindir / "ip").chmod(0o755)
    # No-op sleep so the retry loop runs at full speed.
    (bindir / "sleep").write_text("#!/bin/sh\nexit 0\n")
    (bindir / "sleep").chmod(0o755)
    block = tmp_path / "routes.sh"
    block.write_text(_route_block())

    def run(net_gw: str, net_route: str, fail_until: int, seed_fib: dict[str, str] | None = None):
        state = tmp_path / f"state-{random.getrandbits(32):08x}"
        state.mkdir()
        for dest, line in (seed_fib or {}).items():
            (state / f"fib_{dest.replace('.', '_').replace('/', '_')}").write_text(line)
        env = {
            "PATH": f"{bindir}:/usr/bin:/bin",
            "IP_STATE": str(state),
            "IP_FAIL_UNTIL": str(fail_until),
            "NET_GW": net_gw,
            "NET_ROUTE": net_route,
        }
        proc = subprocess.run(
            ["sh", "-c", f"set -e; . '{block}'; echo BLOCK_DONE"],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )

        def fib(dest: str) -> str:
            f = state / f"fib_{dest.replace('.', '_').replace('/', '_')}"
            return f.read_text() if f.exists() else ""

        def attempts(dest: str) -> int:
            f = state / f"att_{dest.replace('.', '_').replace('/', '_')}"
            return int(f.read_text()) if f.exists() else 0

        return proc, fib, attempts

    return run


def _rand_net() -> tuple[int, int]:
    return random.randint(1, 254), random.randint(1, 254)


def test_routes_installed_when_link_is_ready(run_routes):
    a, b = _rand_net()
    gw = f"10.{a}.{b}.1"
    routes = f"10.{b}.{a}.90/32={gw},10.{b}.{a}.50/32={gw}"
    proc, fib, _ = run_routes(gw, routes, fail_until=1)
    assert proc.returncode == 0, proc.stderr
    assert f"default via {gw} " in fib("default"), (gw, routes)
    assert f"10.{b}.{a}.90 via {gw} " in fib(f"10.{b}.{a}.90/32"), routes
    assert f"10.{b}.{a}.50 via {gw} " in fib(f"10.{b}.{a}.50/32"), routes


@pytest.mark.parametrize("fail_until", [2, 3, 7])
def test_routes_survive_link_not_ready(run_routes, fail_until):
    # The boot race: every install is refused for the first few attempts. A
    # one-shot install loses all of these routes.
    a, b = _rand_net()
    gw = f"10.{a}.{b}.1"
    other_gw = f"10.{a}.{b}.2"
    routes = f"10.{b}.{a}.90/32={gw},192.168.{a}.0/24={other_gw}"
    proc, fib, attempts = run_routes(gw, routes, fail_until=fail_until)
    assert proc.returncode == 0, proc.stderr
    assert "BLOCK_DONE" in proc.stdout
    assert f"default via {gw} " in fib("default"), routes
    assert f"10.{b}.{a}.90 via {gw} " in fib(f"10.{b}.{a}.90/32"), routes
    assert f"192.168.{a}.0/24 via {other_gw} " in fib(f"192.168.{a}.0/24"), routes
    assert attempts("default") == fail_until
    assert "warning" not in proc.stderr


def test_gateway_prefix_is_not_mistaken_for_target(run_routes):
    # A pre-existing route via 10.x.y.10 must not satisfy the check for 10.x.y.1.
    a, b = _rand_net()
    gw = f"10.{a}.{b}.1"
    seed = {"default": f"default via 10.{a}.{b}.10 dev eth0 \n"}
    proc, fib, attempts = run_routes(gw, "", fail_until=3, seed_fib=seed)
    assert proc.returncode == 0, proc.stderr
    assert f"default via {gw} " in fib("default")
    assert attempts("default") == 3


def test_unreachable_route_gives_up_loudly_without_failing_boot(run_routes):
    a, b = _rand_net()
    gw = f"10.{a}.{b}.1"
    dest = f"10.{b}.{a}.90/32"
    proc, fib, attempts = run_routes("", f"{dest}={gw}", fail_until=10_000)
    assert proc.returncode == 0, proc.stderr
    assert "BLOCK_DONE" in proc.stdout, "init must continue booting after giving up on a route"
    assert f"warning: route {dest} via {gw} not in FIB" in proc.stderr
    assert fib(dest) == ""
    assert attempts(dest) == 30


def test_no_routes_requested_touches_nothing(run_routes):
    proc, fib, attempts = run_routes("", "", fail_until=1)
    assert proc.returncode == 0, proc.stderr
    assert attempts("default") == 0
    assert fib("default") == ""


def test_stdlib_init_ships_with_package():
    assert STDLIB_INIT.is_file()
    assert STDLIB_INIT.read_text().startswith("#!/bin/busybox sh\n")
    assert "BOOT_COMPLETE_V2" in STDLIB_INIT.read_text()


def test_resolve_init_falls_back_to_stdlib(tmp_path: Path):
    assert resolve_init(tmp_path, STDLIB_INIT) == STDLIB_INIT


@pytest.mark.parametrize("rel", ["vm/init.sh", "init.sh.j2", "init.sh"])
def test_resolve_init_prefers_project_init(tmp_path: Path, rel: str):
    project_init = tmp_path / rel
    project_init.parent.mkdir(parents=True, exist_ok=True)
    project_init.write_text("#!/bin/sh\n")
    assert resolve_init(tmp_path, STDLIB_INIT) == project_init


def test_resolve_init_order(tmp_path: Path):
    for rel in ["vm/init.sh", "init.sh.j2", "init.sh"]:
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("#!/bin/sh\n")
    assert resolve_init(tmp_path, STDLIB_INIT) == tmp_path / "vm" / "init.sh"
