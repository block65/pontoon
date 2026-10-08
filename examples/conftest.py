"""Check harness for the runnable examples (`just examples`).

Each example directory holds a pontoon.yml and a test_<name>.py. The module-scoped
`pontoon_range` fixture builds that example, brings it up, hands the tests a
`Range` to drive it through the pontoon CLI, and takes it down afterwards.

Each example runs as its own project, named after its directory as a manual
run in that directory would be (one host interface per subnet means a second
name could not have its network up at the same time). Its state, bridges and
TAPs are its own and `pontoon down` stops nothing else. Its pontoon.yml
sets `vsock.cid_base` to a block at or above MIN_CID_BASE that no other example
uses, so checks run beside a range holding the default CIDs from 3.

Needs KVM, QEMU and Docker, and the example's host bridges and TAPs, which only
root can create; the fixture fails with the exact command when they are missing.
"""

from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any
from unittest import mock

import pytest

from pontoon.cli import EXEC_FAILED_STATUS
from pontoon.compose import parse_compose
from pontoon.network import cfg_bridge, cfg_tap, foreign_ifaces, iface_exists
from pontoon.project import ENV_CID_BASE, ENV_PROJECT_NAME, apply_project, normalize_name, resolve_cid_base
from pontoon.qemu import pid_file, qemu_log, vm_log, vm_pid

EXAMPLES_DIR = Path(__file__).parent

# Above any CID a range on the default base uses (a 27-VM range holds 3-29).
MIN_CID_BASE = 100

# Healthy-path budgets. These are the slack a ~1 s microVM boot gets; a step
# that needs longer has found a problem.
BUILD_TIMEOUT_S = 900
UP_TIMEOUT_S = 180
HTTP_TIMEOUT_S = 5


def _cid_block(cfg: dict[str, Any]) -> range:
    """The CIDs a topology's VMs take, by its pontoon.yml alone."""
    base = resolve_cid_base(None, cfg.get("vsock"))
    return range(base, base + len(cfg["services"]))


class Range:
    """One example topology, driven only through the pontoon CLI."""

    def __init__(self, example_dir: Path) -> None:
        self.dir = example_dir
        self.compose = example_dir / "pontoon.yml"
        self.project = normalize_name(example_dir.name)
        # The project and CID base come from -p and pontoon.yml only, never the caller's shell.
        self.env = {k: v for k, v in os.environ.items() if k not in (ENV_PROJECT_NAME, ENV_CID_BASE)}
        self.cfg: dict[str, Any] = parse_compose(str(self.compose))
        self.up_output = ""
        with mock.patch.dict(os.environ, self.env, clear=True):
            apply_project(self.cfg, self.project)

    def pontoon(
        self, *args: str, timeout: float = 60, check: bool = True, env: dict[str, str] | None = None
    ) -> subprocess.CompletedProcess[str]:
        """Run pontoon on this example; `env` adds to its shell environment, as `VAR=value pontoon ...` would."""
        cmd = [sys.executable, "-m", "pontoon", "-p", self.project, *args]
        proc = subprocess.run(
            cmd, cwd=self.dir, env={**self.env, **(env or {})}, capture_output=True, text=True, timeout=timeout
        )
        if check and proc.returncode != 0:
            pytest.fail(
                f"`pontoon {shlex.join(args)}` exited {proc.returncode}\n"
                f"--- stdout ---\n{proc.stdout}\n--- stderr ---\n{proc.stderr}",
                pytrace=False,
            )
        return proc

    def exec(self, vm: str, command: str, user: str = "root", expect_rc: int | None = 0, timeout: int = 10) -> str:
        """Run a command in the VM via `pontoon exec`, returning its output."""
        proc = self.pontoon("exec", vm, command, "--user", user, "--timeout", str(timeout), check=False)
        if proc.returncode == EXEC_FAILED_STATUS:
            pytest.fail(f"`pontoon exec` could not run `{command}` on {vm} (as {user}):\n{proc.stderr}", pytrace=False)
        if expect_rc is not None and proc.returncode != expect_rc:
            pytest.fail(
                f"`{command}` on {vm} (as {user}) exited {proc.returncode}, expected {expect_rc}:\n{proc.stdout}",
                pytrace=False,
            )
        return proc.stdout.rstrip("\n")

    def address(self, vm: str, network: str) -> str:
        """The ADDR/PREFIX the topology assigns `vm` on `network`."""
        addr = self.cfg["services"][vm]["networks"][network]["ipv4_address"]
        prefix = self.cfg["networks"][network]["subnet"].split("/")[1]
        return f"{addr}/{prefix}"

    def iface(self, vm: str, network: str) -> str:
        """Guest interface name: pontoon attaches networks as eth0, eth1, ... in declaration order."""
        return f"eth{list(self.cfg['services'][vm]['networks']).index(network)}"

    def ipv4_addrs(self, vm: str, iface: str) -> list[str]:
        out = self.exec(vm, f"ip -4 -o addr show dev {iface}")
        return re.findall(r"\binet (\S+)", out)

    def pid(self, vm: str) -> int:
        pid = vm_pid(vm)
        assert pid, f"{vm} has no QEMU holding the lock on {pid_file(vm)}"
        return pid

    def vm_ps_status(self, vm: str) -> str:
        """The first word `pontoon ps` reports for `vm`."""
        out = self.pontoon("ps").stdout
        match = re.search(rf"\[{re.escape(vm)}\]\S* (\w+)", out)
        assert match, f"`pontoon ps` does not list {vm}:\n{out}"
        return match.group(1)

    def wait_healthy(self, vm: str) -> float:
        """Run the VM's configured healthcheck until it passes, within the budget the config implies.

        Returns seconds taken. Budget: start_period, then `retries` attempts
        of up to `timeout` each, `interval` apart.
        """
        hc = self.cfg["services"][vm]["healthcheck"]
        budget = hc["start_period"] + hc["retries"] * (hc["interval"] + hc["timeout"])
        start = time.monotonic()
        last = ""
        while time.monotonic() - start < budget:
            proc = self.pontoon(
                "exec", vm, hc["test"], "--user", "root", "--timeout", str(int(hc["timeout"])), check=False
            )
            if proc.returncode == 0:
                return time.monotonic() - start
            last = f"exit {proc.returncode}\n{proc.stdout}{proc.stderr}"
            time.sleep(hc["interval"])
        pytest.fail(f"{vm} healthcheck `{hc['test']}` not passing after {budget:.0f}s; last:\n{last}", pytrace=False)

    def http_get(self, url: str) -> tuple[int, str]:
        # An empty ProxyHandler: a host http_proxy must not answer for the VM.
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(url, timeout=HTTP_TIMEOUT_S) as resp:
            return resp.status, resp.read().decode(errors="replace")

    def bridge(self, network: str) -> str:
        return cfg_bridge(self.cfg, network)

    def tap(self, vm: str, network: str) -> str:
        return cfg_tap(self.cfg, vm, list(self.cfg["services"][vm]["networks"]).index(network))

    def preflight(self) -> None:
        self._check_cid_block()
        links = set(self.cfg.get("_links", {}))
        missing = [self.bridge(n) for n in self.cfg["networks"] if n not in links and not iface_exists(self.bridge(n))]
        missing += [
            self.tap(vm, net)
            for vm, svc in self.cfg["services"].items()
            for net in svc.get("networks") or {}
            if net not in links and not iface_exists(self.tap(vm, net))
        ]
        if missing:
            # -p, not PONTOON_PROJECT_NAME: sudo drops the environment.
            pytest.fail(
                f"host network for project {self.project} missing ({', '.join(missing)}); as root run:\n"
                f"  sudo {sys.executable} -m pontoon -f {self.compose} -p {self.project} network up",
                pytrace=False,
            )
        foreign = foreign_ifaces(self.cfg)
        if foreign:
            pytest.fail(
                f"interfaces named for project {self.project} belong to something else: {foreign}", pytrace=False
            )

    def _check_cid_block(self) -> None:
        mine = _cid_block(self.cfg)
        if mine.start < MIN_CID_BASE:
            pytest.fail(
                f"{self.compose}: vsock.cid_base is {mine.start}; examples need {MIN_CID_BASE} or more "
                "so they never take a CID from a range on the default base",
                pytrace=False,
            )
        for other in sorted(EXAMPLES_DIR.glob("*/test_*.py")):
            other_dir = other.parent
            if other_dir == self.dir:
                continue
            theirs = _cid_block(parse_compose(str(other_dir / "pontoon.yml")))
            if set(mine) & set(theirs):
                pytest.fail(
                    f"CIDs {mine.start}-{mine.stop - 1} of {self.dir.name} overlap "
                    f"{theirs.start}-{theirs.stop - 1} of {other_dir.name}; give each example its own vsock.cid_base",
                    pytrace=False,
                )

    def save_logs(self) -> Path:
        dest = self.dir / "vm" / "build" / "check-logs"
        shutil.rmtree(dest, ignore_errors=True)
        dest.mkdir(parents=True)
        for vm in self.cfg["services"]:
            for src in (Path(vm_log(vm)), Path(qemu_log(vm))):
                if src.exists():
                    shutil.copy2(src, dest / f"{vm}-{src.name}")
        return dest


@pytest.fixture(scope="module")
def pontoon_range(request: pytest.FixtureRequest):
    r = Range(Path(request.path).parent)
    r.preflight()
    # Examples share one kernel. build-kernel writes vm/build/ beside the
    # pontoon.yml it is given, so it runs against the example that holds it.
    kernel = Path(r.cfg["defaults"]["kernel"])
    if not kernel.exists():
        r.pontoon("-f", str(kernel.parent.parent.parent / "pontoon.yml"), "build-kernel", timeout=BUILD_TIMEOUT_S)
    r.pontoon("build", timeout=BUILD_TIMEOUT_S)
    try:
        r.up_output = r.pontoon("up", timeout=UP_TIMEOUT_S).stdout
        yield r
    finally:
        logs = r.save_logs()
        r.pontoon("down", check=False)
        print(f"\nVM logs kept in {logs}")
