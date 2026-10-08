"""Check harness for the runnable examples (`just examples`).

Each example directory holds a pontoon.yml and a test_<name>.py. The module-scoped
`pontoon_range` fixture builds that example, brings it up, hands the tests a
`Range` to drive it through the pontoon CLI, and takes it down afterwards.

Needs KVM, QEMU and Docker, and the example's host bridges and TAPs, which only
root can create; the fixture fails with the exact command when they are missing.
"""

from __future__ import annotations

import re
import shlex
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from pontoon.compose import parse_compose
from pontoon.network import iface_exists, tap_name
from pontoon.qemu import PONTOON_DIR, load_state, pid_alive

_RC_MARK = "__CHECK_RC="

# Healthy-path budgets. These are the slack a ~1 s microVM boot gets; a step
# that needs longer has found a problem.
BUILD_TIMEOUT_S = 900
UP_TIMEOUT_S = 180
EXEC_TIMEOUT_S = 10
HTTP_TIMEOUT_S = 5


class Range:
    """One example topology, driven only through the pontoon CLI."""

    def __init__(self, example_dir: Path) -> None:
        self.dir = example_dir
        self.compose = example_dir / "pontoon.yml"
        self.cfg: dict[str, Any] = parse_compose(str(self.compose))

    def pontoon(self, *args: str, timeout: float = 60, check: bool = True) -> subprocess.CompletedProcess[str]:
        cmd = [sys.executable, "-m", "pontoon", *args]
        proc = subprocess.run(cmd, cwd=self.dir, capture_output=True, text=True, timeout=timeout)
        if check and proc.returncode != 0:
            pytest.fail(
                f"`pontoon {shlex.join(args)}` exited {proc.returncode}\n"
                f"--- stdout ---\n{proc.stdout}\n--- stderr ---\n{proc.stderr}",
                pytrace=False,
            )
        return proc

    def exec(self, vm: str, command: str, user: str = "root", expect_rc: int | None = 0) -> str:
        """Run a command in the VM via `pontoon exec`, returning its output.

        `pontoon exec` exits 0 whatever the command returns, so the exit
        status is carried back in-band and checked here.
        """
        wrapped = f'( {command} ); echo "{_RC_MARK}$?"'
        proc = self.pontoon("exec", vm, wrapped, "--user", user, "--timeout", str(EXEC_TIMEOUT_S))
        out = proc.stdout.rstrip("\n")
        m = re.search(rf"(?:^|\n){re.escape(_RC_MARK)}(\d+)$", out)
        if not m:
            pytest.fail(f"no exit status from `{command}` on {vm} (as {user}); output:\n{proc.stdout}", pytrace=False)
        rc = int(m.group(1))
        body = out[: m.start()]
        if expect_rc is not None and rc != expect_rc:
            pytest.fail(f"`{command}` on {vm} (as {user}) exited {rc}, expected {expect_rc}:\n{body}", pytrace=False)
        return body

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
        pid = load_state().get("pids", {}).get(vm)
        assert pid and pid_alive(pid), f"{vm} has no live QEMU pid in {PONTOON_DIR}/state.json"
        return pid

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
                "exec",
                vm,
                f'( {hc["test"]} ) >/dev/null 2>&1; echo "{_RC_MARK}$?"',
                "--user",
                "root",
                "--timeout",
                str(int(hc["timeout"])),
                check=False,
            )
            last = proc.stdout + proc.stderr
            if f"{_RC_MARK}0" in proc.stdout:
                return time.monotonic() - start
            time.sleep(hc["interval"])
        pytest.fail(f"{vm} healthcheck `{hc['test']}` not passing after {budget:.0f}s; last:\n{last}", pytrace=False)

    def http_get(self, url: str) -> tuple[int, str]:
        # An empty ProxyHandler: a host http_proxy must not answer for the VM.
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(url, timeout=HTTP_TIMEOUT_S) as resp:
            return resp.status, resp.read().decode(errors="replace")

    def preflight(self) -> None:
        live = {vm: pid for vm, pid in load_state().get("pids", {}).items() if pid_alive(pid)}
        if live:
            pytest.fail(
                f"pontoon VMs already running ({', '.join(sorted(live))}); state in {PONTOON_DIR} is global, "
                "so this check's `pontoon down` would stop them. Run `pontoon down` from their project first.",
                pytrace=False,
            )
        links = set(self.cfg.get("_links", {}))
        missing = [f"br-{n}" for n in self.cfg["networks"] if n not in links and not iface_exists(f"br-{n}")]
        missing += [
            tap_name(vm, i)
            for vm, svc in self.cfg["services"].items()
            for i, net in enumerate(svc.get("networks") or {})
            if net not in links and not iface_exists(tap_name(vm, i))
        ]
        if missing:
            pytest.fail(
                f"host network missing ({', '.join(missing)}); as root run:\n"
                f"  sudo {sys.executable} -m pontoon -f {self.compose} network up",
                pytrace=False,
            )

    def save_logs(self) -> Path:
        dest = self.dir / "vm" / "build" / "check-logs"
        shutil.rmtree(dest, ignore_errors=True)
        dest.mkdir(parents=True)
        for vm in self.cfg["services"]:
            for suffix in (".log", ".log.qemu"):
                src = Path(PONTOON_DIR) / f"{vm}{suffix}"
                if src.exists():
                    shutil.copy2(src, dest / src.name)
        return dest


@pytest.fixture(scope="module")
def pontoon_range(request: pytest.FixtureRequest):
    r = Range(Path(request.path).parent)
    r.preflight()
    r.pontoon("build-kernel", timeout=BUILD_TIMEOUT_S)
    r.pontoon("build", timeout=BUILD_TIMEOUT_S)
    try:
        r.pontoon("up", timeout=UP_TIMEOUT_S)
        yield r
    finally:
        logs = r.save_logs()
        r.pontoon("down", check=False)
        print(f"\nVM logs kept in {logs}")
