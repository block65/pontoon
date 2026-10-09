"""Check harness for the runnable examples (`just examples`).

Each example directory holds a pontoon.yml and a test_<name>.py. The module-scoped
`pontoon_range` fixture builds that example, brings it up, hands the tests a
`Range` to drive it through the pontoon CLI, and takes it down afterwards.

Each example runs as its own project, named after its directory as a manual
run in that directory would be (one host interface per subnet means a second
name could not have its network up at the same time). Its state, bridges and
TAPs are its own and `pontoon down` stops nothing else.

Needs KVM, QEMU and Docker, and the example's host bridges and TAPs, which only
root can create; the fixture fails with the exact command when they are missing.

The checks run `python -m pontoon` unless PONTOON_BIN names another pontoon
executable; PONTOON_RS, `all` (the default) or a comma list of subcommands,
picks which commands go to it, the rest to `python -m pontoon`.
"""

from __future__ import annotations

import json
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

import contract
import pytest

# Healthy-path budgets. These are the slack a ~1 s microVM boot gets; a step
# that needs longer has found a problem.
BUILD_TIMEOUT_S = 900
UP_TIMEOUT_S = 180
HTTP_TIMEOUT_S = 5


def pontoon_argv(subcommand: str) -> list[str]:
    """The pontoon that runs `subcommand`: PONTOON_BIN where PONTOON_RS selects it, else this Python's."""
    binary, rs = os.environ.get("PONTOON_BIN"), os.environ.get("PONTOON_RS", "all")
    if "PONTOON_RS" in os.environ and not binary:
        pytest.fail("PONTOON_RS is set but PONTOON_BIN is not", pytrace=False)
    if "=" in rs:
        # `just examples-rs rs=all` binds rs to "rs=all", which names no subcommand and runs everything on Python.
        pytest.fail(f"PONTOON_RS={rs!r} names no subcommand; pass `just examples-rs all ...`", pytrace=False)
    if binary and (rs == "all" or subcommand in rs.split(",")):
        return [binary]
    return [sys.executable, "-m", "pontoon"]


class Range:
    """One example topology, driven only through the pontoon CLI."""

    def __init__(self, example_dir: Path) -> None:
        self.dir = example_dir
        self.compose = example_dir / "pontoon.yml"
        self.project = contract.project_name(example_dir.name)
        # The project comes from -p only, never the caller's shell.
        self.env = {k: v for k, v in os.environ.items() if k != "PONTOON_PROJECT_NAME"}
        self.cfg: dict[str, Any] = json.loads(self.pontoon("config").stdout)
        self.run_dir = contract.runtime_dir(self.project)
        self.state_dir = contract.state_dir(self.project)
        self.links = {n for n, net in self.cfg["networks"].items() if (net or {}).get("link")}
        self.up_output = ""

    def pontoon(
        self, *args: str, timeout: float = 60, check: bool = True, env: dict[str, str] | None = None
    ) -> subprocess.CompletedProcess[str]:
        """Run pontoon on this example; `env` adds to its shell environment, as `VAR=value pontoon ...` would."""
        cmd = [*pontoon_argv(args[0]), "-p", self.project, *args]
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

    def report(self, *args: str, **kwargs: Any) -> str:
        """Everything a pontoon command printed, stdout then stderr: its status lines may go to either."""
        proc = self.pontoon(*args, **kwargs)
        return proc.stdout + proc.stderr

    def mcp(self, *messages: dict[str, Any], timeout: float = 120) -> dict[Any, dict[str, Any]]:
        """Send `messages` to `pontoon mcp`, one per line, close its stdin, and return its replies by id."""
        proc = subprocess.run(
            [*pontoon_argv("mcp"), "-p", self.project, "mcp"],
            cwd=self.dir,
            env=self.env,
            input="".join(json.dumps(m) + "\n" for m in messages),
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        if proc.returncode != 0:
            pytest.fail(f"`pontoon mcp` exited {proc.returncode}\n--- stderr ---\n{proc.stderr}", pytrace=False)
        # stdout carries protocol only: every line must be a JSON-RPC message.
        replies = [json.loads(line) for line in proc.stdout.splitlines()]
        return {reply["id"]: reply for reply in replies}

    def exec(self, vm: str, command: str, user: str = "root", expect_rc: int | None = 0, timeout: int = 10) -> str:
        """Run a command in the VM via `pontoon exec`, returning its output."""
        proc = self.pontoon("exec", "--user", user, "--timeout", str(timeout), vm, command, check=False)
        if proc.returncode == contract.EXEC_FAILED_STATUS:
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
        pid = contract.vm_pid(self.project, vm)
        assert pid, f"{vm} has no running QEMU named in {self.run_dir / vm / 'pid'}"
        return pid

    def position(self, vm: str) -> int:
        return list(self.cfg["services"]).index(vm)

    def mac(self, vm: str, index: int) -> str:
        """The MAC pontoon gives `vm`'s `index`th interface."""
        return contract.mac(self.position(vm), index)

    def capture_file(self, vm: str, network: str) -> Path:
        return self.state_dir / vm / f"{network}.pcap"

    def vm_log(self, vm: str) -> Path:
        return self.state_dir / vm / "console.log"

    def vm_ps_status(self, vm: str) -> str:
        """The first word `pontoon ps` reports for `vm`."""
        out = self.report("ps")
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
                "exec", "--user", "root", "--timeout", str(int(hc["timeout"])), vm, hc["test"], check=False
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
        return contract.bridge(self.project, network)

    def tap(self, vm: str, network: str) -> str:
        return contract.tap(
            self.project, self.position(vm), vm, list(self.cfg["services"][vm]["networks"]).index(network)
        )

    def preflight(self) -> None:
        ifaces = [self.bridge(n) for n in self.cfg["networks"] if n not in self.links]
        ifaces += [
            self.tap(vm, net)
            for vm, svc in self.cfg["services"].items()
            for net in svc.get("networks") or {}
            if net not in self.links
        ]
        missing = [i for i in ifaces if not Path(f"/sys/class/net/{i}").exists()]
        if missing:
            # -p, not PONTOON_PROJECT_NAME: sudo drops the environment.
            cmd = [*pontoon_argv("network"), "-f", str(self.compose), "-p", self.project, "network", "up"]
            pytest.fail(
                f"host network for project {self.project} missing ({', '.join(missing)}); as root run:\n"
                f"  sudo {shlex.join(cmd)}",
                pytrace=False,
            )
        alias = contract.iface_alias(self.project, self.compose)
        foreign = [(i, a) for i in ifaces if (a := Path(f"/sys/class/net/{i}/ifalias").read_text().strip()) != alias]
        if foreign:
            pytest.fail(
                f"interfaces named for project {self.project} belong to something else: {foreign}", pytrace=False
            )

    def save_logs(self) -> Path:
        dest = self.dir / "vm" / "build" / "check-logs"
        shutil.rmtree(dest, ignore_errors=True)
        dest.mkdir(parents=True)
        for vm in self.cfg["services"]:
            for src in (self.state_dir / vm / "console.log", self.state_dir / vm / "qemu.log"):
                if src.exists():
                    shutil.copy2(src, dest / f"{vm}-{src.name}")
        return dest


@pytest.fixture(scope="module")
def pontoon_range(request: pytest.FixtureRequest):
    r = Range(Path(request.path).parent)
    r.preflight()
    # Examples share one kernel; build-kernel writes it where defaults.kernel points.
    if not Path(r.cfg["defaults"]["kernel"]).exists():
        r.pontoon("build-kernel", timeout=BUILD_TIMEOUT_S)
    r.pontoon("build", timeout=BUILD_TIMEOUT_S)
    console_used: list[str] = []
    try:
        r.up_output = r.report("up", timeout=UP_TIMEOUT_S)
        # Every exec in the checks must reach the guest agent: its shell's parent is the agent.
        for vm in r.cfg["services"]:
            assert r.exec(vm, "cat /proc/$PPID/comm") == "pontoon-agent", f"{vm}: exec did not go through the agent"
        yield r
    finally:
        # The console's lock file appears the first time anything falls back to the console.
        console_used = [vm for vm in r.cfg["services"] if contract.console_used(r.project, vm)]
        logs = r.save_logs()
        r.pontoon("down", check=False)
        print(f"\nVM logs kept in {logs}")
    assert not console_used, f"exec fell back to the serial console on {console_used}"
