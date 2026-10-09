"""Record what the Python pontoon makes of each golden case, as the Rust port must reproduce it.

Run from the repository root while the Python implementation still exists:

    uv run python crates/pontoon/tests/golden/generate.py

Each case is a directory holding a pontoon.yml (corpus/, corpus/errors/) or a
case.json naming one elsewhere in the repository (examples/). case.json may
also hold:

    env            the shell environment pontoon runs with (nothing else is set)
    project        the -p value
    python_input   a file Python reads in place of pontoon.yml: the same
                   topology with every scalar quoted as YAML 1.2 reads it, for
                   cases where PyYAML's YAML 1.1 reading differs
    expect_error   the error the port prints where Python accepted the file or
                   crashed; Python is not run

Outputs go to the case's expected/ directory (examples/<name>/expected/):

    config.json    `pontoon config` stdout
    stderr.txt     warnings on a file that parses
    error.txt      stderr of a file that fails, which exits 1
    plan.json      project, CID base, launch tiers, links, bridges, and per
                   VM its position, CID, interfaces (MAC, TAP), kernel
                   cmdline and environment digest
    qemu.json      QEMU argv per VM
    env/<vm>       the .pontoon-env the guest sources
    Dockerfile/<vm>  the generated Dockerfile (examples only)

Paths are written as placeholders: {run_root} and {state_root} for the
user's pontoon runtime and state directories (each project has its own
directory in them), {base} for the directory holding pontoon.yml,
{repo} for the repository root, {fd} for the end of a link network's
socketpair a VM inherits.

Where the port decided to differ from Python, the Rust expectation is
recorded instead, by the rewrites marked DECIDED below.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import shlex
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any

import yaml

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[3]
sys.path.insert(0, str(REPO))

from pontoon import layers, qemu  # noqa: E402
from pontoon.commands import cmd_config  # noqa: E402
from pontoon.compose import parse_compose, parse_duration  # noqa: E402
from pontoon.environment import render_guest_env  # noqa: E402
from pontoon.network import cfg_bridge, cfg_mac, cfg_tap  # noqa: E402
from pontoon.project import apply_project  # noqa: E402

STATE_HOME = "/golden-state"


class _ListeningSocket:
    def fileno(self) -> str:
        return "{fd}"


def _placeholders(text: str, base: Path, runtime_home: str) -> str:
    for path, name in (
        (f"{runtime_home}/pontoon", "{run_root}"),
        (f"{STATE_HOME}/pontoon", "{state_root}"),
        (str(base), "{base}"),
        (str(REPO), "{repo}"),
    ):
        text = text.replace(path, name)
    return text


def _whole_durations(config: dict[str, Any]) -> None:
    """Healthcheck durations as JSON integers when whole.

    DECIDED: Python gives `5s` as 5 but a bare `5` as 5.0; the port gives both as 5.
    """
    for svc in (config.get("services") or {}).values():
        hc = (svc or {}).get("healthcheck")
        if not hc:
            continue
        for key in ("interval", "timeout", "start_period"):
            if isinstance(hc.get(key), float) and hc[key].is_integer():
                hc[key] = int(hc[key])


def _compose_healthcheck_tests(config: dict[str, Any], source: Path) -> None:
    """Each list healthcheck `test` as compose runs it.

    DECIDED: Python joined a list's words unquoted and kept a CMD-SHELL or NONE
    word as part of the command. The port follows compose: `["CMD", ...]` is an
    argv, quoted for the guest's shell; `["CMD-SHELL", command]` is that
    command; `["NONE"]` disables the healthcheck.
    """
    raw = yaml.safe_load(source.read_text()) or {}
    for vm, svc in (raw.get("services") or {}).items():
        test = ((svc or {}).get("healthcheck") or {}).get("test")
        if not isinstance(test, list) or vm not in config["services"]:
            continue
        if test == ["NONE"]:
            config["services"][vm].pop("healthcheck")
        elif test[:1] == ["CMD-SHELL"]:
            config["services"][vm]["healthcheck"]["test"] = test[1]
        elif test[:1] == ["CMD"]:
            config["services"][vm]["healthcheck"]["test"] = shlex.join(test[1:])


def _name_bad_durations(error: str, source: Path) -> str:
    """DECIDED: an invalid healthcheck duration's error names the VM and the field it is in."""
    raw = yaml.safe_load(source.read_text()) or {}
    for vm, svc in (raw.get("services") or {}).items():
        hc = (svc or {}).get("healthcheck") or {}
        for key in ("interval", "timeout", "start_period"):
            if key not in hc:
                continue
            try:
                with contextlib.redirect_stderr(io.StringIO()):
                    parse_duration(hc[key])
            except SystemExit:
                return f"error: {vm}: healthcheck {key} {hc[key]!r} is not a duration like 30s, 2m or 1m30s\n"
    return error


def _argv(vm: str, svc: dict[str, Any], cfg: dict[str, Any]) -> list[str]:
    argv = qemu.build_qemu_cmd(vm, svc, cfg)
    # DECIDED: defaults.initrd and per-service initrd are gone, so every VM
    # boots the initrd `pontoon build` makes for it, built yet or not.
    argv[argv.index("-initrd") + 1] = f"{cfg['_base']}/vm/build/initrd-{vm}.gz"
    # DECIDED: with no defaults.kernel a VM boots vm/build/vmlinuz, where
    # `pontoon build-kernel` puts it, rather than an empty -kernel.
    if not argv[argv.index("-kernel") + 1]:
        argv[argv.index("-kernel") + 1] = f"{cfg['_base']}/vm/build/vmlinuz"
    # DECIDED: a link network is a socketpair pontoon makes and hands one end
    # to each QEMU, so neither listens and no socket file exists to connect to.
    argv = [
        f"stream,id={arg.split(',')[1].split('=')[1]},server=off,addr.type=fd,addr.str={{fd}}"
        if arg.startswith("stream,")
        else arg
        for arg in argv
    ]
    # DECIDED: the console exec fallback is not ported, so its virtconsole
    # (hvc0) and the socket behind it go.
    out: list[str] = []
    skip = False
    for i, arg in enumerate(argv):
        if skip:
            skip = False
            continue
        nxt = argv[i + 1] if i + 1 < len(argv) else ""
        if arg in ("-chardev", "-device") and (
            nxt.startswith("socket,id=char1,") or nxt == "virtconsole,chardev=char1"
        ):
            skip = True
            continue
        out.append(arg)
    return out


def _dockerfiles(compose: Path) -> dict[str, str]:
    """Each VM's generated Dockerfile, from a copy of the project with docker and the agent build stubbed out."""
    with tempfile.TemporaryDirectory(prefix="golden-") as tmp:
        copy = Path(tmp) / compose.parent.name
        shutil.copytree(compose.parent, copy, ignore=shutil.ignore_patterns("build", "__pycache__"))
        cfg = parse_compose(str(copy / compose.name))
        agent = Path(tmp) / "pontoon-agent"
        agent.write_bytes(b"")

        def fake_run(argv: list[str], **_kw: Any) -> None:
            dest = next(a for a in argv if a.startswith("type=local,dest="))
            Path(dest.split("=", 2)[2]).mkdir(parents=True, exist_ok=True)

        def fake_pack(_rootfs: Path, initrd: Path) -> None:
            initrd.write_bytes(b"")

        saved = (layers.build_agent, layers.subprocess.run, layers._pack_initrd)
        layers.build_agent = lambda _d: agent
        layers.subprocess.run = fake_run  # type: ignore[assignment]
        layers._pack_initrd = fake_pack
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                layers.build_layers(cfg, copy)
        finally:
            layers.build_agent, layers.subprocess.run, layers._pack_initrd = saved
        build = copy / "vm" / "build"
        return {
            vm: (build / f"ctx-{vm}" / "Dockerfile").read_text()
            for vm in cfg["services"]
            if (build / f"ctx-{vm}" / "Dockerfile").exists()
        }


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def _dump(data: Any) -> str:
    return json.dumps(data, indent=2) + "\n"


def run_case(case_dir: Path, out: Path, runtime_home: str) -> None:
    spec = json.loads((case_dir / "case.json").read_text()) if (case_dir / "case.json").exists() else {}
    compose = REPO / spec["compose"] if "compose" in spec else case_dir / "pontoon.yml"
    base = compose.parent
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)

    if "expect_error" in spec:
        _write(out / "error.txt", spec["expect_error"])
        return

    os.environ.clear()
    os.environ.update(
        {"PATH": "/usr/bin:/bin", "HOME": "/golden-home", "XDG_RUNTIME_DIR": runtime_home, "XDG_STATE_HOME": STATE_HOME}
    )
    os.environ.update(spec.get("env", {}))
    qemu.set_active_project(None, None, None)  # type: ignore[arg-type]

    source = base / spec.get("python_input", compose.name)
    err = io.StringIO()
    cfg: dict[str, Any] | None = None
    with contextlib.redirect_stderr(err):
        try:
            cfg = parse_compose(str(source))
            apply_project(cfg, spec.get("project"))
        except SystemExit:
            cfg = None

    def norm(text: str) -> str:
        return _placeholders(text, base, runtime_home)

    if cfg is None:
        # DECIDED: without the console exec fallback a VM has no mcp.sock;
        # its agent.sock is the other socket a long path can push past the limit.
        error = err.getvalue().replace("/mcp.sock exceeds", "/agent.sock exceeds")
        # DECIDED: link networks need no links/ directory, so `links` names a service freely.
        error = "".join(line for line in error.splitlines(keepends=True) if "'links' is reserved" not in line)
        if error.startswith("error: invalid duration"):
            error = _name_bad_durations(error, source)
        _write(out / "error.txt", norm(error))
        return
    if err.getvalue():
        _write(out / "stderr.txt", norm(err.getvalue()))

    stdout = io.StringIO()
    with contextlib.redirect_stdout(stdout):
        cmd_config(cfg)
    config = json.loads(stdout.getvalue())
    _whole_durations(config)
    _compose_healthcheck_tests(config, source)
    _write(out / "config.json", norm(_dump(config)))

    links = cfg["_links"]
    cfg["_link_socks"] = {net: _ListeningSocket() for net in links}
    plan: dict[str, Any] = {
        "project": cfg["_project"],
        "cid_base": cfg["_cid_base"],
        "launch_order": cfg["_launch_order"],
        "links": links,
        "bridges": {net: cfg_bridge(cfg, net) for net in cfg["networks"] if net not in links},
        "vms": {},
    }
    argvs: dict[str, list[str]] = {}
    for index, (vm, svc) in enumerate(cfg["services"].items()):
        env = svc.get("environment") or {}
        plan["vms"][vm] = {
            "index": index,
            "cid": qemu.cid_for_vm(cfg, vm),
            "interfaces": [
                {
                    "network": net,
                    "mac": cfg_mac(cfg, vm, i),
                    "tap": None if net in links else cfg_tap(cfg, vm, i),
                }
                for i, net in enumerate((svc.get("networks") or {}).keys())
            ],
            "cmdline": qemu.build_kernel_cmdline(vm, svc, cfg),
            "env_sha256": qemu.env_digest(svc),
        }
        argvs[vm] = _argv(vm, svc, cfg)
        if env:
            _write(out / "env" / vm, render_guest_env(env))
    _write(out / "plan.json", norm(_dump(plan)))
    _write(out / "qemu.json", norm(_dump(argvs)))

    if "compose" in spec:
        for vm, dockerfile in _dockerfiles(compose).items():
            _write(out / "Dockerfile" / vm, dockerfile)


def cases() -> list[tuple[Path, Path]]:
    found = [(d, d / "expected") for d in sorted((HERE / "corpus").rglob("pontoon.yml"))]
    found = [(d.parent, d.parent / "expected") for d, _ in found]
    found += [(d, d / "expected") for d in sorted((HERE / "examples").iterdir()) if (d / "case.json").exists()]
    return found


def main() -> None:
    saved_env = dict(os.environ)
    with tempfile.TemporaryDirectory(prefix="gr-") as runtime_home:
        try:
            for case_dir, out in cases():
                run_case(case_dir, out, runtime_home)
                print(
                    f"{case_dir.relative_to(HERE)}: {', '.join(sorted(p.name for p in out.iterdir()))}",
                    file=sys.__stdout__,
                )
        finally:
            os.environ.clear()
            os.environ.update(saved_env)


if __name__ == "__main__":
    main()
