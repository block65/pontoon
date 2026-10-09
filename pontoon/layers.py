"""Layer build system: compose layer.yml definitions into per-VM initrds."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

import yaml

from pontoon.compose import parse_memory


def _gen_dockerfile(
    alpine_tag: str,
    packages: list[str],
    file_copies: list[tuple[str, str]],
    chmod_paths: list[str],
    run_cmds: list[str],
) -> str:
    # Order for cache efficiency: stable layers first, frequently-changing last.
    lines = [f"FROM alpine:{alpine_tag}"]
    lines.append("RUN mkdir -p /mnt/share /svc && adduser -D pontoon")
    if packages:
        pkg_str = " \\\n        ".join(packages)
        # BuildKit cache mount, not --no-cache: apk otherwise re-fetches both
        # APKINDEX files per VM, which dominates a full-range build. The cache
        # lives outside the image, so the extracted rootfs stays as small as
        # --no-cache left it.
        lines.append(
            "RUN --mount=type=cache,target=/var/cache/apk,sharing=locked \\\n"
            f"        apk add --cache-dir=/var/cache/apk \\\n        {pkg_str}"
        )
    for cmd in run_cmds:
        lines.append(f"RUN {cmd}")

    chmod_set = set(chmod_paths)
    configs = [(s, d) for s, d in file_copies if s.startswith("configs/")]
    services = [(s, d) for s, d in file_copies if s.startswith("services/")]
    rest = [(s, d) for s, d in file_copies if not s.startswith("configs/") and not s.startswith("services/")]

    for group in [configs, services, rest]:
        for ctx_src, img_dest in group:
            if img_dest in chmod_set:
                lines.append(f"COPY --chmod=755 {ctx_src} {img_dest}")
            else:
                lines.append(f"COPY {ctx_src} {img_dest}")

    return "\n".join(lines) + "\n"


def _resolve_layer_dir(name: str, local_layers: Path, stdlib_layers: Path) -> Path:
    """Find a layer directory: local first, stdlib fallback."""
    if (local_layers / name).is_dir():
        return local_layers / name
    if (stdlib_layers / name).is_dir():
        return stdlib_layers / name
    return local_layers / name  # will produce a clean FileNotFoundError below


def _layer_roots(cfg: dict[str, Any]) -> tuple[Path, Path]:
    """The project's local layers directory and the stdlib one shipped in the package."""
    import pontoon as _pkg

    return Path(cfg["_base"]) / "layers", Path(_pkg.__file__).parent / "profiles" / "stdlib" / "layers"


def started_layers(svc: dict[str, Any]) -> list[str]:
    """The VM's layers whose start script its init runs, through svc.pre or svc.start."""
    kernel_args = svc.get("kernel_args") or {}
    named = {
        name.strip()
        for key in ("svc.pre", "svc.start")
        for name in str(kernel_args.get(key, "")).split(",")
        if name.strip()
    }
    return [name for name in svc.get("layers", []) if name in named]


def runtime_memory_mb(cfg: dict[str, Any], svc: dict[str, Any]) -> dict[str, int]:
    """Memory each started layer declares its service takes once running, beyond the image's own files."""
    local_layers, stdlib_layers = _layer_roots(cfg)
    declared: dict[str, int] = {}
    for name in started_layers(svc):
        layer_file = _resolve_layer_dir(name, local_layers, stdlib_layers) / "layer.yml"
        try:
            with open(layer_file) as f:
                layer_cfg = yaml.safe_load(f) or {}
        except OSError:
            continue
        if "runtime_memory" in layer_cfg:
            declared[name] = parse_memory(layer_cfg["runtime_memory"])
    return declared


def resolve_init(base_dir: Path, stdlib_init: Path) -> Path:
    """Find the guest init: a project-supplied one wins, the stdlib init is the fallback."""
    for candidate in (base_dir / "vm" / "init.sh", base_dir / "init.sh.j2", base_dir / "init.sh"):
        if candidate.exists():
            return candidate
    return stdlib_init


def _pack_initrd(rootfs_dir: Path, initrd_path: Path) -> None:
    """`find . | cpio -o -H newc | gzip -1` in rootfs_dir, every file owned by root."""
    with open(initrd_path, "wb") as out:
        find = subprocess.Popen(["find", "."], cwd=rootfs_dir, stdout=subprocess.PIPE)
        cpio = subprocess.Popen(
            ["cpio", "-o", "-H", "newc", "--quiet", "--owner", "0:0"],
            cwd=rootfs_dir,
            stdin=find.stdout,
            stdout=subprocess.PIPE,
        )
        gzip = subprocess.Popen(["gzip", "-1"], stdin=cpio.stdout, stdout=out)
        # Only the next process in the pipe holds each read end, so a writer sees EPIPE if its reader dies.
        find.stdout.close()  # type: ignore[union-attr]
        cpio.stdout.close()  # type: ignore[union-attr]
        for proc in (find, cpio, gzip):
            if proc.wait() != 0:
                raise subprocess.CalledProcessError(proc.returncode, proc.args)


# Where every layered initrd carries the guest exec agent; the stdlib init starts it.
AGENT_GUEST_PATH = "/sbin/pontoon-agent"


def build_agent(build_dir: Path) -> Path:
    """Build the guest exec agent from the package's Rust source into build_dir. Docker caches it after once."""
    import pontoon as _pkg

    agent_ctx = Path(_pkg.__file__).parent / "agent"
    out = build_dir / "pontoon-agent"
    with tempfile.TemporaryDirectory(dir=build_dir, prefix=".build-agent-") as out_dir:
        subprocess.run(["docker", "build", "-q", "--output", f"type=local,dest={out_dir}", str(agent_ctx)], check=True)
        os.replace(Path(out_dir) / "pontoon-agent", out)
    return out


def build_layers(cfg: dict[str, Any], base_dir: Path, only: str | None = None) -> None:
    """Build per-VM initrds from layer definitions.

    Each layer is resolved individually: consumer layers/ next to pontoon.yml
    take precedence, with stdlib layers (shipped in the package) as fallback.
    """
    import pontoon as _pkg

    pkg_root = Path(_pkg.__file__).parent
    stdlib_layers = pkg_root / "profiles" / "stdlib" / "layers"
    stdlib_init = pkg_root / "profiles" / "stdlib" / "init.sh"
    local_layers = base_dir / "layers"

    build_dir = base_dir / "vm" / "build"
    build_dir.mkdir(parents=True, exist_ok=True)
    alpine_tag = cfg.get("defaults", {}).get("alpine", "3.21")
    agent_bin: Path | None = None

    for vm_name, svc in cfg["services"].items():
        if only and vm_name != only:
            continue
        layer_names = svc.get("layers", [])
        if not layer_names:
            continue

        print(f"build: [{vm_name}] layers={layer_names}", flush=True)

        # Load all layer configs
        layers: list[dict[str, Any]] = []
        for name in layer_names:
            layer_dir = _resolve_layer_dir(name, local_layers, stdlib_layers)
            layer_file = layer_dir / "layer.yml"
            with open(layer_file) as f:
                layer_cfg = yaml.safe_load(f) or {}
            layer_cfg["_dir"] = layer_dir
            layer_cfg["_name"] = name
            layers.append(layer_cfg)

        # Packages: sorted across all layers for deterministic Docker cache key
        all_packages = sorted({pkg for layer in layers for pkg in layer.get("packages", [])})

        # run: commands — executed in layer order after package install
        all_run_cmds = [cmd for layer in layers for cmd in layer.get("run", [])]

        # Assemble build context
        ctx_dir = build_dir / f"ctx-{vm_name}"
        if ctx_dir.exists():
            shutil.rmtree(ctx_dir)
        ctx_dir.mkdir(parents=True)

        file_copies: list[tuple[str, str]] = []  # (ctx-relative-src, image-abs-dest)
        chmod_paths: list[str] = []

        init_src = resolve_init(base_dir, stdlib_init)
        shutil.copy2(init_src, ctx_dir / "init")
        file_copies.append(("init", "/init"))
        chmod_paths.append("/init")

        if agent_bin is None:
            agent_bin = build_agent(build_dir)
        shutil.copy2(agent_bin, ctx_dir / "pontoon-agent")
        file_copies.append(("pontoon-agent", AGENT_GUEST_PATH))
        chmod_paths.append(AGENT_GUEST_PATH)

        # Process layers in order — later layer wins for same dest (config override)
        seen: dict[str, str] = {}  # img_dest → ctx_rel_src

        for layer in layers:
            layer_dir: Path = layer["_dir"]
            name = layer["_name"]

            # Config overlays
            for conf in layer.get("configs", []):
                src = layer_dir / conf
                ctx_rel = f"configs/{name}/{conf}"
                dest_in_ctx = ctx_dir / ctx_rel
                dest_in_ctx.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dest_in_ctx)
                seen[f"/{conf}"] = ctx_rel

            # Service start script
            start = layer.get("start")
            if start:
                ctx_rel = f"services/{name}/start.sh"
                dest_in_ctx = ctx_dir / ctx_rel
                dest_in_ctx.parent.mkdir(parents=True, exist_ok=True)
                dest_in_ctx.write_text(f"#!/bin/sh\n{start}")
                img_dest = f"/svc/{name}/start.sh"
                seen[img_dest] = ctx_rel
                chmod_paths.append(img_dest)

            # Binary injection (e.g. a host-built static binary)
            binary = layer.get("binary")
            if binary:
                src_rel, img_dest = [s.strip() for s in binary.split("->")]
                src_rel = os.path.expandvars(src_rel)
                src_path = Path(src_rel)
                src_abs = (
                    src_path.resolve() if src_path.is_absolute() else (Path(cfg["_base"]).parent / src_rel).resolve()
                )
                if not src_abs.exists():
                    print(f"  [{vm_name}] error: binary not found: {src_abs}", file=sys.stderr)
                    raise SystemExit(1)
                ctx_rel = f"binaries/{name}/{src_abs.name}"
                dest_in_ctx = ctx_dir / ctx_rel
                dest_in_ctx.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src_abs, dest_in_ctx)
                seen[img_dest] = ctx_rel
                chmod_paths.append(img_dest)

        # Emit file_copies in deterministic order (sorted by image dest)
        file_copies += [(ctx_rel, img_dest) for img_dest, ctx_rel in sorted(seen.items())]

        # Generate and write Dockerfile
        dockerfile = _gen_dockerfile(alpine_tag, all_packages, file_copies, chmod_paths, all_run_cmds)
        (ctx_dir / "Dockerfile").write_text(dockerfile)

        # docker build → extract rootfs
        rootfs_dir = build_dir / f"rootfs-{vm_name}"
        # Local output writes the image's files but does not prune ones that are
        # no longer in it, so a previous build's leftovers would be packed into
        # this initrd — dropping a layer would never drop its files.
        shutil.rmtree(rootfs_dir, ignore_errors=True)
        subprocess.run(
            [
                "docker",
                "build",
                "--output",
                f"type=local,dest={rootfs_dir}",
                str(ctx_dir),
            ],
            check=True,
        )

        # Fix root dir permissions (docker --output sets mode 700 on extracted dir)
        rootfs_dir.chmod(0o755)

        # Pack initrd
        initrd_path = build_dir / f"initrd-{vm_name}.gz"
        _pack_initrd(rootfs_dir, initrd_path)
        size_kb = initrd_path.stat().st_size // 1024
        print(f"  [{vm_name}] → {initrd_path.name} ({size_kb} KB)", flush=True)

    print("build: done", flush=True)
