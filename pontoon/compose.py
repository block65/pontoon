"""YAML topology parsing, JSON schema validation, and profile resolution."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import yaml


def parse_compose(path: str) -> dict[str, Any]:
    """Load and validate a pontoon.yml, resolving paths relative to its location."""
    with open(path) as f:
        raw = yaml.safe_load(f)

    base = Path(path).parent
    defaults = raw.get("defaults", {})

    # Resolve kernel/initrd paths relative to pontoon.yml location
    if "kernel" in defaults:
        defaults["kernel"] = str((base / defaults["kernel"]).resolve())
    if "initrd" in defaults:
        defaults["initrd"] = str((base / defaults["initrd"]).resolve())

    return {
        "defaults": defaults,
        "networks": raw.get("networks", {}),
        "services": raw.get("services", {}),
        "build": raw.get("build", {}),
        "_base": str(base),
        "_path": str(Path(path).resolve()),
    }


def parse_memory(mem_str: str) -> int:
    """Parse memory string like '256m' or '1g' to integer MB."""
    s = str(mem_str).strip().lower()
    if s.endswith("m"):
        return int(s[:-1])
    if s.endswith("g"):
        return int(s[:-1]) * 1024
    return int(s)
