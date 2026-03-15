"""Tests for YAML topology parsing."""

import os
import tempfile

import pytest
import yaml

from pontoon.compose import parse_compose, parse_memory


def _write_compose(tmp_path, content: dict) -> str:
    p = tmp_path / "pontoon.yml"
    p.write_text(yaml.dump(content))
    return str(p)


def test_parse_memory_megabytes():
    assert parse_memory("256m") == 256
    assert parse_memory("256M") == 256


def test_parse_memory_gigabytes():
    assert parse_memory("1g") == 1024
    assert parse_memory("2G") == 2048


def test_parse_memory_integer():
    assert parse_memory("512") == 512


def test_parse_compose_minimal(tmp_path):
    compose = _write_compose(tmp_path, {
        "networks": {"perimeter": {"subnet": "10.0.0.0/24"}},
        "services": {
            "attacker": {
                "layers": ["base"],
                "networks": {"perimeter": {"ipv4_address": "10.0.0.10"}},
            }
        },
    })
    cfg = parse_compose(compose)
    assert "networks" in cfg
    assert "services" in cfg
    assert cfg["_base"] == str(tmp_path)
    assert "attacker" in cfg["services"]


def test_parse_compose_resolves_kernel_path(tmp_path):
    kernel = tmp_path / "vmlinuz"
    kernel.write_bytes(b"")
    compose = _write_compose(tmp_path, {
        "defaults": {"kernel": "./vmlinuz"},
        "networks": {"net": {"subnet": "10.0.0.0/24"}},
        "services": {"vm": {"layers": ["base"], "networks": {"net": {}}}},
    })
    cfg = parse_compose(compose)
    assert cfg["defaults"]["kernel"] == str(kernel)


def test_parse_compose_stores_base(tmp_path):
    compose = _write_compose(tmp_path, {
        "networks": {"net": {"subnet": "10.0.0.0/24"}},
        "services": {"vm": {"layers": ["base"], "networks": {"net": {}}}},
    })
    cfg = parse_compose(compose)
    assert cfg["_base"] == str(tmp_path)
