"""Tests for doctor prerequisite estimates."""

import gzip
import resource
from pathlib import Path

import yaml

from pontoon.commands import (
    DECOMPRESS_RATIO,
    KERNEL_FIXED_MB,
    MEMLOCK_OVERLAP_VMS,
    MEMLOCK_PER_VM_BYTES,
    MIN_HEADROOM_MB,
    cmd_doctor,
    estimate_vm_memory,
    gzip_isize,
    memlock_recommended_bytes,
    memlock_required_bytes,
    memlock_sufficient,
    memlock_vm_capacity,
)
from pontoon.layers import runtime_memory_mb, started_layers

STDLIB_LAYERS = Path(__file__).resolve().parent.parent / "pontoon" / "profiles" / "stdlib" / "layers"


def test_memlock_required_is_per_vm_estimate():
    assert memlock_required_bytes(3) == (3 + MEMLOCK_OVERLAP_VMS) * MEMLOCK_PER_VM_BYTES
    assert memlock_required_bytes(0) == 0


def test_memlock_required_covers_restart_overlap():
    # Restarting one VM of n runs n+1 QEMUs for a moment.
    for vm_count in (1, 4, 27, 29):
        assert (
            memlock_required_bytes(vm_count) - vm_count * MEMLOCK_PER_VM_BYTES
            == MEMLOCK_OVERLAP_VMS * MEMLOCK_PER_VM_BYTES
        )


def test_memlock_limit_that_only_fits_running_vms_is_insufficient():
    for vm_count in (1, 16, 27):
        assert not memlock_sufficient(vm_count * MEMLOCK_PER_VM_BYTES, vm_count)


def test_memlock_recommendation_rounds_up_to_whole_mb():
    for vm_count in (1, 3, 27, 30, 101):
        assert memlock_recommended_bytes(vm_count) % (1024 * 1024) == 0


def test_memlock_required_scales_with_vm_count():
    assert memlock_required_bytes(64) > memlock_required_bytes(32)


def test_memlock_infinity_always_sufficient():
    assert memlock_sufficient(resource.RLIM_INFINITY, 10_000)


def test_memlock_default_8mb_covers_fifteen_vms():
    eight_mb = 8 * 1024 * 1024
    assert memlock_sufficient(eight_mb, 15)
    assert not memlock_sufficient(eight_mb, 16)


def test_memlock_exact_estimate_is_sufficient():
    for vm_count in (1, 7, 22, 100):
        assert memlock_sufficient(memlock_required_bytes(vm_count), vm_count)
        assert not memlock_sufficient(memlock_required_bytes(vm_count) - 1, vm_count)


def test_memlock_zero_limit_never_sufficient():
    assert not memlock_sufficient(0, 1)


def test_memlock_recommendation_scales_with_topology():
    # No fixed absolute limit: the suggestion must track VM count, since target
    # hosts include routers with ~128 MB of total RAM.
    for vm_count in (1, 8, 30, 200):
        assert memlock_recommended_bytes(vm_count) > memlock_required_bytes(vm_count)
        assert memlock_sufficient(memlock_recommended_bytes(vm_count), vm_count)
    assert memlock_recommended_bytes(4) < memlock_recommended_bytes(40)


def test_memlock_recommendation_stays_small_on_constrained_hosts():
    # A 4-VM router topology must not be told to lock more than the host has.
    assert memlock_recommended_bytes(4) <= 8 * 1024 * 1024


def test_memlock_recommendation_matches_documented_example():
    # README quotes 29 vms → 15 MiB needed, 16 MiB suggested; the doctor must agree.
    assert memlock_required_bytes(29) == 15728640
    assert memlock_recommended_bytes(29) == 16777216


def test_memlock_capacity_floors_at_zero():
    assert memlock_vm_capacity(0) == 0
    assert memlock_vm_capacity(MEMLOCK_PER_VM_BYTES - 1) == 0
    assert memlock_vm_capacity(MEMLOCK_PER_VM_BYTES) == 0


def test_memlock_capacity_reserves_the_overlap_vm():
    assert memlock_vm_capacity(MEMLOCK_PER_VM_BYTES * 2) == 1
    assert memlock_vm_capacity(8 * 1024 * 1024) == 15
    assert memlock_vm_capacity(MEMLOCK_PER_VM_BYTES * 3 + 1) == 2
    for vm_count in (1, 15, 29):
        assert memlock_vm_capacity(memlock_required_bytes(vm_count)) == vm_count


def test_memlock_capacity_handles_infinity_not_as_negative():
    # RLIM_INFINITY is -1 on Linux; naive division would report 0 vms.
    assert memlock_vm_capacity(resource.RLIM_INFINITY) > 1_000_000


def test_memlock_capacity_agrees_with_sufficiency():
    # The doctor prints both numbers in one warning, so they must not contradict
    # each other at any limit — including limits that are not a whole MB.
    for limit in (0, 1, 8 * 1024 * 1024, 9_961_472, 12_345_678, 100 * 1024 * 1024):
        capacity = memlock_vm_capacity(limit)
        assert memlock_sufficient(limit, capacity), limit
        assert not memlock_sufficient(limit, capacity + 1), limit


def test_memory_estimate_charges_declared_runtime_once_serving():
    mb = 1024 * 1024
    est = estimate_vm_memory(128, 16 * mb, 37 * mb, 50)
    assert est.rootfs_mb == 37
    # At boot the compressed initrd is still held beside the unpacked rootfs.
    assert est.boot_free_mb == 128 - KERNEL_FIXED_MB - 16 - 37
    # Once serving it is freed, and the service's own data takes its place.
    assert est.serving_free_mb == 128 - KERNEL_FIXED_MB - 37 - 50
    assert est.free_mb == est.serving_free_mb


def test_memory_estimate_suggests_a_size_that_passes():
    mb = 1024 * 1024
    est = estimate_vm_memory(128, 16 * mb, 37 * mb, 70)
    assert est.free_mb < MIN_HEADROOM_MB
    again = estimate_vm_memory(est.min_memory_mb, 16 * mb, 37 * mb, 70)
    assert again.free_mb >= MIN_HEADROOM_MB


def test_memory_estimate_falls_back_to_ratio_without_rootfs_size():
    mb = 1024 * 1024
    assert estimate_vm_memory(128, 10 * mb, None, 0).rootfs_mb == 10 * DECOMPRESS_RATIO


def test_gzip_isize_is_the_uncompressed_size(tmp_path):
    data = b"pontoon" * 10000
    path = tmp_path / "initrd.gz"
    path.write_bytes(gzip.compress(data))
    assert gzip_isize(path) == len(data)


def test_runtime_memory_counts_only_started_layers(tmp_path):
    for name, decl in (("db", "runtime_memory: 40m\n"), ("tools", "runtime_memory: 9m\n"), ("plain", "")):
        (tmp_path / "layers" / name).mkdir(parents=True)
        (tmp_path / "layers" / name / "layer.yml").write_text(decl)
    cfg = {"_base": str(tmp_path)}
    svc = {"layers": ["db", "tools", "plain"], "kernel_args": {"svc.start": "db,plain"}}
    assert runtime_memory_mb(cfg, svc) == {"db": 40}
    assert started_layers({**svc, "kernel_args": {"svc.pre": "tools", "svc.start": "db"}}) == ["db", "tools"]
    assert runtime_memory_mb(cfg, {"layers": ["db"]}) == {}


def test_stdlib_postgres_declares_runtime_memory():
    cfg = {"_base": "/nonexistent"}
    assert runtime_memory_mb(cfg, {"layers": ["postgres"], "kernel_args": {"svc.start": "postgres"}})["postgres"] > 0


def test_doctor_runtime_memory_note_lists_only_vms_starting_undeclared_layers(tmp_path, capsys):
    for name, decl in (("db", "runtime_memory: 40m\n"), ("plain", "")):
        (tmp_path / "layers" / name).mkdir(parents=True)
        (tmp_path / "layers" / name / "layer.yml").write_text(decl)
    services = {
        "declared": {"layers": ["db"], "kernel_args": {"svc.start": "db"}},
        "undeclared": {"layers": ["db", "plain"], "kernel_args": {"svc.start": "db,plain"}},
        "idle": {"layers": ["plain"]},
    }
    (tmp_path / "vm" / "build").mkdir(parents=True)
    for vm in services:
        (tmp_path / "vm" / "build" / f"initrd-{vm}.gz").write_bytes(gzip.compress(b"x"))
    cfg = {"_base": str(tmp_path), "networks": {}, "services": services, "defaults": {}}
    try:
        cmd_doctor(cfg)
    except SystemExit:
        pass
    notes = [line for line in capsys.readouterr().out.splitlines() if "runtime_memory" in line]
    assert len(notes) == 1 and "note: undeclared start" in notes[0], notes


def test_stdlib_redis_serves_the_network():
    # As the official image does: without protected mode, a client off loopback gets -DENIED.
    layer = yaml.safe_load((STDLIB_LAYERS / "redis" / "layer.yml").read_text())
    assert "--protected-mode no" in layer["start"]
    assert "--bind '* -::*'" in layer["start"]
