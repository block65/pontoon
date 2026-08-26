"""Tests for doctor prerequisite estimates."""

import resource

from pontoon.commands import (
    MEMLOCK_OVERLAP_VMS,
    MEMLOCK_PER_VM_BYTES,
    memlock_recommended_bytes,
    memlock_required_bytes,
    memlock_sufficient,
    memlock_vm_capacity,
)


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
