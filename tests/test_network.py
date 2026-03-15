"""Tests for TAP naming and MAC generation."""

from pontoon.network import mac_for_vm, tap_name


def test_tap_name_length():
    # Linux IFNAMSIZ is 16, so names must be ≤15 chars
    for name in ["attacker", "gateway-perimeter", "gateway-office", "ssh-datacenter-hardened"]:
        for idx in range(4):
            tap = tap_name(name, idx)
            assert len(tap) <= 15, f"tap_name({name!r}, {idx}) = {tap!r} ({len(tap)} chars)"


def test_tap_name_format():
    tap = tap_name("attacker", 0)
    assert tap.startswith("tap-")
    assert "-e0" in tap


def test_tap_name_disambiguates():
    # gateway-perimeter and gateway-office must produce different tap names
    tap_p = tap_name("gateway-perimeter", 0)
    tap_o = tap_name("gateway-office", 0)
    assert tap_p != tap_o


def test_tap_name_deterministic():
    assert tap_name("attacker", 0) == tap_name("attacker", 0)
    assert tap_name("attacker", 1) == tap_name("attacker", 1)


def test_tap_name_iface_index():
    tap0 = tap_name("attacker", 0)
    tap1 = tap_name("attacker", 1)
    assert tap0.endswith("-e0")
    assert tap1.endswith("-e1")


def test_mac_for_vm_format():
    mac = mac_for_vm("attacker", 0)
    parts = mac.split(":")
    assert len(parts) == 6
    assert parts[0] == "52"
    assert parts[1] == "54"
    assert parts[2] == "00"


def test_mac_for_vm_iface_in_last_octet():
    mac0 = mac_for_vm("attacker", 0)
    mac1 = mac_for_vm("attacker", 1)
    assert mac0.split(":")[-1] == "01"
    assert mac1.split(":")[-1] == "02"


def test_mac_for_vm_deterministic():
    assert mac_for_vm("attacker", 0) == mac_for_vm("attacker", 0)
