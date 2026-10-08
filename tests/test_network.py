"""Tests for host interface naming, MAC generation, subnet clash detection and host-side setup."""

import secrets
from unittest import mock

import pytest

from pontoon import network
from pontoon.network import IFNAME_MAX, bridge_name, mac_for_vm, subnet_conflicts, tap_name

VM_NAMES = ["attacker", "gateway-perimeter", "gateway-office", "ssh-datacenter-hardened", "a", "Web_1"]


def _project() -> str:
    name = f"p{secrets.token_hex(6)}"
    print(f"project name: {name}")
    return name


# Pre-scoping layout. A range started by an older pontoon is still attached to
# these exact names, so they must not drift.


def test_legacy_tap_names_are_unchanged():
    assert tap_name(None, "attacker", 0) == "tap-attac52-e0"
    assert tap_name(None, "gateway-perimeter", 1) == "tap-gatewba-e1"
    assert tap_name(None, "gateway-office", 0) == "tap-gatew0f-e0"


def test_legacy_bridge_names_are_unchanged():
    assert bridge_name(None, "lan") == "br-lan"
    assert bridge_name(None, "perimeter") == "br-perimeter"


def test_mac_is_not_project_scoped_and_unchanged():
    # Projects never share a bridge, so MACs stay as they were for running ranges.
    assert mac_for_vm("attacker", 0) == "52:54:00:52:e5:01"
    assert mac_for_vm("gateway-office", 1) == "52:54:00:0f:2f:02"


# Scoped layout.


@pytest.mark.parametrize("vm", VM_NAMES)
def test_scoped_tap_name_fits_ifnamsiz(vm):
    project = _project()
    for idx in range(100):
        tap = tap_name(project, vm, idx)
        assert len(tap) <= IFNAME_MAX, tap


@pytest.mark.parametrize("net", ["lan", "perimeter", "x" * 40, "a-b_c"])
def test_scoped_bridge_name_fits_ifnamsiz(net):
    br = bridge_name(_project(), net)
    assert len(br) <= IFNAME_MAX, br


def test_scoped_names_differ_between_projects():
    a, b = _project(), _project()
    for vm in VM_NAMES:
        assert tap_name(a, vm, 0) != tap_name(b, vm, 0)
    assert bridge_name(a, "lan") != bridge_name(b, "lan")


def test_scoped_names_never_take_a_legacy_name():
    project = _project()
    for vm in VM_NAMES:
        assert not tap_name(project, vm, 0).startswith("tap-")
    for net in ["lan", "perimeter"]:
        assert not bridge_name(project, net).startswith("br-")


def test_scoped_names_deterministic():
    project = _project()
    assert tap_name(project, "attacker", 1) == tap_name(project, "attacker", 1)
    assert bridge_name(project, "lan") == bridge_name(project, "lan")


def test_scoped_tap_disambiguates_shared_prefix():
    project = _project()
    assert tap_name(project, "gateway-perimeter", 0) != tap_name(project, "gateway-office", 0)


def test_scoped_bridge_keeps_short_network_name_readable():
    assert bridge_name(_project(), "lan").endswith("-lan")


def test_scoped_bridge_disambiguates_long_network_names():
    project = _project()
    assert bridge_name(project, "datacenter-a") != bridge_name(project, "datacenter-b")


def test_tap_name_iface_index():
    project = _project()
    assert tap_name(project, "attacker", 0).endswith("e0")
    assert tap_name(project, "attacker", 1).endswith("e1")


def test_mac_for_vm_iface_in_last_octet():
    assert mac_for_vm("attacker", 0).split(":")[-1] == "01"
    assert mac_for_vm("attacker", 1).split(":")[-1] == "02"


# Subnet clashes.


def test_same_subnet_on_another_bridge_conflicts():
    addrs = [("lo", "127.0.0.1/8"), ("br-lan", "10.10.0.254/24")]
    assert subnet_conflicts("10.10.0.0/24", "pbabcd-lan", addrs) == [("br-lan", "10.10.0.254/24")]


def test_own_interface_is_not_a_conflict():
    assert subnet_conflicts("10.10.0.0/24", "pbabcd-lan", [("pbabcd-lan", "10.10.0.254/24")]) == []


def test_narrower_overlap_conflicts():
    assert subnet_conflicts("10.10.0.0/24", "pbabcd-lan", [("wg0", "10.10.0.17/28")]) == [("wg0", "10.10.0.17/28")]


def test_broader_overlap_is_not_a_conflict():
    # A VPN's /8 loses to the bridge's more specific route.
    assert subnet_conflicts("10.10.0.0/24", "pbabcd-lan", [("wg0", "10.1.2.3/8")]) == []


def test_disjoint_subnet_is_not_a_conflict():
    assert subnet_conflicts("10.10.0.0/24", "pbabcd-lan", [("eth0", "10.10.1.5/24")]) == []


# Host side of an internal network: no address of either family.


def _setup_calls(networks: dict) -> list[tuple]:
    """What setup_network does, in order, for one VM on each network, with no interface existing yet."""
    cfg = {
        "networks": networks,
        "services": {"vm": {"networks": {n: {} for n in networks}}},
        "_links": {},
        "_scope": "proj",
        "_project": "proj",
        "_path": "/x/pontoon.yml",
    }
    calls: list[tuple] = []
    with (
        mock.patch.object(network, "_ip", lambda *a, **kw: calls.append(("ip", *a))),
        mock.patch.object(network, "_disable_ipv6", lambda name: calls.append(("disable_ipv6", name))),
        mock.patch.object(network, "iface_exists", return_value=False),
        mock.patch.object(network, "host_addresses", return_value=[]),
    ):
        network.setup_network(cfg)
    return calls


def test_internal_bridge_and_taps_lose_ipv6_before_coming_up():
    calls = _setup_calls({"lan": {"subnet": "10.9.3.0/24", "internal": True}})
    br, tap = bridge_name("proj", "lan"), tap_name("proj", "vm", 0)
    for dev in (br, tap):
        assert calls.index(("disable_ipv6", dev)) < calls.index(("ip", "link", "set", dev, "up")), calls
    assert not [c for c in calls if c[:3] == ("ip", "addr", "add")], calls


def test_host_addressed_bridge_keeps_ipv6():
    calls = _setup_calls({"wan": {"subnet": "10.9.4.0/24"}})
    assert not [c for c in calls if c[0] == "disable_ipv6"], calls
    assert ("ip", "addr", "add", "10.9.4.254/24", "dev", bridge_name("proj", "wan")) in calls, calls
