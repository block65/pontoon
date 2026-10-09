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


def test_mac_is_vm_position_then_interface():
    assert mac_for_vm(0, 0) == "52:54:00:00:00:00"
    assert mac_for_vm(17, 2) == "52:54:00:00:11:02"
    assert mac_for_vm(300, 1) == "52:54:00:01:2c:01"


def test_macs_unique_across_positions_and_interfaces():
    macs = [mac_for_vm(vm, iface) for vm in range(600) for iface in range(8)]
    assert len(set(macs)) == len(macs)


# Scoped layout.


@pytest.mark.parametrize("vm", VM_NAMES)
def test_scoped_tap_name_fits_ifnamsiz(vm):
    project = _project()
    for pos in (0, 9, 99, 999):
        for idx in range(100):
            tap = tap_name(project, pos, vm, idx)
            assert len(tap) <= IFNAME_MAX, tap


def test_tap_names_unique_within_a_project():
    # Slugs cut to fit share prefixes; the position keeps the names apart.
    project = _project()
    names = [f"node-{i}" for i in range(200)] + ["gateway-perimeter", "gateway-office"]
    taps = [tap_name(project, pos, vm, idx) for pos, vm in enumerate(names) for idx in range(4)]
    assert len(set(taps)) == len(taps)


def test_tap_name_is_readable():
    assert tap_name("proj", 7, "node-17", 1)[5:] == "node17-7e1"
    assert tap_name("proj", 12, "gateway-office", 0)[5:] == "gatew-12e0"


@pytest.mark.parametrize("net", ["lan", "perimeter", "x" * 40, "a-b_c"])
def test_scoped_bridge_name_fits_ifnamsiz(net):
    br = bridge_name(_project(), net)
    assert len(br) <= IFNAME_MAX, br


def test_scoped_names_differ_between_projects():
    a, b = _project(), _project()
    for pos, vm in enumerate(VM_NAMES):
        assert tap_name(a, pos, vm, 0) != tap_name(b, pos, vm, 0)
    assert bridge_name(a, "lan") != bridge_name(b, "lan")


def test_scoped_bridge_keeps_short_network_name_readable():
    assert bridge_name(_project(), "lan").endswith("-lan")


def test_scoped_bridge_disambiguates_long_network_names():
    project = _project()
    assert bridge_name(project, "datacenter-a") != bridge_name(project, "datacenter-b")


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
    br, tap = bridge_name("proj", "lan"), tap_name("proj", 0, "vm", 0)
    for dev in (br, tap):
        assert calls.index(("disable_ipv6", dev)) < calls.index(("ip", "link", "set", dev, "up")), calls
    assert not [c for c in calls if c[:3] == ("ip", "addr", "add")], calls


def test_host_addressed_bridge_keeps_ipv6():
    calls = _setup_calls({"wan": {"subnet": "10.9.4.0/24"}})
    assert not [c for c in calls if c[0] == "disable_ipv6"], calls
    assert ("ip", "addr", "add", "10.9.4.254/24", "dev", bridge_name("proj", "wan")) in calls, calls


def _cfg() -> dict:
    return {
        "networks": {"lan": {"subnet": "10.9.5.0/24"}},
        "services": {"a": {"networks": {"lan": {}}}, "b": {"networks": {"lan": {}}}},
        "_links": {},
        "_project": "proj",
        "_path": "/x/pontoon.yml",
    }


def test_teardown_goes_by_alias_taps_first_and_leaves_others():
    cfg = _cfg()
    ours = network.iface_alias(cfg)
    aliases = {"pbxxxx-lan": ours, "tproabcd123e0": ours, "tother-0e0": "pontoon other /y/pontoon.yml", "eth0": ""}
    calls: list[tuple] = []
    with (
        mock.patch.object(network, "_ip", lambda *a, **kw: calls.append(a)),
        mock.patch.object(network, "read_alias", lambda name: aliases.get(name, "")),
        mock.patch("os.listdir", return_value=list(aliases)),
        mock.patch("os.path.isdir", lambda path: path == "/sys/class/net/pbxxxx-lan/bridge"),
    ):
        network.teardown_network(cfg)
    assert calls == [("link", "del", "tproabcd123e0"), ("link", "del", "pbxxxx-lan")]


def test_launch_refuses_a_tap_on_another_bridge(capsys):
    cfg = _cfg()
    ours = network.iface_alias(cfg)
    with (
        mock.patch.object(network, "iface_exists", return_value=True),
        mock.patch.object(network, "read_alias", return_value=ours),
        mock.patch.object(network, "iface_master", return_value="pbxxxx-dmz"),
        pytest.raises(SystemExit),
    ):
        network.check_network(cfg)
    assert "wrong bridge" in capsys.readouterr().err


def test_launch_refuses_a_tap_another_project_owns(capsys):
    with (
        mock.patch.object(network, "iface_exists", return_value=True),
        mock.patch.object(network, "read_alias", return_value="pontoon other /y/pontoon.yml"),
        pytest.raises(SystemExit),
    ):
        network.check_network(_cfg())
    assert "pontoon other" in capsys.readouterr().err


def test_network_up_moves_an_existing_tap_to_its_bridge():
    cfg = _cfg()
    br = bridge_name("proj", "lan")
    calls: list[tuple] = []
    with (
        mock.patch.object(network, "_ip", lambda *a, **kw: calls.append(a)),
        mock.patch.object(network, "iface_exists", return_value=True),
        mock.patch.object(network, "read_alias", return_value=network.iface_alias(cfg)),
        mock.patch.object(network, "iface_master", lambda tap: br if tap.endswith("-0e0") else "pbxxxx-dmz"),
        mock.patch.object(network, "host_addresses", return_value=[]),
    ):
        network.setup_network(cfg)
    assert calls == [("link", "set", network.cfg_tap(cfg, "b", 0), "master", br)]
