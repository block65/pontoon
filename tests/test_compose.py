"""Tests for YAML topology parsing."""

from pathlib import Path

import pytest
import yaml

from pontoon.compose import parse_compose, parse_duration, parse_memory

REPO_ROOT = Path(__file__).resolve().parent.parent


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
    compose = _write_compose(
        tmp_path,
        {
            "networks": {"perimeter": {"subnet": "10.0.0.0/24"}},
            "services": {
                "attacker": {
                    "layers": ["base"],
                    "networks": {"perimeter": {"ipv4_address": "10.0.0.10"}},
                }
            },
        },
    )
    cfg = parse_compose(compose)
    assert "networks" in cfg
    assert "services" in cfg
    assert cfg["_base"] == str(tmp_path)
    assert "attacker" in cfg["services"]


def test_parse_compose_resolves_kernel_path(tmp_path):
    kernel = tmp_path / "vmlinuz"
    kernel.write_bytes(b"")
    compose = _write_compose(
        tmp_path,
        {
            "defaults": {"kernel": "./vmlinuz"},
            "networks": {"net": {"subnet": "10.0.0.0/24"}},
            "services": {"vm": {"layers": ["base"], "networks": {"net": {}}}},
        },
    )
    cfg = parse_compose(compose)
    assert cfg["defaults"]["kernel"] == str(kernel)


def test_parse_compose_stores_base(tmp_path):
    compose = _write_compose(
        tmp_path,
        {
            "networks": {"net": {"subnet": "10.0.0.0/24"}},
            "services": {"vm": {"layers": ["base"], "networks": {"net": {}}}},
        },
    )
    cfg = parse_compose(compose)
    assert cfg["_base"] == str(tmp_path)


def test_link_network_resolves_listener_connector(tmp_path):
    compose = _write_compose(
        tmp_path,
        {
            "networks": {"wire": {"link": True}},
            "services": {
                "entry": {"networks": {"wire": {"ipv4_address": "10.99.9.1"}}},
                "exit": {"networks": {"wire": {"ipv4_address": "10.99.9.2"}}},
            },
        },
    )
    cfg = parse_compose(compose)
    assert cfg["_links"]["wire"]["listener"] == "entry"
    assert cfg["_links"]["wire"]["connector"] == "exit"


def test_link_network_rejects_single_vm(tmp_path):
    compose = _write_compose(
        tmp_path,
        {
            "networks": {"wire": {"link": True}},
            "services": {
                "entry": {"networks": {"wire": {"ipv4_address": "10.99.9.1"}}},
            },
        },
    )
    with pytest.raises(SystemExit):
        parse_compose(compose)


def _two_vms(addr_a: str, net_b: str, addr_b: str) -> dict:
    return {
        "networks": {"lan": {"subnet": "10.9.0.0/24"}, "dmz": {"subnet": "10.9.0.0/24"}},
        "services": {
            "a": {"networks": {"lan": {"ipv4_address": addr_a}}},
            "b": {"networks": {net_b: {"ipv4_address": addr_b}}},
        },
    }


def test_duplicate_address_on_a_network_is_rejected(tmp_path, capsys):
    with pytest.raises(SystemExit):
        parse_compose(_write_compose(tmp_path, _two_vms("10.9.0.5", "lan", "10.9.0.5")))
    assert "lan.ipv4_address 10.9.0.5 is already a's" in capsys.readouterr().err


def test_same_address_on_different_networks_is_allowed(tmp_path):
    parse_compose(_write_compose(tmp_path, _two_vms("10.9.0.5", "dmz", "10.9.0.5")))


def test_link_network_rejects_three_vms(tmp_path):
    compose = _write_compose(
        tmp_path,
        {
            "networks": {"wire": {"link": True}},
            "services": {
                "a": {"networks": {"wire": {"ipv4_address": "10.99.9.1"}}},
                "b": {"networks": {"wire": {"ipv4_address": "10.99.9.2"}}},
                "c": {"networks": {"wire": {"ipv4_address": "10.99.9.3"}}},
            },
        },
    )
    with pytest.raises(SystemExit):
        parse_compose(compose)


def test_vsock_is_off_unless_a_service_asks(tmp_path):
    cfg = parse_compose(_write_compose(tmp_path, {"services": {"a": {}, "b": {"vsock": True}}}))
    assert not cfg["services"]["a"].get("vsock")
    assert cfg["services"]["b"]["vsock"] is True


@pytest.mark.parametrize("bad", ["yes", 1, {"cid": 5}])
def test_vsock_must_be_a_boolean(tmp_path, capsys, bad):
    with pytest.raises(SystemExit):
        parse_compose(_write_compose(tmp_path, {"services": {"a": {"vsock": bad}}}))
    assert "a: vsock must be true or false" in capsys.readouterr().err


# ── parse_duration ────────────────────────────────────────────────────────────


BAD_NAMES = ["../escape", ".hidden", "a/b", "x;touch pwned", "$(id)", "a b", "Upper", "-lead", "web\n", 7]


@pytest.mark.parametrize("bad", BAD_NAMES)
def test_bad_service_name_is_rejected(tmp_path, capsys, bad):
    compose = _write_compose(tmp_path, {"services": {bad: {"layers": ["base"]}}})
    with pytest.raises(SystemExit):
        parse_compose(compose)
    assert f"invalid service name {bad!r}" in capsys.readouterr().err


@pytest.mark.parametrize("bad", BAD_NAMES)
def test_bad_network_name_is_rejected(tmp_path, capsys, bad):
    compose = _write_compose(
        tmp_path,
        {
            "networks": {bad: {"subnet": "10.0.0.0/24"}},
            "services": {"vm": {"networks": {bad: {"ipv4_address": "10.0.0.10"}}}},
        },
    )
    with pytest.raises(SystemExit):
        parse_compose(compose)
    assert f"invalid network name {bad!r}" in capsys.readouterr().err


def test_bad_network_name_only_attached_is_rejected(tmp_path, capsys):
    compose = _write_compose(tmp_path, {"services": {"vm": {"networks": {"../x": {"capture": True}}}}})
    with pytest.raises(SystemExit):
        parse_compose(compose)
    assert "invalid network name '../x'" in capsys.readouterr().err


@pytest.mark.parametrize("reserved", ["compose", "links"])
def test_service_named_like_a_runtime_dir_entry_is_rejected(tmp_path, capsys, reserved):
    compose = _write_compose(tmp_path, {"services": {reserved: {"layers": ["base"]}}})
    with pytest.raises(SystemExit):
        parse_compose(compose)
    assert f"service name {reserved!r} is reserved" in capsys.readouterr().err


def test_parse_duration_seconds():
    assert parse_duration("5s") == 5
    assert parse_duration("30s") == 30


def test_parse_duration_minutes():
    assert parse_duration("2m") == 120


def test_parse_duration_combined():
    assert parse_duration("1m30s") == 90


def test_parse_duration_numeric():
    assert parse_duration(10) == 10
    assert parse_duration(1.5) == 1.5


# ── depends_on ────────────────────────────────────────────────────────────────


def test_depends_on_short_form(tmp_path):
    compose = _write_compose(
        tmp_path,
        {
            "networks": {"net": {"subnet": "10.0.0.0/24"}},
            "services": {
                "db": {"networks": {"net": {}}},
                "web": {"networks": {"net": {}}, "depends_on": ["db"]},
            },
        },
    )
    cfg = parse_compose(compose)
    assert cfg["services"]["web"]["depends_on"] == {"db": {"condition": "service_started"}}


def test_depends_on_long_form(tmp_path):
    compose = _write_compose(
        tmp_path,
        {
            "networks": {"net": {"subnet": "10.0.0.0/24"}},
            "services": {
                "db": {"networks": {"net": {}}, "healthcheck": {"test": "pg_isready"}},
                "web": {"networks": {"net": {}}, "depends_on": {"db": {"condition": "service_healthy"}}},
            },
        },
    )
    cfg = parse_compose(compose)
    assert cfg["services"]["web"]["depends_on"]["db"]["condition"] == "service_healthy"


def test_depends_on_rejects_unknown_service(tmp_path):
    compose = _write_compose(
        tmp_path,
        {
            "networks": {"net": {"subnet": "10.0.0.0/24"}},
            "services": {
                "web": {"networks": {"net": {}}, "depends_on": ["nonexistent"]},
            },
        },
    )
    with pytest.raises(SystemExit):
        parse_compose(compose)


def test_depends_on_rejects_healthy_without_healthcheck(tmp_path):
    compose = _write_compose(
        tmp_path,
        {
            "networks": {"net": {"subnet": "10.0.0.0/24"}},
            "services": {
                "db": {"networks": {"net": {}}},
                "web": {"networks": {"net": {}}, "depends_on": {"db": {"condition": "service_healthy"}}},
            },
        },
    )
    with pytest.raises(SystemExit):
        parse_compose(compose)


def test_masquerade_rejected_with_what_to_do_instead(tmp_path, capsys):
    compose = _write_compose(
        tmp_path,
        {
            "networks": {"lan": {"subnet": "10.0.1.0/24"}, "wan": {"subnet": "10.0.2.0/24"}},
            "services": {
                "router": {
                    "networks": {
                        "lan": {"ipv4_address": "10.0.1.1"},
                        "wan": {"ipv4_address": "10.0.2.1", "masquerade": True},
                    },
                },
            },
        },
    )
    with pytest.raises(SystemExit):
        parse_compose(compose)
    err = capsys.readouterr().err
    assert "router: networks.wan.masquerade is not supported" in err
    assert "net.ipv4.ip_forward" in err and "MASQUERADE" in err
    assert "kernel_args" in err and "init.sh" in err


def test_circular_dependency_detected(tmp_path):
    compose = _write_compose(
        tmp_path,
        {
            "networks": {"net": {"subnet": "10.0.0.0/24"}},
            "services": {
                "a": {"networks": {"net": {}}, "depends_on": ["b"]},
                "b": {"networks": {"net": {}}, "depends_on": ["a"]},
            },
        },
    )
    with pytest.raises(SystemExit):
        parse_compose(compose)


# ── launch order ──────────────────────────────────────────────────────────────


def test_launch_order_no_deps(tmp_path):
    compose = _write_compose(
        tmp_path,
        {
            "networks": {"net": {"subnet": "10.0.0.0/24"}},
            "services": {
                "a": {"networks": {"net": {}}},
                "b": {"networks": {"net": {}}},
            },
        },
    )
    cfg = parse_compose(compose)
    assert len(cfg["_launch_order"]) == 1
    assert set(cfg["_launch_order"][0]) == {"a", "b"}


def test_launch_order_with_deps(tmp_path):
    compose = _write_compose(
        tmp_path,
        {
            "networks": {"net": {"subnet": "10.0.0.0/24"}},
            "services": {
                "db": {"networks": {"net": {}}},
                "cache": {"networks": {"net": {}}},
                "web": {"networks": {"net": {}}, "depends_on": ["db", "cache"]},
            },
        },
    )
    cfg = parse_compose(compose)
    assert len(cfg["_launch_order"]) == 2
    assert set(cfg["_launch_order"][0]) == {"db", "cache"}
    assert cfg["_launch_order"][1] == ["web"]


def test_launch_order_chain(tmp_path):
    compose = _write_compose(
        tmp_path,
        {
            "networks": {"net": {"subnet": "10.0.0.0/24"}},
            "services": {
                "a": {"networks": {"net": {}}},
                "b": {"networks": {"net": {}}, "depends_on": ["a"]},
                "c": {"networks": {"net": {}}, "depends_on": ["b"]},
            },
        },
    )
    cfg = parse_compose(compose)
    assert len(cfg["_launch_order"]) == 3
    assert cfg["_launch_order"][0] == ["a"]
    assert cfg["_launch_order"][1] == ["b"]
    assert cfg["_launch_order"][2] == ["c"]


# ── healthcheck ───────────────────────────────────────────────────────────────


def test_healthcheck_defaults(tmp_path):
    compose = _write_compose(
        tmp_path,
        {
            "networks": {"net": {"subnet": "10.0.0.0/24"}},
            "services": {
                "db": {"networks": {"net": {}}, "healthcheck": {"test": "pg_isready"}},
            },
        },
    )
    cfg = parse_compose(compose)
    hc = cfg["services"]["db"]["healthcheck"]
    assert hc["test"] == "pg_isready"
    assert hc["interval"] == 10
    assert hc["timeout"] == 5
    assert hc["retries"] == 3
    assert hc["start_period"] == 0


def test_healthcheck_custom_values(tmp_path):
    compose = _write_compose(
        tmp_path,
        {
            "networks": {"net": {"subnet": "10.0.0.0/24"}},
            "services": {
                "db": {
                    "networks": {"net": {}},
                    "healthcheck": {
                        "test": "pg_isready",
                        "interval": "15s",
                        "timeout": "3s",
                        "retries": 5,
                        "start_period": "30s",
                    },
                },
            },
        },
    )
    cfg = parse_compose(compose)
    hc = cfg["services"]["db"]["healthcheck"]
    assert hc["interval"] == 15
    assert hc["timeout"] == 3
    assert hc["retries"] == 5
    assert hc["start_period"] == 30


def test_healthcheck_cmd_list_form(tmp_path):
    compose = _write_compose(
        tmp_path,
        {
            "networks": {"net": {"subnet": "10.0.0.0/24"}},
            "services": {
                "db": {
                    "networks": {"net": {}},
                    "healthcheck": {
                        "test": ["CMD", "pg_isready", "-U", "postgres"],
                    },
                },
            },
        },
    )
    cfg = parse_compose(compose)
    assert cfg["services"]["db"]["healthcheck"]["test"] == "pg_isready -U postgres"


def test_quickstart_example_parses():
    """The shipped quickstart example must parse cleanly and produce the
    documented topology — `router` gateways `web` via the `lan` network, with
    its own `router` layer masquerading `wan` out to the host."""
    cfg = parse_compose(str(REPO_ROOT / "examples" / "quickstart" / "pontoon.yml"))

    assert set(cfg["services"]) == {"router", "web"}
    assert set(cfg["networks"]) == {"lan", "wan"}

    router = cfg["services"]["router"]
    assert router["networks"]["lan"]["ipv4_address"] == "10.10.0.1"
    assert router["environment"] == {"WAN_IFACE": "eth1"}
    assert router["kernel_args"]["svc.pre"] == "router"

    web = cfg["services"]["web"]
    assert web["networks"]["lan"]["ipv4_address"] == "10.10.0.80"
    assert web["networks"]["lan"]["gateway"] == "10.10.0.1"
    assert "router" in web["depends_on"]
    assert web["healthcheck"]["test"] == "wget -qO- http://127.0.0.1/"

    # depends_on tiers: router launches first, web second
    assert cfg["_launch_order"] == [["router"], ["web"]]
