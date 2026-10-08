"""Tests for compose-style interpolation, dotenv parsing and service environments."""

import json
import os
import re
import stat
import subprocess

import pytest
import yaml

from pontoon import commands, qemu
from pontoon.compose import parse_compose
from pontoon.environment import (
    InterpolationError,
    interpolate,
    parse_dotenv,
    render_guest_env,
)
from pontoon.qemu import build_qemu_cmd, env_digest, guest_env_file, write_guest_env


def _vars(**values):
    return values.get


# ── interpolation ─────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "text, expected",
    [
        ("$A", "a"),
        ("${A}", "a"),
        ("x${A}y$A.z", "xaya.z"),
        ("$$A", "$A"),
        ("$${A}", "${A}"),
        ("cost $$5", "cost $5"),
        ("${EMPTY:-d}", "d"),
        ("${EMPTY-d}", ""),
        ("${UNSET:-d}", "d"),
        ("${UNSET-d}", "d"),
        ("${A:-d}", "a"),
        ("${A:+r}", "r"),
        ("${EMPTY:+r}", ""),
        ("${EMPTY+r}", "r"),
        ("${UNSET+r}", ""),
        ("${UNSET:-${A}-${B:-b}}", "a-b"),
        ("${A?}", "a"),
        ("${UNSET:-}", ""),
    ],
)
def test_interpolate_matches_compose(text, expected):
    assert interpolate(text, _vars(A="a", EMPTY="")) == expected


@pytest.mark.parametrize("text", ["$(cat x)", "$1", "a $ b", "trailing $", "${", "${A", "${1}", "${A!x}"])
def test_interpolate_rejects_a_bare_dollar(text):
    with pytest.raises(InterpolationError):
        interpolate(text, _vars(A="a"))


@pytest.mark.parametrize("text", ["${UNSET:?need it}", "${EMPTY:?need it}", "${UNSET?need it}"])
def test_required_variable_without_value_fails_with_its_message(text):
    with pytest.raises(InterpolationError, match="need it"):
        interpolate(text, _vars(EMPTY=""))


def test_empty_satisfies_required_without_colon():
    assert interpolate("${EMPTY?need it}", _vars(EMPTY="")) == ""


def test_unset_variable_is_blank_and_reported_once_used():
    unset: set[str] = set()
    assert interpolate("$NOPE-${ALSO}-${A:-$UNUSED}", _vars(A="a"), unset) == "--a"
    # UNUSED sits in a default that was not taken, so it is not reported.
    assert unset == {"NOPE", "ALSO"}


# ── dotenv ────────────────────────────────────────────────────────────────────


def test_dotenv_formats():
    text = "\n".join(
        [
            "# comment",
            "",
            "PLAIN=value  # trailing comment",
            "HASH=a#b",
            "export EXPORTED=yes",
            "SPACED = padded ",
            "SINGLE='lit $A \\n # not a comment'",
            'DOUBLE="tab\\there \\"q\\" \\$A $A"',
            "MULTI='line one",
            "line two'",
            "REF=${PLAIN}-$A",
            "EMPTY=",
            "INHERITED",
            "ABSENT",
        ]
    )
    env = parse_dotenv(text, _vars(A="host", INHERITED="from-host"))
    assert env == {
        "PLAIN": "value",
        "HASH": "a#b",
        "EXPORTED": "yes",
        "SPACED": "padded",
        "SINGLE": "lit $A \\n # not a comment",
        "DOUBLE": 'tab\there "q" $A host',
        "MULTI": "line one\nline two",
        "REF": "value-host",
        "EMPTY": "",
        "INHERITED": "from-host",
    }


@pytest.mark.parametrize("text", ["A='open", 'A="open', "A='x' junk", "NO SPACE=1", "A=$(x)"])
def test_dotenv_rejects_malformed_lines_naming_the_line(text):
    with pytest.raises(InterpolationError, match=r"\.env:1"):
        parse_dotenv(text, _vars())


# ── pontoon.yml ───────────────────────────────────────────────────────────────


def _compose(tmp_path, services: dict, **files) -> str:
    for name, content in files.items():
        (tmp_path / name.replace("_", ".")).write_text(content)
    p = tmp_path / "pontoon.yml"
    p.write_text(yaml.dump({"networks": {}, "services": services}))
    return str(p)


@pytest.fixture
def host_env(monkeypatch):
    for k in list(os.environ):
        if k.startswith("PT_"):
            monkeypatch.delenv(k)
    return monkeypatch


def test_interpolation_takes_the_shell_over_dotenv(tmp_path, host_env):
    host_env.setenv("PT_SHELL", "shell")
    compose = _compose(
        tmp_path,
        {"vm": {"kernel_args": {"a": "${PT_SHELL}", "b": "${PT_DOTENV}", "c": "$$PT_SHELL"}}},
        _env="PT_SHELL=dotenv\nPT_DOTENV=dotenv\n",
    )
    args = parse_compose(compose)["services"]["vm"]["kernel_args"]
    assert args == {"a": "shell", "b": "dotenv", "c": "$PT_SHELL"}


def test_dotenv_does_not_reach_the_vm(tmp_path, host_env):
    compose = _compose(tmp_path, {"vm": {}}, _env="PT_ONLY_INTERPOLATION=1\n")
    assert "environment" not in parse_compose(compose)["services"]["vm"]


def test_environment_overrides_env_files_and_later_files_win(tmp_path, host_env):
    host_env.setenv("PT_FROM_HOST", "host")
    compose = _compose(
        tmp_path,
        {
            "vm": {
                "env_file": ["one.env", {"path": "two.env"}, {"path": "missing.env", "required": False}],
                "environment": {"BOTH": "environment", "NUM": 5, "FLAG": True, "PT_FROM_HOST": None},
            }
        },
        one_env="ONE=1\nBOTH=one\nSHARED=one\n",
        two_env="SHARED=two\nBOTH=two\n",
    )
    env = parse_compose(compose)["services"]["vm"]["environment"]
    assert env == {
        "ONE": "1",
        "SHARED": "two",
        "BOTH": "environment",
        "NUM": "5",
        "FLAG": "true",
        "PT_FROM_HOST": "host",
    }


def test_environment_list_form(tmp_path, host_env):
    host_env.setenv("PT_PASSED", "through")
    compose = _compose(
        tmp_path,
        {"vm": {"environment": ["A=1", "B=x=y", "EMPTY=", "PT_PASSED", "PT_NOT_SET"]}},
    )
    env = parse_compose(compose)["services"]["vm"]["environment"]
    assert env == {"A": "1", "B": "x=y", "EMPTY": "", "PT_PASSED": "through"}


def test_bare_key_takes_its_value_from_dotenv_too(tmp_path, host_env):
    compose = _compose(tmp_path, {"vm": {"environment": ["PT_IN_DOTENV"]}}, _env="PT_IN_DOTENV=dotenv\n")
    assert parse_compose(compose)["services"]["vm"]["environment"] == {"PT_IN_DOTENV": "dotenv"}


def test_env_file_values_interpolate_from_the_project(tmp_path, host_env):
    host_env.setenv("PT_HOST", "h")
    compose = _compose(
        tmp_path,
        {"vm": {"env_file": "${PT_WHICH:-svc}.env"}},
        svc_env="URL=postgres://${PT_HOST}/${PT_DB:-app}\nLIT='${PT_HOST}'\n",
    )
    env = parse_compose(compose)["services"]["vm"]["environment"]
    assert env == {"URL": "postgres://h/app", "LIT": "${PT_HOST}"}


@pytest.mark.parametrize(
    "service, message",
    [
        ({"env_file": "nope.env"}, "nope.env not found"),
        ({"environment": {"BAD-NAME": "x"}}, "cannot export: BAD-NAME"),
        ({"environment": {"A": ["list"]}}, "must be a string"),
        ({"environment": "A=1"}, "map or a list"),
        ({"kernel_args": {"x": "$(date)"}}, r"services\.vm\.kernel_args\.x.*\$\$"),
        ({"kernel_args": {"x": "${PT_NEED:?set PT_NEED}"}}, "set PT_NEED"),
    ],
)
def test_bad_environment_is_an_error(tmp_path, host_env, capsys, service, message):
    with pytest.raises(SystemExit):
        parse_compose(_compose(tmp_path, {"vm": service}))
    assert re.search(message, capsys.readouterr().err)


def test_unset_variable_warns(tmp_path, host_env, capsys):
    parse_compose(_compose(tmp_path, {"vm": {"kernel_args": {"x": "${PT_UNSET}"}}}))
    assert '"PT_UNSET" variable is not set' in capsys.readouterr().err


def test_config_shows_the_resolved_environment(tmp_path, host_env, capsys):
    compose = _compose(tmp_path, {"vm": {"env_file": "a.env", "environment": {"B": "2"}}}, a_env="A=1\n")
    commands.cmd_config(parse_compose(compose))
    svc = json.loads(capsys.readouterr().out)["services"]["vm"]
    assert svc["environment"] == {"A": "1", "B": "2"}
    assert "env_file" not in svc


# ── delivery to the guest ─────────────────────────────────────────────────────


@pytest.fixture
def active_project(tmp_path, monkeypatch):
    run = str(tmp_path / "run")
    monkeypatch.setitem(qemu._active, "run_dir", run)
    monkeypatch.setitem(qemu._active, "owner", str(tmp_path / "pontoon.yml"))
    os.makedirs(qemu.share_dir("vm"))
    return run


SECRET = "s3cr3t-'quoted' \"double\" $HOME `tick` \\ \n newline"


def _guest_shell_reads(path: str, name: str) -> str:
    """What a POSIX shell sourcing the file, as the guest init does, gets for `name`."""
    return subprocess.run(
        ["sh", "-c", f'. "$1"; printf %s "${name}"', "sh", path], capture_output=True, text=True, check=True
    ).stdout


def test_guest_env_file_round_trips_any_value_and_is_private(active_project):
    write_guest_env("vm", {"environment": {"SECRET": SECRET, "EMPTY": ""}})
    path = guest_env_file("vm")
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert _guest_shell_reads(path, "SECRET") == SECRET
    assert _guest_shell_reads(path, "EMPTY") == ""


def test_render_quotes_single_quotes():
    assert render_guest_env({"A": "it's"}) == "export A='it'\\''s'\n"


def test_no_environment_leaves_no_file_and_clears_a_stale_one(active_project):
    path = guest_env_file("vm")
    with open(path, "w") as f:
        f.write("export OLD=1\n")
    write_guest_env("vm", {})
    assert not os.path.exists(path)


def test_guest_planted_symlink_is_replaced_not_followed(active_project, tmp_path):
    target = tmp_path / "victim"
    target.write_text("untouched")
    os.symlink(target, guest_env_file("vm"))
    write_guest_env("vm", {"environment": {"A": "1"}})
    assert target.read_text() == "untouched"
    assert not os.path.islink(guest_env_file("vm"))


def test_guest_planted_directory_is_replaced(active_project):
    os.makedirs(os.path.join(guest_env_file("vm"), "sub"))
    write_guest_env("vm", {"environment": {"A": "1"}})
    assert os.path.isfile(guest_env_file("vm"))


def test_values_stay_off_the_qemu_command_line(active_project):
    svc = {"environment": {"SECRET": "hunter2-on-argv"}, "networks": {}}
    cfg = {"defaults": {"kernel": "/k"}, "networks": {}, "services": {"vm": svc}, "_base": "/tmp"}
    argv = build_qemu_cmd("vm", svc, cfg)
    assert not any("hunter2" in a for a in argv), argv
    # The share the init reads it from is the one QEMU exports to the guest.
    assert f"local,id=fs0,path={qemu.share_dir('vm')},security_model=none" in argv


def test_env_digest_changes_with_any_value_and_hides_it(active_project):
    a = env_digest({"environment": {"P": "one"}})
    assert a == env_digest({"environment": {"P": "one"}})
    assert a != env_digest({"environment": {"P": "two"}})
    assert env_digest({}) is None
    assert stat.S_IMODE(os.stat(os.path.join(active_project, "env.key")).st_mode) == 0o600
