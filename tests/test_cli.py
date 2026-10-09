"""Tests for how the CLI reads compose-style arguments."""

import pytest

from pontoon.cli import guest_command, parse_args


@pytest.mark.parametrize("cmd", ["up", "down", "build", "ps", "logs", "rm"])
def test_service_commands_take_a_list_of_services(cmd):
    assert parse_args([cmd]).vm == []
    assert parse_args([cmd, "web", "db"]).vm == ["web", "db"]


def test_exec_passes_words_after_the_service_to_the_guest_verbatim():
    args = parse_args(["exec", "-u", "root", "--timeout", "5", "web", "ls", "-la", "--user", "x"])
    assert (args.user, args.timeout, args.vm) == ("root", 5, "web")
    assert args.command == ["ls", "-la", "--user", "x"]
    assert guest_command(args.command) == "ls -la --user x"


def test_exec_quotes_separate_words_apart():
    assert guest_command(parse_args(["exec", "web", "printf", "%s\n", "a b", "$HOME"]).command) == (
        "printf '%s\n' 'a b' '$HOME'"
    )


def test_exec_runs_one_word_as_a_shell_command_line():
    assert guest_command(parse_args(["exec", "web", "ls | wc -l"]).command) == "ls | wc -l"


def test_exec_drops_a_double_dash_before_the_command():
    assert parse_args(["exec", "web", "--", "-x"]).command == ["-x"]


def test_exec_requires_a_command(capsys):
    with pytest.raises(SystemExit):
        parse_args(["exec", "web"])
    assert "command" in capsys.readouterr().err


def test_rm_stop_flag():
    assert parse_args(["rm", "-s", "web"]).stop
    assert not parse_args(["rm"]).stop


def test_cp_takes_source_and_destination():
    args = parse_args(["cp", "web:/etc/hosts", "."])
    assert (args.src, args.dest) == ("web:/etc/hosts", ".")
