"""Where pontoon keeps runtime and state files, for a user, under sudo, and as root."""

import os
import stat

import pytest

from pontoon import paths


@pytest.fixture
def env(tmp_path, monkeypatch):
    """A clean environment with a fake /run/user; returns the tmp dir."""
    for var in ("XDG_RUNTIME_DIR", "XDG_STATE_HOME", "SUDO_UID", "SUDO_GID"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(paths, "USER_RUNTIME_BASE", str(tmp_path / "run-user"))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    return tmp_path


def test_xdg_runtime_dir_is_used(env, monkeypatch):
    xdg = env / "xdg"
    xdg.mkdir()
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(xdg))
    assert paths.runtime_root() == f"{xdg}/pontoon"


def test_run_user_is_the_fallback(env):
    user_dir = env / "run-user" / str(os.getuid())
    user_dir.mkdir(parents=True)
    assert paths.runtime_root() == f"{user_dir}/pontoon"


def test_no_runtime_dir_is_an_error_not_tmp(env):
    with pytest.raises(paths.PathError, match="XDG_RUNTIME_DIR is unset"):
        paths.runtime_root()


def test_relative_runtime_dir_is_ignored(env, monkeypatch):
    monkeypatch.setenv("XDG_RUNTIME_DIR", "relative")
    with pytest.raises(paths.PathError):
        paths.runtime_root()


def test_state_defaults_to_local_state(env, monkeypatch):
    assert paths.state_root() == f"{env}/home/.local/state/pontoon"
    monkeypatch.setenv("XDG_STATE_HOME", str(env / "st"))
    assert paths.state_root() == f"{env}/st/pontoon"


def test_sudo_resolves_the_callers_directories(env, monkeypatch):
    monkeypatch.setattr(os, "getuid", lambda: 0)
    me = os.stat(env).st_uid
    monkeypatch.setenv("SUDO_UID", str(me))
    # root's own runtime dir, which sudo may pass on, is not the caller's.
    roots = env / "root-run"
    roots.mkdir()
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(roots))
    monkeypatch.setattr(paths, "_owned_dir", lambda path, uid: path == str(env / "run-user" / str(me)))
    (env / "run-user" / str(me)).mkdir(parents=True)
    assert paths.runtime_root() == f"{env}/run-user/{me}/pontoon"
    assert paths.state_root().endswith("/.local/state/pontoon")
    assert not paths.state_root().startswith(str(env / "home"))  # from the passwd entry, not root's $HOME


def test_real_root_uses_system_directories(env, monkeypatch):
    monkeypatch.setattr(os, "getuid", lambda: 0)
    assert paths.runtime_root() == "/run/pontoon"
    assert paths.state_root() == "/var/lib/pontoon"


def test_ensure_dir_makes_every_new_level_private(tmp_path):
    target = tmp_path / "a" / "b" / "c"
    paths.ensure_dir(str(target))
    for d in (tmp_path / "a", tmp_path / "a" / "b", target):
        assert stat.S_IMODE(os.stat(d).st_mode) == 0o700
    os.chmod(target, 0o755)
    paths.ensure_dir(str(target))
    assert stat.S_IMODE(os.stat(target).st_mode) == 0o700
