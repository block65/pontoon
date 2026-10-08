"""Shared fixtures: processes that hold a pidfile lock the way QEMU does."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable, Iterator

import pytest

from pontoon import qemu

# Takes the lock QEMU's -pidfile takes (lockf F_TLOCK: a POSIX write lock on
# the whole file), writes its pid, says so and sleeps. Its argv carries
# whatever -name the test gives it, as a QEMU's would.
_HOLDER = """
import fcntl, os, sys, time
fd = os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT, 0o600)
fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
os.ftruncate(fd, 0)
os.write(fd, f"{os.getpid()}\\n".encode())
print("locked", flush=True)
time.sleep(120)
"""


@pytest.fixture
def pidfile_holder() -> Iterator[Callable[..., subprocess.Popen]]:
    """Start processes that lock a pidfile; each is killed at teardown."""
    procs: list[subprocess.Popen] = []

    def start(path: str, name: str | None = None) -> subprocess.Popen:
        argv = [sys.executable, "-c", _HOLDER, path]
        if name is not None:
            argv += ["-name", f"guest={name}"]
        proc = subprocess.Popen(argv, stdout=subprocess.PIPE, text=True)
        procs.append(proc)
        assert proc.stdout.readline().strip() == "locked"
        return proc

    yield start
    for proc in procs:
        proc.kill()
        proc.wait()


@pytest.fixture
def short_run_dir(monkeypatch) -> Iterator[str]:
    """A runtime directory short enough for the AF_UNIX sockets under it, made the active project's."""
    run = tempfile.mkdtemp(prefix="pt-")
    monkeypatch.setitem(qemu._active, "run_dir", run)
    yield run
    shutil.rmtree(run, ignore_errors=True)
