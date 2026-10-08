"""VM state as pontoon reads it from the filesystem and /proc: real locks, real processes."""

import os
import signal
import subprocess
import sys
import time

import pytest

from pontoon import qemu


@pytest.fixture(autouse=True)
def active_project(tmp_path, monkeypatch):
    run = str(tmp_path / "run" / "proj")
    state = str(tmp_path / "state" / "proj")
    monkeypatch.setattr(qemu, "_active", {"project": "proj", "run_dir": run, "state_dir": state, "error": None})
    return run


def _wait_for(predicate, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.02)
    raise AssertionError("condition not reached")


def test_no_vm_dir_is_not_created():
    assert qemu.vm_status("vm") == qemu.NOT_CREATED
    assert qemu.vm_pid("vm") is None


def test_locked_pidfile_is_running_until_its_holder_is_killed(pidfile_holder):
    os.makedirs(qemu.vm_dir("vm"))
    proc = pidfile_holder(qemu.pid_file("vm"), qemu.qemu_name("proj", "vm"))
    assert qemu.lock_holder(qemu.pid_file("vm")) == proc.pid
    assert qemu.vm_pid("vm") == proc.pid
    assert qemu.vm_status("vm") == qemu.RUNNING

    os.kill(proc.pid, signal.SIGKILL)
    proc.wait()
    # SIGKILL leaves the pidfile, pid and all; only the lock is gone.
    assert os.path.exists(qemu.pid_file("vm"))
    assert qemu.vm_status("vm") == qemu.EXITED
    assert qemu.vm_pid("vm") is None


def test_lock_is_released_while_the_dead_holder_is_still_a_zombie(pidfile_holder):
    os.makedirs(qemu.vm_dir("vm"))
    proc = pidfile_holder(qemu.pid_file("vm"), qemu.qemu_name("proj", "vm"))
    os.kill(proc.pid, signal.SIGKILL)
    # Not reaped: kill(pid, 0) still succeeds, the lock does not.
    _wait_for(lambda: qemu.lock_holder(qemu.pid_file("vm")) is None)
    os.kill(proc.pid, 0)
    assert qemu.vm_status("vm") == qemu.EXITED
    proc.wait()


def test_pidfile_naming_a_live_pid_without_its_lock_is_not_running(tmp_path):
    os.makedirs(qemu.vm_dir("vm"))
    # A stale pidfile whose pid has since been reused by a live process (ours).
    with open(qemu.pid_file("vm"), "w") as f:
        f.write(f"{os.getpid()}\n")
    assert qemu.vm_status("vm") == qemu.EXITED


def test_lock_held_by_a_process_of_another_name_is_not_this_vm(pidfile_holder):
    os.makedirs(qemu.vm_dir("vm"))
    other = pidfile_holder(qemu.pid_file("vm"), qemu.qemu_name("other", "vm"))
    assert qemu.vm_pid("vm") is None
    other.kill()
    other.wait()
    pidfile_holder(qemu.pid_file("vm"))  # no -name at all
    assert qemu.vm_pid("vm") is None


def test_asking_who_holds_the_lock_does_not_take_it(pidfile_holder, tmp_path):
    path = str(tmp_path / "pid")
    proc = pidfile_holder(path, "x")
    os.kill(proc.pid, signal.SIGKILL)
    proc.wait()
    assert qemu.lock_holder(path) is None
    # A new holder can still lock it: the query left nothing behind.
    again = pidfile_holder(path, "x")
    assert qemu.lock_holder(path) == again.pid


def test_named_qemus_finds_this_projects_qemus_by_name(tmp_path):
    fake_qemu = tmp_path / qemu.QEMU
    fake_qemu.symlink_to(sys.executable)
    proc = subprocess.Popen(
        [str(fake_qemu), "-c", "import time; time.sleep(60)", "-name", f"guest={qemu.qemu_name('proj', 'vm')}"]
    )
    other = subprocess.Popen(
        [str(fake_qemu), "-c", "import time; time.sleep(60)", "-name", f"guest={qemu.qemu_name('projx', 'vm')}"]
    )
    try:
        _wait_for(lambda: qemu.proc_cmdline(proc.pid)[:1] == [str(fake_qemu)])
        _wait_for(lambda: qemu.proc_cmdline(other.pid)[:1] == [str(fake_qemu)])
        found = qemu.named_qemus("proj", os.getuid())
        assert found.get(proc.pid) == "vm"
        assert other.pid not in found
        assert qemu.named_qemus("proj", os.getuid() + 1) == {}
    finally:
        for p in (proc, other):
            p.kill()
            p.wait()


# Launch, with a stand-in QEMU that behaves as QEMU does at startup.

_FAKE_QEMU = """
import fcntl, os, sys, time
argv = sys.argv
if "--fail" in argv:
    print("qemu-system-x86_64: -device bogus: device not found", file=sys.stderr)
    sys.exit(1)
if "--listen-fd" in argv:
    import socket
    s = socket.socket(fileno=int(argv[argv.index("--listen-fd") + 1]))
    if not s.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN):
        print("qemu-system-x86_64: link fd is not a listening socket", file=sys.stderr)
        sys.exit(1)
fd = os.open(argv[argv.index("-pidfile") + 1], os.O_WRONLY | os.O_CREAT, 0o600)
fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
time.sleep(60)
"""


@pytest.fixture
def fake_launch(tmp_path, monkeypatch):
    def build(vm_name, svc, cfg):
        argv = [sys.executable, "-c", _FAKE_QEMU, "-name", f"guest={qemu.qemu_name('proj', vm_name)}"]
        argv += ["-pidfile", qemu.pid_file(vm_name)]
        argv += [a for fd in qemu.link_fds(vm_name, cfg) for a in ("--listen-fd", str(fd))]
        return argv + (["--fail"] if svc.get("fail") else [])

    monkeypatch.setattr(qemu, "build_qemu_cmd", build)
    cfg = {"services": {"vm": {}}, "_base": str(tmp_path)}
    yield cfg
    for vm in cfg["services"]:
        pid = qemu.vm_pid(vm)
        if pid:
            os.kill(pid, signal.SIGKILL)


def test_launch_returns_once_qemu_holds_its_pidfile(fake_launch):
    cfg = fake_launch
    pid = qemu.launch_vm("vm", cfg["services"]["vm"], cfg)
    assert qemu.vm_pid("vm") == pid
    assert qemu.read_booted("vm") == {"initrd_mtime_ns": None, "env": None}
    for d in (qemu.vm_dir("vm"), qemu.vm_state_dir("vm")):
        assert os.stat(d).st_mode & 0o777 == 0o700
    with pytest.raises(qemu.LaunchError, match="already running"):
        qemu.launch_vm("vm", cfg["services"]["vm"], cfg)


def test_link_listener_inherits_pontoons_listening_socket(fake_launch, short_run_dir):
    cfg = fake_launch
    cfg["services"]["peer"] = {}
    cfg["_links"] = {"wire": {"listener": "vm", "connector": "peer"}}
    cfg["_link_socks"] = qemu.open_link_sockets(cfg)
    try:
        qemu.launch_vm("vm", cfg["services"]["vm"], cfg)
    finally:
        qemu.close_link_sockets(cfg["_link_socks"])


def test_launch_reports_qemu_exiting_at_startup(fake_launch):
    cfg = fake_launch
    cfg["services"]["vm"]["fail"] = True
    with pytest.raises(qemu.LaunchError, match="device not found"):
        qemu.launch_vm("vm", cfg["services"]["vm"], cfg)
    assert qemu.vm_status("vm") == qemu.EXITED


def test_relaunch_keeps_the_previous_logs(fake_launch):
    cfg = fake_launch
    os.makedirs(qemu.vm_state_dir("vm"))
    with open(qemu.vm_log("vm"), "w") as f:
        f.write("previous boot\n")
    qemu.launch_vm("vm", cfg["services"]["vm"], cfg)
    with open(qemu.vm_log("vm") + ".1") as f:
        assert f.read() == "previous boot\n"


def test_booted_record_tracks_initrd_and_environment(tmp_path):
    build = tmp_path / "vm" / "build"
    build.mkdir(parents=True)
    initrd = build / "initrd-vm.gz"
    initrd.write_bytes(b"one")
    cfg = {"services": {"vm": {"environment": {"A": "1"}}}, "_base": str(tmp_path)}
    os.makedirs(qemu.vm_dir("vm"))
    qemu.write_booted("vm", cfg)
    assert not qemu.booted_stale("vm", cfg)
    assert not qemu.env_changed("vm", cfg)

    cfg["services"]["vm"]["environment"]["A"] = "2"
    assert qemu.env_changed("vm", cfg)
    assert not qemu.booted_stale("vm", cfg)

    mtime = initrd.stat().st_mtime_ns + 10**9
    os.utime(initrd, ns=(mtime, mtime))
    assert qemu.booted_stale("vm", cfg)


def test_vm_without_a_record_counts_as_stale(tmp_path):
    build = tmp_path / "vm" / "build"
    build.mkdir(parents=True)
    (build / "initrd-vm.gz").write_bytes(b"")
    assert qemu.booted_stale("vm", {"services": {"vm": {}}, "_base": str(tmp_path)})
