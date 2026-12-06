//! One VM on a Debian base: the stdlib init on Debian's own userland, with no
//! busybox in the image. Needs the host to reach the internet.

use std::fs;
use std::thread;
use std::time::{Duration, Instant};

use crate::harness::{Range, token};

const VM: &str = "debian-app";

#[test]
fn range() {
    let Some(mut range) = Range::up("debian") else {
        return;
    };
    range.check("vm is running and healthy", |r| {
        r.assert_running(&[VM]);
        r.wait_healthy(VM);
    });
    range.check(
        "ps shows the uplink's switch and its gateway",
        Range::assert_wiring,
    );
    range.check(
        "the init runs on dash, and the image has no busybox, ip or poweroff",
        own_userland,
    );
    range.check(
        "bash's process substitution works, and /dev/shm is a tmpfs",
        |r| {
            assert_eq!(
                r.exec(VM, "bash -c 'cat <(echo substituted)'"),
                "substituted"
            );
            assert_eq!(r.exec(VM, "stat -f -c %T /dev/shm"), "tmpfs");
        },
    );
    range.check("eth0 has the configured address and default route", |r| {
        assert_eq!(r.exec(VM, "hostname -I").trim(), "10.20.13.10");
        // /proc/net/route: the default route's gateway, little-endian hex.
        let routes = r.exec(VM, "cat /proc/net/route");
        assert!(
            routes.lines().any(|line| line
                .split_whitespace()
                .take(3)
                .eq(["eth0", "00000000", "FE0D140A"])),
            "{routes}"
        );
    });
    range.check("the start script ran with the service environment", |r| {
        assert_eq!(r.exec(VM, "cat /run/app-started"), "hello from debian");
    });
    range.check("exec runs as root and as pontoon", |r| {
        let token = token::<16>();
        assert_eq!(
            r.exec_as(VM, "root", &format!("echo {token}; id -un")),
            format!("{token}\nroot")
        );
        assert_eq!(
            r.exec_as(VM, "pontoon", "id -un; echo $HOME"),
            "pontoon\n/home/pontoon"
        );
    });
    // Debian images carry no /etc/hosts (Docker writes one per container),
    // so the init writes it. 127.0.1.1 shows the answer came from that file:
    // a resolver behind .254 may answer localhost itself, never this.
    range.check(
        "localhost and the VM's own name resolve from /etc/hosts",
        |r| {
            assert_eq!(
                r.exec(VM, "getent ahostsv4 localhost | head -n 1 | cut -d' ' -f1"),
                "127.0.0.1"
            );
            assert_eq!(
                r.exec(
                    VM,
                    "getent ahostsv4 \"$(hostname)\" | head -n 1 | cut -d' ' -f1"
                ),
                "127.0.1.1"
            );
        },
    );
    range.check("names resolve through .254", |r| {
        let (status, out) = r.rc(VM, "getent hosts example.com", 15);
        assert_eq!(status, 0, "{out}");
        assert!(!out.trim().is_empty(), "{out}");
    });
    range.check("public HTTPS goes out through .254", |r| {
        let (status, out) = r.rc(
            VM,
            "curl -sS -o /dev/null -w '%{http_code}' --max-time 15 https://example.com/",
            20,
        );
        assert_eq!(status, 0, "{out}");
        assert!(out.starts_with('2') || out.starts_with('3'), "{out}");
    });
    // ttyS0 is its controlling terminal (tty_nr 4:64), so the console has job
    // control: util-linux su -c would have started it a session without one.
    range.check("the console shell runs as pontoon in its home, on its tty", |r| {
        let script = "for p in /proc/[0-9]*; do \
            [ \"$(readlink $p/fd/0)\" = /dev/ttyS0 ] && [ \"$(tr '\\0' ' ' < $p/cmdline)\" = 'sh -l ' ] \
            && echo \"$(stat -c %U $p) $(readlink $p/cwd) $(cut -d' ' -f7 $p/stat)\"; done; true";
        assert_eq!(r.exec(VM, script), "pontoon /home/pontoon 1088");
    });
    range.check("the home volume is seeded from the image", |r| {
        assert_eq!(r.exec_as(VM, "pontoon", "cat ~/.seeded"), "debian seed");
        let seeded = r.state_dir.join("volumes/home/.seeded");
        assert_eq!(fs::read_to_string(seeded).unwrap().trim(), "debian seed");
    });
    range.check(
        "the root is a capped tmpfs: df reports it, and filling it fails with ENOSPC",
        capped_root,
    );
    range.check(
        "the scratch disk holds more than RAM, returns space, and is empty each boot",
        scratch_disk,
    );
    range.check(
        "a guest reset ends QEMU, and start brings it back",
        guest_reset,
    );
    range.finish();
}

fn own_userland(r: &mut Range) {
    assert_eq!(r.exec(VM, "readlink /proc/1/exe"), "/usr/bin/dash");
    let found = r.exec(
        VM,
        "for t in busybox ip poweroff; do command -v $t; done; \
         ls /bin/busybox /usr/bin/busybox /sbin/busybox 2>/dev/null; true",
    );
    assert_eq!(found, "", "the image has these");
}

fn capped_root(r: &mut Range) {
    // The kernel names the initramfs root's type rootfs whichever it is; a
    // tmpfs root has a size, a ramfs one none.
    let mount = r.exec(VM, "grep '^rootfs / ' /proc/mounts");
    assert!(
        mount.contains(",size=") && mount.contains("nr_inodes=0"),
        "{mount}"
    );
    // `df -k /`: its size in KiB, under the VM's 256 MB and well above the image.
    let size: u64 = r
        .exec(VM, "df -k / | tail -n 1")
        .split_whitespace()
        .nth(1)
        .and_then(|kb| kb.parse().ok())
        .expect("df's size");
    assert!((150_000..256 * 1024).contains(&size), "root is {size} KiB");
    // Past the cap, a write fails with ENOSPC rather than the guest running out of memory.
    let (status, out) = r.rc(VM, "dd if=/dev/zero of=/fill bs=1M count=400", 60);
    assert_ne!(status, 0, "{out}");
    assert!(out.contains("No space left on device"), "{out}");
    r.exec(VM, "rm /fill");
    assert_eq!(r.exec(VM, "echo alive"), "alive");
    r.wait_healthy(VM);
}

const WORK: &str = "/home/pontoon/work";

/// Host bytes the scratch disk's file holds.
fn scratch_used(r: &Range) -> u64 {
    use std::os::unix::fs::MetadataExt as _;
    fs::metadata(r.state_dir.join(VM).join("scratch.img")).map_or(0, |meta| meta.blocks() * 512)
}

/// Wait up to 10s for `ok` on the scratch file's host usage.
fn scratch_settles(r: &Range, ok: impl Fn(u64) -> bool) -> u64 {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut used = scratch_used(r);
    while !ok(used) && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(200));
        used = scratch_used(r);
    }
    used
}

fn scratch_disk(r: &mut Range) {
    let mounts = r.exec(VM, &format!("grep ' {WORK} ' /proc/mounts"));
    assert!(
        mounts.contains(" ext4 ") && mounts.contains("discard"),
        "{mounts}"
    );
    assert_eq!(r.exec(VM, &format!("stat -c %U {WORK}")), "pontoon");
    // 400 MB of incompressible data, past the VM's 256 MB of RAM.
    r.exec_timed(
        VM,
        "pontoon",
        &format!("head -c 400M /dev/urandom > {WORK}/big && sync && echo marker > {WORK}/marker"),
        120,
    );
    assert_eq!(
        r.exec(VM, &format!("stat -c %s {WORK}/big")),
        (400_u64 << 20).to_string()
    );
    let used = scratch_settles(r, |used| used >= 400 << 20);
    assert!(used >= 400 << 20, "the host file holds {used} bytes");
    // Deleting hands the blocks back to the host file's holes.
    r.exec(VM, &format!("rm {WORK}/big && sync"));
    let used = scratch_settles(r, |used| used < 64 << 20);
    assert!(used < 64 << 20, "the host file still holds {used} bytes");

    r.pontoon_with(&["restart", VM], &[], Duration::from_mins(2));
    r.wait_healthy(VM);
    r.exec(VM, &format!("test ! -e {WORK}/marker"));
    r.exec_as(VM, "pontoon", &format!("echo marker > {WORK}/marker"));

    r.pontoon(&["down"]);
    assert!(
        !r.state_dir.join(VM).join("scratch.img").exists(),
        "down left the disk"
    );
    r.pontoon_with(&["up"], &[], crate::harness::UP_TIMEOUT);
    r.wait_healthy(VM);
    r.exec(VM, &format!("test ! -e {WORK}/marker"));
}

fn guest_reset(r: &mut Range) {
    let pid = r.pid(VM);
    // Detached and a moment later, so exec reports before the agent goes
    // with the guest.
    r.exec(
        VM,
        "sync; setsid sh -c 'sleep 1; echo b > /proc/sysrq-trigger' </dev/null >/dev/null 2>&1 &",
    );
    let deadline = Instant::now() + Duration::from_secs(15);
    while r.ps_status(VM) != "exited" && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(200));
    }
    assert_eq!(r.ps_status(VM), "exited");
    // SAFETY: kill(2) with signal 0 only asks whether the process exists.
    assert_ne!(unsafe { libc::kill(pid, 0) }, 0, "QEMU {pid} still runs");

    r.pontoon(&["start", VM]);
    assert_eq!(r.ps_status(VM), "running");
    r.wait_healthy(VM);
    assert_eq!(r.exec(VM, "cat /run/app-started"), "hello from debian");
}
