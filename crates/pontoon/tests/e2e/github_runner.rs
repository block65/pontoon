//! The stdlib github-runner layer, with a stand-in run.sh: without a JIT
//! config the VM stays up, the real runner's binary runs on its glibc
//! dependencies, and with one the runner is started as pontoon and its exit
//! ends the VM. Needs the host to reach the internet (the image downloads
//! the runner).

use std::fs;
use std::thread;
use std::time::{Duration, Instant};

use crate::harness::{Range, UP_TIMEOUT};

const VM: &str = "runner";

#[test]
fn range() {
    let Some(mut range) = Range::up("github-runner") else {
        return;
    };
    range.check("without a JIT config the VM stays up", |r| {
        r.assert_running(&[VM]);
        let log = fs::read_to_string(r.vm_log(VM)).unwrap_or_default();
        assert!(
            log.contains("github-runner: no GH_RUNNER_JIT, so no runner; the VM stays up"),
            "{log}"
        );
    });
    range.check("the resolver is the uplink's gateway", |r| {
        assert_eq!(
            r.exec(VM, "cat /etc/resolv.conf"),
            "nameserver 10.20.14.254"
        );
    });
    range.check("the runner's own binary runs, as pontoon", |r| {
        let version = r.exec_as(
            VM,
            "pontoon",
            "/opt/actions-runner/bin/Runner.Listener --version",
        );
        assert!(version.starts_with("2."), "{version}");
        assert_eq!(r.exec(VM, "stat -c %U /opt/actions-runner/bin"), "pontoon");
    });
    range.check(
        "with a JIT config the runner starts, and its exit ends the VM",
        |r| {
            r.pontoon(&["down"]);
            r.pontoon_with(&["up"], &[("GH_RUNNER_JIT", "fake-jit-config")], UP_TIMEOUT);
            let deadline = Instant::now() + Duration::from_secs(60);
            while r.ps_status(VM) != "exited" && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(500));
            }
            assert_eq!(r.ps_status(VM), "exited");
            let log = fs::read_to_string(r.vm_log(VM)).unwrap_or_default();
            // The stand-in exits 0 only when started as the runner would be.
            assert!(
                log.contains("github-runner: runner exited with 0; ending the VM"),
                "{log}"
            );
        },
    );
    range.finish();
}
