//! The stdlib init's route block, run verbatim against a fake `ip`.
//!
//! The fake refuses `route replace` for the first N attempts per destination,
//! as the kernel does while the gateway's connected route is not up yet.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use pontoon::assets::{self, STDLIB_INIT};

/// `route replace DEST via GW` exits 2 until it has been called `$IP_FAIL_UNTIL`
/// times for DEST, then sets DEST's FIB entry; `route show DEST` prints it.
const FAKE_IP: &str = r#"#!/bin/sh
state="$IP_STATE"
key=$(printf '%s' "$3" | tr './' '__')
case "$2" in
  replace)
    n=$(cat "$state/att_$key" 2>/dev/null || echo 0); n=$((n + 1)); echo "$n" > "$state/att_$key"
    if [ "$n" -lt "${IP_FAIL_UNTIL:-1}" ]; then
      echo "RTNETLINK answers: Network is unreachable" >&2; exit 2
    fi
    printf '%s via %s dev eth0 \n' "${3%/32}" "$5" > "$state/fib_$key"
    ;;
  show)
    cat "$state/fib_$key" 2>/dev/null || true
    ;;
esac
"#;

fn route_block() -> String {
    let init =
        std::str::from_utf8(assets::get(STDLIB_INIT).expect("embedded").data).expect("UTF-8");
    let start = init.find("# >>> route apply").expect("start marker");
    let start = start + init[start..].find('\n').expect("marker line") + 1;
    let end = init.find("# <<< route apply").expect("end marker");
    init[start..end].to_owned()
}

fn executable(path: &Path, text: &str) {
    fs::write(path, text).expect("write");
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod");
}

struct Run {
    output: Output,
    state: PathBuf,
    _dir: tempfile::TempDir,
}

impl Run {
    fn key(dest: &str) -> String {
        dest.replace(['.', '/'], "_")
    }

    fn fib(&self, dest: &str) -> String {
        fs::read_to_string(self.state.join(format!("fib_{}", Self::key(dest)))).unwrap_or_default()
    }

    fn attempts(&self, dest: &str) -> u32 {
        fs::read_to_string(self.state.join(format!("att_{}", Self::key(dest))))
            .map_or(0, |text| text.trim().parse().expect("a count"))
    }

    fn stdout(&self) -> String {
        String::from_utf8_lossy(&self.output.stdout).into_owned()
    }

    fn stderr(&self) -> String {
        String::from_utf8_lossy(&self.output.stderr).into_owned()
    }
}

fn run(net_gw: &str, net_route: &str, fail_until: u32, seed_fib: &[(&str, &str)]) -> Run {
    let dir = tempfile::tempdir().expect("tempdir");
    let bin = dir.path().join("bin");
    let state = dir.path().join("state");
    fs::create_dir(&bin).expect("bin");
    fs::create_dir(&state).expect("state");
    executable(&bin.join("ip"), FAKE_IP);
    // The retry loop runs at full speed.
    executable(&bin.join("sleep"), "#!/bin/sh\nexit 0\n");
    for (dest, line) in seed_fib {
        fs::write(state.join(format!("fib_{}", Run::key(dest))), line).expect("seed");
    }
    let block = dir.path().join("routes.sh");
    fs::write(&block, route_block()).expect("block");
    let output = Command::new("sh")
        .arg("-c")
        .arg(format!("set -e; . '{}'; echo BLOCK_DONE", block.display()))
        .env_clear()
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .env("IP_STATE", &state)
        .env("IP_FAIL_UNTIL", fail_until.to_string())
        .env("NET_GW", net_gw)
        .env("NET_ROUTE", net_route)
        .output()
        .expect("run sh");
    Run {
        output,
        state,
        _dir: dir,
    }
}

#[test]
fn routes_install_when_the_link_is_ready() {
    let run = run(
        "10.1.2.1",
        "10.2.1.90/32=10.1.2.1,10.2.1.50/32=10.1.2.1",
        1,
        &[],
    );
    assert!(run.output.status.success(), "{}", run.stderr());
    assert!(run.fib("default").contains("default via 10.1.2.1 "));
    assert!(run.fib("10.2.1.90/32").contains("10.2.1.90 via 10.1.2.1 "));
    assert!(run.fib("10.2.1.50/32").contains("10.2.1.50 via 10.1.2.1 "));
}

#[test]
fn routes_survive_a_link_that_is_not_ready() {
    // The boot race: every install is refused for the first few attempts.
    for fail_until in [2, 3, 7] {
        let run = run(
            "10.1.2.1",
            "10.2.1.90/32=10.1.2.1,192.168.1.0/24=10.1.2.2",
            fail_until,
            &[],
        );
        assert!(run.output.status.success(), "{}", run.stderr());
        assert!(run.stdout().contains("BLOCK_DONE"));
        assert!(run.fib("default").contains("default via 10.1.2.1 "));
        assert!(run.fib("10.2.1.90/32").contains("10.2.1.90 via 10.1.2.1 "));
        assert!(
            run.fib("192.168.1.0/24")
                .contains("192.168.1.0/24 via 10.1.2.2 ")
        );
        assert_eq!(run.attempts("default"), fail_until);
        assert!(!run.stderr().contains("warning"), "{}", run.stderr());
    }
}

#[test]
fn a_gateway_prefix_is_not_mistaken_for_the_gateway() {
    // A route via 10.1.2.10 must not satisfy the check for 10.1.2.1.
    let run = run(
        "10.1.2.1",
        "",
        3,
        &[("default", "default via 10.1.2.10 dev eth0 \n")],
    );
    assert!(run.output.status.success(), "{}", run.stderr());
    assert!(run.fib("default").contains("default via 10.1.2.1 "));
    assert_eq!(run.attempts("default"), 3);
}

#[test]
fn an_unreachable_route_gives_up_loudly_without_failing_boot() {
    let run = run("", "10.2.1.90/32=10.1.2.1", 10_000, &[]);
    assert!(run.output.status.success(), "{}", run.stderr());
    assert!(run.stdout().contains("BLOCK_DONE"));
    assert!(
        run.stderr()
            .contains("warning: route 10.2.1.90/32 via 10.1.2.1 not in FIB")
    );
    assert_eq!(run.fib("10.2.1.90/32"), "");
    assert_eq!(run.attempts("10.2.1.90/32"), 30);
}

#[test]
fn no_routes_requested_touches_nothing() {
    let run = run("", "", 1, &[]);
    assert!(run.output.status.success(), "{}", run.stderr());
    assert_eq!(run.attempts("default"), 0);
    assert_eq!(run.fib("default"), "");
}
