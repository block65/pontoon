//! Every stdlib SFTP client against one OpenSSH server, through sftp-probe.

use std::collections::BTreeMap;

use serde_json::Value;

use crate::harness::Range;

const SERVER: &str = "10.20.9.2";

/// Each client VM and the probes its layers give it.
const VMS: [(&str, &[&str]); 11] = [
    (
        "c-alpine-3-1",
        &[
            "curl-7.49.1-libssh2-1.4.3",
            "lftp-4.6.0",
            "openssh-6.7p1",
            "putty-0.67",
        ],
    ),
    (
        "c-alpine-3-5",
        &["openssh-7.4p1", "phpseclib-1.0.5", "phpseclib-2.0.4"],
    ),
    ("c-alpine-3-6", &["paramiko-1.18.5", "putty-0.71"]),
    ("c-alpine-3-10", &["curl-7.66.0-libssh2-1.9.0"]),
    (
        "c-alpine-3-15",
        &["openssh-8.8p1", "paramiko-2.8.1", "putty-0.76"],
    ),
    (
        "c-alpine-3-22",
        &[
            "curl-8.14.1-libssh2-1.11.1",
            "fzsftp-3.68.1",
            "go-xcrypto-0.0.0-20190820",
            "go-xcrypto-0.59.0",
            "lftp-4.9.2",
            "openssh-10.0p2",
            "putty-0.83",
            "rclone-1.40",
            "rclone-1.76.0",
        ],
    ),
    (
        "c-scripting",
        &[
            "asyncssh-2.24.1",
            "net-ssh-8.2.0",
            "paramiko-5.1.0",
            "phpseclib-3.0.59",
            "ssh2-0.5.5",
            "ssh2-1.17.0",
        ],
    ),
    (
        "c-developer",
        &[
            "pysftp-0.2.9",
            "russh-sftp-4.0.0",
            "rust-ssh2-0.9.7",
            "ssh2-sftp-client-12.1.1",
        ],
    ),
    (
        "c-java",
        &[
            "jsch-0.1.55",
            "jsch-mwiede-2.28.8",
            "mina-sshd-2.2.0",
            "mina-sshd-2.20.0",
        ],
    ),
    ("c-dotnet", &["sshnet-2016.0.0", "sshnet-2026.0.1"]),
    ("c-winscp", &["winscp-6.7.1"]),
];

/// The clients that can verify an RSA host key only with SHA-1 `ssh-rsa`,
/// so fail on port 2023, which signs with rsa-sha2 alone.
const SSH_RSA_ONLY: [&str; 16] = [
    "curl-7.49.1-libssh2-1.4.3",
    "curl-7.66.0-libssh2-1.9.0",
    "go-xcrypto-0.0.0-20190820",
    "jsch-0.1.55",
    "lftp-4.6.0",
    "mina-sshd-2.2.0",
    "openssh-6.7p1",
    "paramiko-1.18.5",
    "paramiko-2.8.1",
    "phpseclib-1.0.5",
    "phpseclib-2.0.4",
    "putty-0.67",
    "putty-0.71",
    "rclone-1.40",
    "ssh2-0.5.5",
    "sshnet-2016.0.0",
];

/// The clients with no exec channel: file transfer tools.
const NO_EXEC: [&str; 9] = [
    "curl-7.49.1-libssh2-1.4.3",
    "curl-7.66.0-libssh2-1.9.0",
    "curl-8.14.1-libssh2-1.11.1",
    "fzsftp-3.68.1",
    "lftp-4.6.0",
    "lftp-4.9.2",
    "rclone-1.40",
    "rclone-1.76.0",
    "ssh2-sftp-client-12.1.1",
];

/// The clients that cannot sign in with an Ed25519 key.
const NO_ED25519_KEY: [&str; 11] = [
    "curl-7.49.1-libssh2-1.4.3",
    "jsch-0.1.55",
    "mina-sshd-2.2.0",
    "mina-sshd-2.20.0",
    "paramiko-1.18.5",
    "phpseclib-1.0.5",
    "phpseclib-2.0.4",
    "pysftp-0.2.9",
    "putty-0.67",
    "ssh2-0.5.5",
    "sshnet-2016.0.0",
];

/// The clients that sign with an RSA key as `ssh-rsa` (SHA-1) when the
/// server allows it: those with no rsa-sha2, and SSH.NET, which tries it
/// first.
const RSA_KEY_SIGNS_SSH_RSA: [&str; 17] = [
    "curl-7.49.1-libssh2-1.4.3",
    "curl-7.66.0-libssh2-1.9.0",
    "go-xcrypto-0.0.0-20190820",
    "jsch-0.1.55",
    "lftp-4.6.0",
    "mina-sshd-2.2.0",
    "openssh-6.7p1",
    "paramiko-1.18.5",
    "paramiko-2.8.1",
    "phpseclib-1.0.5",
    "phpseclib-2.0.4",
    "putty-0.67",
    "putty-0.71",
    "rclone-1.40",
    "ssh2-0.5.5",
    "sshnet-2016.0.0",
    "sshnet-2026.0.1",
];

#[test]
fn range() {
    let Some(mut range) = Range::up("sftp-clients") else {
        return;
    };
    range.check("the server and every client VM run", vms_run);
    range.check("each VM lists the probes its layers give it", probes_listed);
    range.check(
        "every client puts a file on 22 and 2022",
        puts_on_22_and_2022,
    );
    range.check(
        "only clients that know rsa-sha2 reach the rsa-sha2-only 2023",
        rsa_sha2_only_port,
    );
    range.check("exec reports the command's exit status", exec_status);
    range.check(
        "every client signs in with an RSA key, and says how it signed",
        rsa_key,
    );
    range.check(
        "clients with Ed25519 sign in with an Ed25519 key, the rest stop at auth",
        ed25519_key,
    );
    range.check("a wrong password stops at auth", wrong_password);
    range.finish();
}

fn vms_run(r: &mut Range) {
    let vms: Vec<&str> = VMS.iter().map(|(vm, _)| *vm).collect();
    r.assert_running(&vms);
    r.wait_healthy("sftp-server");
}

fn probes_listed(r: &mut Range) {
    for (vm, probes) in VMS {
        let mut listed: Vec<String> = r
            .exec(vm, "sftp-probe list")
            .lines()
            .map(str::to_owned)
            .collect();
        listed.sort();
        assert_eq!(listed, probes, "{vm}");
    }
}

fn puts_on_22_and_2022(r: &mut Range) {
    for port in [22, 2022] {
        for (probe, report) in run_all(
            r,
            &format!("put {SERVER} {port} probe /tmp/f {{probe}}-{port}.txt"),
        ) {
            assert_eq!(report["ok"], true, "{probe} on {port}: {report}");
            assert_eq!(report["stage"], "done", "{probe} on {port}");
        }
    }
    let homes = r.exec("sftp-server", "ls /home/probe");
    for (_, probes) in VMS {
        for probe in probes {
            for port in [22, 2022] {
                assert!(
                    homes.lines().any(|f| f == format!("{probe}-{port}.txt")),
                    "{probe}-{port}.txt not on the server:\n{homes}"
                );
            }
        }
    }
}

fn rsa_sha2_only_port(r: &mut Range) {
    for (probe, report) in run_all(
        r,
        &format!("put {SERVER} 2023 probe /tmp/f {{probe}}-2023.txt"),
    ) {
        if SSH_RSA_ONLY.contains(&probe.as_str()) {
            assert_eq!(report["ok"], false, "{probe}: {report}");
            assert_eq!(report["stage"], "handshake", "{probe}: {report}");
        } else {
            assert_eq!(report["ok"], true, "{probe}: {report}");
        }
    }
}

fn exec_status(r: &mut Range) {
    for (probe, report) in run_all(r, &format!("exec {SERVER} 22 probe 'exit 3'")) {
        if NO_EXEC.contains(&probe.as_str()) {
            assert_eq!(report["ok"], false, "{probe}: {report}");
            assert_eq!(report["stage"], "session", "{probe}: {report}");
        } else {
            assert_eq!(report["ok"], true, "{probe}: {report}");
            assert_eq!(report["exit_status"], 3, "{probe}: {report}");
        }
    }
}

fn rsa_key(r: &mut Range) {
    let reports = run_all_with_key(
        r,
        "rsa-2048",
        &format!("put {SERVER} 22 probe /tmp/f {{probe}}-rsa.txt"),
    );
    for (probe, report) in reports {
        assert_eq!(report["ok"], true, "{probe}: {report}");
        assert_eq!(report["auth"], "publickey", "{probe}");
        let alg = report["key_alg"].as_str();
        if RSA_KEY_SIGNS_SSH_RSA.contains(&probe.as_str()) {
            assert_eq!(alg, Some("ssh-rsa"), "{probe}: {report}");
        } else {
            assert!(
                matches!(alg, None | Some("rsa-sha2-256" | "rsa-sha2-512")),
                "{probe}: {report}"
            );
        }
    }
}

fn ed25519_key(r: &mut Range) {
    let reports = run_all_with_key(
        r,
        "ed25519",
        &format!("put {SERVER} 22 probe /tmp/f {{probe}}-ed25519.txt"),
    );
    for (probe, report) in reports {
        if NO_ED25519_KEY.contains(&probe.as_str()) {
            assert_eq!(report["ok"], false, "{probe}: {report}");
            assert_eq!(report["stage"], "auth", "{probe}: {report}");
            assert_eq!(report["key_alg"], Value::Null, "{probe}: {report}");
        } else {
            assert_eq!(report["ok"], true, "{probe}: {report}");
            assert_eq!(report["key_alg"], "ssh-ed25519", "{probe}: {report}");
        }
    }
}

fn wrong_password(r: &mut Range) {
    for (probe, report) in run_all_with(r, "wrong", &format!("put {SERVER} 22 probe /tmp/f x")) {
        assert_eq!(report["ok"], false, "{probe}: {report}");
        assert_eq!(report["stage"], "auth", "{probe}: {report}");
    }
}

/// `sftp-probe run ARGS` in every client VM with the right password.
fn run_all(r: &Range, args: &str) -> BTreeMap<String, Value> {
    run_all_with(r, "probe", args)
}

/// `sftp-probe run ARGS` in every client VM, signing in with the server's
/// client key `key` alone.
fn run_all_with_key(r: &Range, key: &str, args: &str) -> BTreeMap<String, Value> {
    run_all_env(r, &format!("SFTP_PROBE_KEY=/keys/{key}"), args)
}

/// `sftp-probe run ARGS` in every client VM with `password`.
fn run_all_with(r: &Range, password: &str, args: &str) -> BTreeMap<String, Value> {
    run_all_env(r, &format!("SFTP_PROBE_PASSWORD={password}"), args)
}

/// `sftp-probe run ARGS` in every client VM with the environment `env`,
/// each probe's report by name; every probe must report, in valid JSON.
fn run_all_env(r: &Range, env: &str, args: &str) -> BTreeMap<String, Value> {
    let mut reports = BTreeMap::new();
    for (vm, probes) in VMS {
        let out = r.exec_timed(
            vm,
            "pontoon",
            &format!("echo x > /tmp/f; {env} SFTP_PROBE_TIMEOUT=60 sftp-probe run {args}; true"),
            900,
        );
        for line in out.lines() {
            let report: Value = serde_json::from_str(line)
                .unwrap_or_else(|e| panic!("{vm}: a report that is not JSON ({e}): {line}"));
            let probe = report["probe"].as_str().expect("probe").to_owned();
            reports.insert(probe, report);
        }
        for probe in probes {
            assert!(
                reports.contains_key(*probe),
                "{vm}: no report from {probe}:\n{out}"
            );
        }
    }
    reports
}
