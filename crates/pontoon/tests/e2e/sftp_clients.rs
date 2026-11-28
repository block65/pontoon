//! The stdlib's SFTP client and library layers: each installs the version it
//! names, where it says, and the clients that take a password on their own
//! command line upload to one OpenSSH server with it.

use crate::harness::Range;

const SERVER: &str = "10.20.9.2";

const VMS: [&str; 10] = [
    "sftp-server",
    "c-alpine-3-1",
    "c-alpine-3-5",
    "c-alpine-3-6",
    "c-alpine-3-10",
    "c-alpine-3-15",
    "c-alpine-3-22",
    "c-scripting",
    "c-java",
    "c-winscp",
];

/// Each VM, a command, and what its output must hold: the version a layer
/// installs, read from the client or library itself where it says.
const VERSIONS: &[(&str, &str, &str)] = &[
    ("c-alpine-3-1", "ssh -V 2>&1", "OpenSSH_6.7p1"),
    (
        "c-alpine-3-1",
        "command -v psftp && grep -A1 ^P:putty$ /lib/apk/db/installed",
        "V:0.67-",
    ),
    ("c-alpine-3-1", "lftp --version", "Version 4.6.0"),
    ("c-alpine-3-1", "curl -V", "libssh2/1.4.3"),
    ("c-alpine-3-5", "ssh -V 2>&1", "OpenSSH_7.4p1"),
    (
        "c-alpine-3-5",
        "ls /opt/phpseclib-1.0.5/phpseclib/Net",
        "SFTP.php",
    ),
    (
        "c-alpine-3-5",
        "ls /opt/phpseclib-2.0.4/phpseclib/Net",
        "SFTP.php",
    ),
    (
        "c-alpine-3-6",
        "command -v psftp && grep -A1 ^P:putty$ /lib/apk/db/installed",
        "V:0.71-",
    ),
    (
        "c-alpine-3-6",
        "PYTHONPATH=/opt/paramiko-1.18.5 python2 -c 'import paramiko; print(paramiko.__version__)'",
        "1.18.5",
    ),
    ("c-alpine-3-10", "curl -V", "libssh2/1.9.0"),
    ("c-alpine-3-15", "ssh -V 2>&1", "OpenSSH_8.8p1"),
    (
        "c-alpine-3-15",
        "command -v psftp && grep -A1 ^P:putty$ /lib/apk/db/installed",
        "V:0.76-",
    ),
    (
        "c-alpine-3-15",
        "PYTHONPATH=/opt/paramiko-2.8.1 python3 -c 'import paramiko; print(paramiko.__version__)'",
        "2.8.1",
    ),
    ("c-alpine-3-22", "ssh -V 2>&1", "OpenSSH_10.0p2"),
    (
        "c-alpine-3-22",
        "command -v psftp && grep -A1 ^P:putty$ /lib/apk/db/installed",
        "V:0.83-",
    ),
    ("c-alpine-3-22", "lftp --version", "Version 4.9.2"),
    ("c-alpine-3-22", "curl -V", "libssh2/1.11.1"),
    ("c-alpine-3-22", "fzsftp -V 2>&1", "3.68.1"),
    (
        "c-alpine-3-22",
        "/opt/rclone-1.40/rclone version",
        "rclone v1.40",
    ),
    (
        "c-alpine-3-22",
        "/opt/rclone-1.76.0/rclone version",
        "rclone v1.76.0",
    ),
    (
        "c-scripting",
        "PYTHONPATH=/opt/paramiko-5.1.0 python3 -c 'import paramiko; print(paramiko.__version__)'",
        "5.1.0",
    ),
    (
        "c-scripting",
        "PYTHONPATH=/opt/asyncssh-2.24.1 python3 -c 'import asyncssh; print(asyncssh.__version__)'",
        "2.24.1",
    ),
    (
        "c-scripting",
        "PYTHONPATH=/opt/pysftp-0.2.9 python3 -c 'import pysftp, paramiko; print(pysftp.__version__, paramiko.__version__)'",
        "0.2.9 3.5.1",
    ),
    (
        "c-scripting",
        "NODE_PATH=/opt/ssh2-0.5.5/node_modules node -e 'require(\"ssh2\"); console.log(require(\"ssh2/package.json\").version)'",
        "0.5.5",
    ),
    (
        "c-scripting",
        "NODE_PATH=/opt/ssh2-1.17.0/node_modules node -e 'require(\"ssh2\"); console.log(require(\"ssh2/package.json\").version)'",
        "1.17.0",
    ),
    (
        "c-scripting",
        "NODE_PATH=/opt/ssh2-sftp-client-12.1.1/node_modules node -e 'require(\"ssh2-sftp-client\"); console.log(require(\"ssh2-sftp-client/package.json\").version)'",
        "12.1.1",
    ),
    (
        "c-scripting",
        "ls /opt/phpseclib-3.0.59/phpseclib/Net",
        "SFTP.php",
    ),
    (
        "c-scripting",
        "ruby -e 'require \"net/sftp\"' 2>&1 && gem list -e net-ssh && gem list -e net-sftp",
        "net-ssh (8.2.0)\nnet-sftp (4.2.0)",
    ),
    ("c-java", "ls /opt/jsch-0.1.55/lib", "jsch-0.1.55.jar"),
    (
        "c-java",
        "ls /opt/jsch-mwiede-2.28.8/lib",
        "jsch-2.28.8.jar",
    ),
    (
        "c-java",
        "ls /opt/mina-sshd-2.2.0/lib",
        "sshd-sftp-2.2.0.jar",
    ),
    (
        "c-java",
        "ls /opt/mina-sshd-2.20.0/lib",
        "sshd-sftp-2.20.0.jar",
    ),
    ("c-java", "java -version 2>&1", "version \"21"),
    (
        "c-winscp",
        "ls /opt/winscp/WinSCP.com && cat /opt/winscp/VERSION",
        "WinSCP.com\n6.7.1",
    ),
];

/// Each VM, the name of the file it uploads, and the command that uploads
/// `/tmp/f` as it, signing in with the password.
fn uploads_list() -> Vec<(&'static str, &'static str, String)> {
    let curl = |name| format!("curl -sSk -u demo:demo -T /tmp/f sftp://{SERVER}/home/demo/{name}");
    let lftp = |name| {
        format!(
            "lftp -u demo,demo -e 'set sftp:auto-confirm yes; put /tmp/f -o {name}; bye' sftp://{SERVER}"
        )
    };
    // The remote is defined in the environment alone, with an empty config.
    let rclone = |name, bin| {
        format!(
            "export RCLONE_CONFIG=/tmp/rclone.conf RCLONE_CONFIG_S_TYPE=sftp \
             RCLONE_CONFIG_S_HOST={SERVER} RCLONE_CONFIG_S_USER=demo; : > /tmp/rclone.conf; \
             RCLONE_CONFIG_S_PASS=$({bin} obscure demo) {bin} copyto /tmp/f s:{name}"
        )
    };
    vec![
        ("c-alpine-3-1", "curl-7.49.1", curl("curl-7.49.1")),
        ("c-alpine-3-10", "curl-7.66.0", curl("curl-7.66.0")),
        ("c-alpine-3-22", "curl-8.14.1", curl("curl-8.14.1")),
        ("c-alpine-3-1", "lftp-4.6.0", lftp("lftp-4.6.0")),
        ("c-alpine-3-22", "lftp-4.9.2", lftp("lftp-4.9.2")),
        (
            "c-alpine-3-22",
            "rclone-1.40",
            rclone("rclone-1.40", "/opt/rclone-1.40/rclone"),
        ),
        (
            "c-alpine-3-22",
            "rclone-1.76.0",
            rclone("rclone-1.76.0", "/opt/rclone-1.76.0/rclone"),
        ),
    ]
}

#[test]
fn range() {
    let Some(mut range) = Range::up("sftp-clients") else {
        return;
    };
    range.check("the server and every client VM run", vms_run);
    range.check("each layer installs the version it names", versions);
    range.check(
        "curl, lftp and rclone upload to the server with a password",
        uploads,
    );
    range.finish();
}

fn vms_run(r: &mut Range) {
    r.assert_running(&VMS);
    r.wait_healthy("sftp-server");
}

fn versions(r: &mut Range) {
    for (vm, command, expect) in VERSIONS {
        let out = r.exec(vm, command);
        assert!(
            out.contains(expect),
            "{vm}: `{command}` lacks {expect:?}:\n{out}"
        );
    }
}

fn uploads(r: &mut Range) {
    let uploads = uploads_list();
    for (vm, name, command) in &uploads {
        let (code, out) = r.rc(vm, &format!("echo {name} > /tmp/f; {command}"), 60);
        assert_eq!(code, 0, "{vm}: {name} upload:\n{out}");
    }
    let home = r.exec("sftp-server", "ls /home/demo");
    for (_, name, _) in &uploads {
        assert!(
            home.lines().any(|f| f == *name),
            "{name} not on the server:\n{home}"
        );
    }
}
