//! One web VM on one network.

use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::harness::{Range, UP_TIMEOUT, token};

const VM: &str = "single-web";
const NET: &str = "single";

#[test]
fn range() {
    let Some(mut range) = Range::up("single") else {
        return;
    };
    range.check("vm is running and healthy", |r| {
        r.assert_running(&[VM]);
        r.wait_healthy(VM);
    });
    // Guards the 64m sizing: doctor fails when the initrd leaves too little headroom.
    range.check("doctor passes at configured memory", |r| {
        r.assert_doctor_passes(&[VM]);
    });
    range.check("eth0 has exactly the configured address", |r| {
        assert_eq!(r.iface(VM, NET), "eth0");
        assert_eq!(r.ipv4_addrs(VM, "eth0"), [r.address(VM, NET)]);
    });
    range.check("ps shows each network's wiring", Range::assert_wiring);
    range.check("exec round-trips", exec_round_trips);
    range.check(
        "the console shell runs as pontoon in its home",
        console_shell_is_pontoons,
    );
    range.check(
        "a shell is the console user's terminal and pontoon exits with its status",
        shell_is_the_console_users,
    );
    range.check(
        "two shells and an exec run in the vm at once",
        shells_and_an_exec_at_once,
    );
    range.check(
        "the published port reaches the guest's web server",
        published_port_serves,
    );
    range.check(
        "exec streams 20 MB through the agent without OOM",
        exec_streams,
    );
    range.check("the scratch disk is the pontoon user's and holds more than RAM", |r| {
        let mounts = r.exec(VM, "grep ' /scratch ' /proc/mounts");
        assert!(mounts.contains(" ext4 "), "{mounts}");
        r.exec_timed(
            VM,
            "pontoon",
            "dd if=/dev/urandom of=/scratch/big bs=1M count=96 2>/dev/null && sync && ls -l /scratch/big",
            60,
        );
        assert_eq!(r.exec(VM, "stat -c '%U %s' /scratch/big"), format!("pontoon {}", 96 << 20));
        r.exec(VM, "rm /scratch/big");
    });
    range.check("restart returns healthy", restart_returns_healthy);
    range.check(
        "ps reports a killed QEMU exited and start brings it back",
        killed_qemu,
    );
    range.check("mcp drives the vm", mcp_drives_the_vm);
    range.check(
        "the home volume is seeded once and outlives restart and down until purged",
        home_volume,
    );
    range.finish();
}

fn exec_round_trips(r: &mut Range) {
    let token = token::<16>();
    assert_eq!(r.exec_as(VM, "root", &format!("echo {token}")), token);
    assert_eq!(r.exec_as(VM, "pontoon", &format!("echo {token}")), token);
    assert_eq!(r.exec_as(VM, "root", "id -un"), "root");
    assert_eq!(r.exec_as(VM, "pontoon", "id -un"), "pontoon");
    // Quoting survives the trip into the guest shell.
    let out = r.exec_as(
        VM,
        "pontoon",
        &format!("printf '%s\\n' a b  '{token}' \"$HOME\""),
    );
    assert_eq!(
        out.lines().collect::<Vec<_>>(),
        ["a", "b", token.as_str(), "/home/pontoon"]
    );
    assert_eq!(r.exec_status(VM, "false").0, 1);
}

fn shell_is_the_console_users(r: &mut Range) {
    // A terminal turns each newline the command prints into CR LF.
    let (status, printed) = r
        .shell(&[VM, "--", "id -un; pwd; test -t 0 && echo tty; exit 7"])
        .finish();
    assert_eq!(printed, "pontoon\r\n/home/pontoon\r\ntty\r\n");
    assert_eq!(status, 7);
    assert_eq!(r.shell(&[VM, "--", "kill -TERM $$"]).finish().0, 143);
    assert_eq!(
        r.shell(&["-u", "root", "-w", "/tmp", VM, "--", "id -un; pwd"])
            .finish(),
        (0, "root\r\n/tmp\r\n".to_owned())
    );

    // With no command, a login shell, which reads what is typed.
    let token = token::<16>();
    let mut login = r.shell(&[VM]);
    login.type_in(&format!("echo {token}-$((6 * 7)); exit 5\n"));
    let (status, printed) = login.finish();
    assert!(printed.contains(&format!("{token}-42")), "{printed}");
    assert_eq!(status, 5);
}

fn shells_and_an_exec_at_once(r: &mut Range) {
    let token = token::<16>();
    let open = |name: &str, status: u8| {
        r.shell(&[
            VM,
            "--",
            &format!("tty; touch /tmp/{token}-{name}; read line; exit {status}"),
        ])
    };
    let (mut first, mut second) = (open("a", 3), open("b", 4));
    let deadline = Instant::now() + Duration::from_secs(20);
    // Each exec here runs while the shells are open.
    while r.exec(VM, &format!("ls /tmp | grep -c '^{token}-' || true")) != "2" {
        assert!(Instant::now() < deadline, "the shells never both started");
        thread::sleep(Duration::from_millis(200));
    }
    first.type_in("\n");
    second.type_in("\n");
    let (first, second) = (first.finish(), second.finish());
    assert_eq!((first.0, second.0), (3, 4));
    // Each printed its terminal, then the newline typed at it was echoed.
    let terminal = |printed: &str| printed.lines().next().unwrap_or_default().to_owned();
    assert!(terminal(&first.1).starts_with("/dev/pts/"), "{first:?}");
    assert!(terminal(&second.1).starts_with("/dev/pts/"), "{second:?}");
    assert_ne!(terminal(&first.1), terminal(&second.1));
    r.exec(VM, &format!("rm /tmp/{token}-a /tmp/{token}-b"));
}

fn exec_streams(r: &mut Range) {
    // 20 MB is more than this 64 MB VM has free; an agent that buffered it would be OOM-killed.
    let size = 20 * 1024 * 1024;
    let agent_pid = r.exec(VM, "echo $PPID");
    let out = r.exec_timed(
        VM,
        "root",
        &format!("yes 0123456789abcdef | head -c {size}; grep VmHWM /proc/$PPID/status"),
        60,
    );
    let streamed = out.find("VmHWM:").expect("VmHWM line");
    assert_eq!(
        streamed, size,
        "{streamed} of {size} bytes reached the host"
    );
    let peak_kb: u64 = out[streamed..]
        .split_whitespace()
        .nth(1)
        .and_then(|kb| kb.parse().ok())
        .expect("VmHWM kB");
    assert!(
        peak_kb < 2048,
        "agent peak RSS {peak_kb} kB while streaming"
    );
    // The same agent answers: it was not OOM-killed and respawned by init.
    assert_eq!(r.exec(VM, "echo $PPID"), agent_pid);
}

fn restart_returns_healthy(r: &mut Range) {
    let old_pid = r.pid(VM);
    let marker = format!("/tmp/pre-restart-{}", token::<8>());
    r.exec(VM, &format!("touch {marker}"));

    r.pontoon_with(&["restart", VM], &[], Duration::from_mins(2));

    assert_ne!(r.pid(VM), old_pid);
    // rootfs is tmpfs: a file from before the restart means it did not reboot.
    r.exec(VM, &format!("test ! -e {marker}"));
    r.wait_healthy(VM);
    assert_eq!(r.ipv4_addrs(VM, "eth0"), [r.address(VM, NET)]);
}

fn killed_qemu(r: &mut Range) {
    let pid = r.pid(VM);
    // SAFETY: kill(2) on the VM's own QEMU, checked by `pid` against its command line.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0);
    let deadline = Instant::now() + Duration::from_secs(5);
    while r.ps_status(VM) != "exited" && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(r.ps_status(VM), "exited");

    r.pontoon(&["start", VM]);
    assert_eq!(r.ps_status(VM), "running");
    assert_ne!(r.pid(VM), pid);
    r.wait_healthy(VM);
}

fn tool(id: u64, name: &str, arguments: &Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
           "params": {"name": name, "arguments": arguments}})
}

fn tool_text(replies: &std::collections::BTreeMap<u64, Value>, id: u64, is_error: bool) -> String {
    let result = &replies[&id]["result"];
    assert_eq!(
        result["isError"].as_bool().unwrap_or(false),
        is_error,
        "{result}"
    );
    result["content"][0]["text"]
        .as_str()
        .expect("text content")
        .to_owned()
}

/// A file under the project directory, removed when dropped.
struct Staged(std::path::PathBuf);

impl Drop for Staged {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn mcp_drives_the_vm(r: &mut Range) {
    let token = token::<16>();
    let name = format!(".mcp-cp-{token}.sh");
    let staged = Staged(r.dir.join(&name));
    fs::write(&staged.0, format!("{token}\n")).expect("stage file");
    fs::set_permissions(&staged.0, fs::Permissions::from_mode(0o750)).expect("chmod");
    let addr = r.ip(VM, NET).to_string();
    let replies = r.mcp(&[
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-11-25", "capabilities": {},
            "clientInfo": {"name": "check", "version": "0"}}}),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        tool(
            3,
            "vm_exec",
            &json!({"vm": VM, "command": format!("echo {token}; id -un")}),
        ),
        tool(
            4,
            "vm_exec",
            &json!({"vm": addr, "command": "exit 4", "user": "root"}),
        ),
        tool(5, "vm_cp", &json!({"vm": VM, "src": name, "dst": "/tmp/"})),
        tool(
            6,
            "vm_exec",
            &json!({"vm": VM, "user": "root",
            "command": format!("cat /tmp/{name}; stat -c %a /tmp/{name}")}),
        ),
        tool(7, "range_status", &json!({})),
        tool(
            8,
            "vm_exec",
            &json!({"vm": "no-such-vm", "command": "true"}),
        ),
        tool(
            9,
            "vm_cp",
            &json!({"vm": VM, "src": "/etc/hostname", "dst": "/tmp/x"}),
        ),
    ]);
    drop(staged);

    assert_eq!(
        replies.keys().copied().collect::<Vec<_>>(),
        (1..10).collect::<Vec<_>>(),
        "{replies:?}"
    );
    assert_eq!(replies[&1]["result"]["protocolVersion"], "2025-11-25");
    let tools: Vec<&str> = replies[&2]["result"]["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect();
    for want in ["vm_exec", "vm_cp", "range_status"] {
        assert!(tools.contains(&want), "{tools:?}");
    }
    assert_eq!(
        tool_text(&replies, 3, false).lines().collect::<Vec<_>>(),
        [token.as_str(), "pontoon"]
    );
    // A failing command is a result, not a tool error; addressing by IP reaches the same VM.
    assert_eq!(tool_text(&replies, 4, false).trim(), "[exit status 4]");
    tool_text(&replies, 5, false);
    assert_eq!(
        tool_text(&replies, 6, false).lines().collect::<Vec<_>>(),
        [token.as_str(), "750"]
    );
    assert!(tool_text(&replies, 7, false).contains(&format!("[{VM}] running")));
    assert!(tool_text(&replies, 8, true).contains("no-such-vm"));
    assert!(tool_text(&replies, 9, true).contains("outside the project directory"));
}

/// The image's dotfile, which seeds the home volume.
const SEEDED: &str = r#"alias ll="ls -l""#;

fn home_volume(r: &mut Range) {
    let volume = r.state_dir.join("volumes/home");
    let meta = fs::metadata(&volume).expect("volume directory");
    assert_eq!(meta.mode() & 0o777, 0o700);
    // SAFETY: getuid has no preconditions and cannot fail.
    let uid = unsafe { libc::getuid() };
    assert_eq!(meta.uid(), uid);
    assert_eq!(r.exec_as(VM, "pontoon", "cat ~/.ashrc"), SEEDED);
    assert_eq!(
        fs::read_to_string(volume.join(".ashrc")).unwrap().trim(),
        SEEDED
    );

    // The guest sees files as owned by the host user's uid, so the pontoon
    // user (1000) owns its home only when the host user's uid is 1000 too.
    let user = if uid == 1000 { "pontoon" } else { "root" };
    let token = token::<16>();
    r.exec_as(
        VM,
        user,
        &format!("echo {token} > /home/pontoon/token && echo '# edited' >> /home/pontoon/.ashrc"),
    );
    assert_eq!(fs::metadata(volume.join("token")).unwrap().uid(), uid);
    let edited = format!("{SEEDED}\n# edited");

    r.pontoon_with(&["restart", VM], &[], Duration::from_mins(2));
    r.wait_healthy(VM);
    assert_eq!(r.exec(VM, "cat /home/pontoon/token"), token);
    // A volume that holds anything is never seeded again.
    assert_eq!(r.exec(VM, "cat /home/pontoon/.ashrc"), edited);

    r.pontoon(&["down"]);
    assert!(volume.join("token").is_file());
    r.pontoon_with(&["up"], &[], UP_TIMEOUT);
    r.wait_healthy(VM);
    assert_eq!(r.exec(VM, "cat /home/pontoon/token"), token);
    assert_eq!(r.exec(VM, "cat /home/pontoon/.ashrc"), edited);

    r.pontoon(&["down", "--purge"]);
    assert!(!volume.exists());
    r.pontoon_with(&["up"], &[], UP_TIMEOUT);
    r.wait_healthy(VM);
    assert_eq!(r.exec(VM, "cat /home/pontoon/.ashrc"), SEEDED);
    r.exec(VM, "test ! -e /home/pontoon/token");
}

/// `ports: ["47180:80"]`: the host's 127.0.0.1:47180 reaches the guest's
/// port 80, and `ps` names the relay.
fn published_port_serves(r: &mut Range) {
    use std::io::{Read as _, Write as _};
    let mut stream =
        std::net::TcpStream::connect(("127.0.0.1", 47180)).expect("the published port");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .write_all(b"GET / HTTP/1.0\r\nHost: x\r\n\r\n")
        .unwrap();
    let mut reply = String::new();
    stream.read_to_string(&mut reply).unwrap();
    assert!(reply.starts_with("HTTP/1."), "{reply}");
    assert!(reply.contains(" 200 "), "{reply}");
    let ps = r.report(&["ps"]);
    assert!(ps.contains("ports 127.0.0.1:47180→80 (relay pid="), "{ps}");
}

/// `console: {user: pontoon, workdir: /home/pontoon}`: the shell on the
/// serial console is the pontoon user's, started in its home.
fn console_shell_is_pontoons(r: &mut Range) {
    let script = "for p in /proc/[0-9]*; do \
        [ \"$(readlink $p/fd/0)\" = /dev/ttyS0 ] && [ \"$(tr '\\0' ' ' < $p/cmdline)\" = 'sh -l ' ] \
        && echo \"$(stat -c %U $p) $(readlink $p/cwd)\"; done; true";
    assert_eq!(r.exec(VM, script), "pontoon /home/pontoon");
}
