//! `pontoon __switch` as a process: frames between the Unix datagram sockets
//! of its ports, nothing from a stranger, and an exit once its socket goes.

use std::os::unix::net::UnixDatagram;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const WAIT: Duration = Duration::from_secs(5);

fn frame(destination: [u8; 6], source: [u8; 6], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(destination);
    out.extend(source);
    out.extend([0x08, 0x06]);
    out.extend(payload);
    out
}

fn port(dir: &Path, name: &str) -> UnixDatagram {
    let socket = UnixDatagram::bind(dir.join(name)).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    socket
}

fn received(socket: &UnixDatagram) -> Option<Vec<u8>> {
    let mut buffer = [0_u8; 2048];
    let length = socket.recv(&mut buffer).ok()?;
    Some(buffer[..length].to_vec())
}

fn start(dir: &Path, ports: &[&str]) -> Child {
    let mut command = Command::new(env!("CARGO_BIN_EXE_pontoon"));
    command
        .args(["__switch", "test", "lan"])
        .arg(dir)
        .arg("--")
        .args(ports.iter().map(|name| dir.join(name)))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let child = command.spawn().unwrap();
    let deadline = Instant::now() + WAIT;
    while !dir.join("lan.sock").exists() {
        assert!(
            Instant::now() < deadline,
            "the switch never bound its socket"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    child
}

#[test]
fn frames_flood_until_learned_then_go_to_one_port_and_strangers_are_ignored() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b, c) = (
        port(dir.path(), "a.sock"),
        port(dir.path(), "b.sock"),
        port(dir.path(), "c.sock"),
    );
    let stranger = port(dir.path(), "x.sock");
    let mut child = start(dir.path(), &["a.sock", "b.sock", "c.sock"]);
    let switch = dir.path().join("lan.sock");
    let (mac_a, mac_b) = ([2, 0, 0, 0, 0, 0xa], [2, 0, 0, 0, 0, 0xb]);

    let hello = frame([0xff; 6], mac_a, b"from a");
    a.send_to(&hello, &switch).unwrap();
    assert_eq!(received(&b).as_deref(), Some(&hello[..]));
    assert_eq!(received(&c).as_deref(), Some(&hello[..]));
    assert_eq!(received(&a), None, "a frame never returns to its port");

    let reply = frame(mac_a, mac_b, b"from b");
    b.send_to(&reply, &switch).unwrap();
    assert_eq!(received(&a).as_deref(), Some(&reply[..]));
    assert_eq!(received(&c), None, "a learned destination is not flooded");

    stranger
        .send_to(&frame([0xff; 6], [2, 0, 0, 0, 0, 0xc], b"x"), &switch)
        .unwrap();
    assert_eq!(received(&a), None, "a socket that is no port is ignored");

    child.kill().unwrap();
    child.wait().unwrap();
}

#[test]
fn a_switch_exits_once_its_socket_is_removed_and_a_second_one_fails() {
    let dir = tempfile::tempdir().unwrap();
    let mut first = start(dir.path(), &["a.sock"]);
    let mut second = Command::new(env!("CARGO_BIN_EXE_pontoon"))
        .args(["__switch", "test", "lan"])
        .arg(dir.path())
        .args(["--", "/nowhere.sock"])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let status = second.wait().unwrap();
    assert!(
        !status.success(),
        "a second switch fails rather than replace the running one"
    );
    assert!(dir.path().join("lan.sock").exists());

    std::fs::remove_file(dir.path().join("lan.sock")).unwrap();
    let deadline = Instant::now() + WAIT;
    loop {
        if let Some(status) = first.try_wait().unwrap() {
            assert!(status.success(), "{status}");
            break;
        }
        assert!(Instant::now() < deadline, "the switch outlived its socket");
        std::thread::sleep(Duration::from_millis(50));
    }
}
