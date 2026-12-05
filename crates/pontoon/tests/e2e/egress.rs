//! One VM on an `egress: true` network: public HTTPS and DNS through the
//! switch's gateway at `.254`, and nothing of the host's: not its loopback, not its LAN address.
//! Needs the host to reach the internet.

use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, TcpListener, UdpSocket};
use std::thread;

use sha2::{Digest as _, Sha256};

use crate::harness::{Range, UP_TIMEOUT};

const VM: &str = "egress-client";
const GATEWAY: &str = "10.20.12.254";
/// A public address nothing answers at (TEST-NET-2), which the test hook
/// connects to a server on the host.
const REDIRECTED: &str = "198.51.100.9:8080";
/// What the redirected download carries: enough to fill the gateway's
/// buffers and the VM's window many times over.
const DOWNLOAD: usize = 32 << 20;

#[test]
fn range() {
    let Some(mut range) = Range::up("egress") else {
        return;
    };
    range.check("vm is running", |r| r.assert_running(&[VM]));
    range.check(
        "ps shows the uplink's switch and its gateway",
        Range::assert_wiring,
    );
    range.check("names resolve through .254", |r| {
        let (status, out) = r.rc(VM, "nslookup example.com", 15);
        assert_eq!(status, 0, "{out}");
        assert!(out.contains("Address"), "{out}");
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
    range.check(
        "the host's loopback is not behind .254",
        host_loopback_unreachable,
    );
    range.check("the host's own LAN address is denied", host_address_denied);
    range.check(".254 answers DNS and nothing else", |r| {
        let (status, out) = r.rc(VM, &format!("nc -z -w 3 {GATEWAY} 22"), 10);
        assert_ne!(status, 0, "port 22 on the gateway answered: {out}");
    });
    // Last: it brings the range down and up again.
    range.check(
        "the redirect hook carries a download from a server on the host, whole",
        redirected_download,
    );
    range.finish();
}

/// `DOWNLOAD` bytes no part of which repeats at a segment's or a buffer's size.
fn body() -> Vec<u8> {
    let mut state = 0x9e37_79b9_u32;
    (0..DOWNLOAD)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state.to_le_bytes()[0]
        })
        .collect()
}

/// With `PONTOON_EGRESS_REDIRECT` set when the switch starts, a connection
/// the VM opens to the redirected address arrives at a listener on the
/// host's loopback, which no VM reaches otherwise, and a download from it
/// is byte-exact.
fn redirected_download(r: &mut Range) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a loopback listener");
    let port = listener.local_addr().expect("its address").port();
    let body = body();
    let expected = Sha256::digest(&body)
        .iter()
        .fold(String::new(), |hex, byte| format!("{hex}{byte:02x}"));
    let server = thread::spawn(move || {
        let (mut connection, _) = listener.accept().expect("a connection");
        // The request, to its blank line.
        let mut request = Vec::new();
        let mut byte = [0_u8; 1];
        while !request.ends_with(b"\r\n\r\n") && connection.read(&mut byte).is_ok_and(|n| n > 0) {
            request.push(byte[0]);
        }
        let head = format!("HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
        connection
            .write_all(head.as_bytes())
            .and_then(|()| connection.write_all(&body))
            .expect("the body is taken");
    });
    r.pontoon(&["down"]);
    let redirect = format!("{REDIRECTED}=127.0.0.1:{port}");
    r.report_with(
        &["up"],
        &[("PONTOON_EGRESS_REDIRECT", &redirect)],
        UP_TIMEOUT,
    );
    let log = std::fs::read_to_string(r.state_dir.join(".net/uplink.log")).unwrap_or_default();
    assert!(
        log.contains(&format!(
            "flows for {REDIRECTED} are connected to 127.0.0.1:{port}"
        )),
        "the switch's log does not say the hook is set:\n{log}"
    );
    let out = r.exec_timed(
        VM,
        "root",
        &format!("curl -sS --max-time 60 http://{REDIRECTED}/ | sha256sum"),
        70,
    );
    assert_eq!(
        out.split_whitespace().next(),
        Some(expected.as_str()),
        "{out}"
    );
    server.join().expect("the server sent the body");
}

/// A listener on the host's 127.0.0.1, which a gateway that mapped `.254`
/// to the host would reach.
fn host_loopback_unreachable(r: &mut Range) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a loopback listener");
    let port = listener.local_addr().expect("its address").port();
    let (status, out) = r.rc(VM, &format!("nc -z -w 3 {GATEWAY} {port}"), 10);
    assert_ne!(status, 0, "reached the host's 127.0.0.1:{port}: {out}");
}

/// A listener on every host address, tried at the address the host's
/// default route leaves from, which the switch denies.
fn host_address_denied(r: &mut Range) {
    let Some(host) = outbound_address() else {
        println!("no default route on the host; nothing to try");
        return;
    };
    let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("a listener");
    let port = listener.local_addr().expect("its address").port();
    let (status, out) = r.rc(VM, &format!("nc -z -w 3 {host} {port}"), 10);
    assert_ne!(status, 0, "reached the host at {host}:{port}: {out}");
}

/// The host's address on its default route: connecting a UDP socket picks
/// it without sending anything.
fn outbound_address() -> Option<Ipv4Addr> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    socket.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).ok()?;
    match socket.local_addr().ok()?.ip() {
        std::net::IpAddr::V4(address) if !address.is_unspecified() => Some(address),
        _ => None,
    }
}
