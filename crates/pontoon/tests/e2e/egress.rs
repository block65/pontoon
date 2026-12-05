//! One VM on an `egress: true` network: public HTTPS and DNS through the
//! switch's gateway at `.254`, and nothing of the host's: not its loopback, not its LAN address.
//! Needs the host to reach the internet.

use std::net::{Ipv4Addr, TcpListener, UdpSocket};

use crate::harness::Range;

const VM: &str = "egress-client";
const GATEWAY: &str = "10.20.12.254";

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
    range.finish();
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
