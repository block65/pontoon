//! A web VM behind a NAT router: web reaches the WAN through router.

use crate::harness::{HostListener, Range, token};

const ROUTER: &str = "router";
const WEB: &str = "web";
const LAN: &str = "lan";
const WAN: &str = "wan";

/// Bounds a connection the host firewall may drop rather than refuse.
const PROBE_TIMEOUT_S: u64 = 2;

#[test]
fn range() {
    let Some(mut range) = Range::up("quickstart") else {
        return;
    };
    range.check("both vms running and web healthy", |r| {
        r.assert_running(&[ROUTER, WEB]);
        r.wait_healthy(WEB);
    });
    range.check("web launched only after router was ready", |r| {
        let up = &r.up_output;
        let ready = up.find(&format!("[{ROUTER}] ready"));
        let launch = up.find(&format!("launching tier ({WEB})"));
        assert!(
            matches!((ready, launch), (Some(ready), Some(launch)) if ready < launch),
            "expected router ready before web's tier launched:\n{up}"
        );
    });
    range.check("each vm holds exactly its addresses", |r| {
        for (vm, nets) in [(ROUTER, &[LAN, WAN][..]), (WEB, &[LAN])] {
            for net in nets {
                assert_eq!(
                    r.ipv4_addrs(vm, &r.iface(vm, net)),
                    [r.address(vm, net)],
                    "{vm} on {net}"
                );
            }
        }
    });
    range.check("web routes off the lan through router", |r| {
        let router_lan = r.ip(ROUTER, LAN).to_string();
        let routes = r.exec(WEB, "ip -4 route show");
        let defaults: Vec<Vec<&str>> = routes
            .lines()
            .filter(|line| line.starts_with("default"))
            .map(|line| line.split_whitespace().take(5).collect())
            .collect();
        let iface = r.iface(WEB, LAN);
        assert_eq!(
            defaults,
            [["default", "via", router_lan.as_str(), "dev", iface.as_str()]],
            "{routes}"
        );
        let get = r.exec(WEB, &format!("ip route get {}", r.host_ip(WAN)));
        assert!(get.contains(&format!("via {router_lan} ")), "{get}");
    });
    range.check("router forwards and masquerades on wan", |r| {
        let wan = r.iface(ROUTER, WAN);
        assert_eq!(wan, "eth1");
        assert_eq!(r.exec(ROUTER, "cat /proc/sys/net/ipv4/ip_forward"), "1");
        let rules = r.exec(ROUTER, "iptables -t nat -S POSTROUTING");
        assert!(
            rules
                .lines()
                .any(|rule| rule == format!("-A POSTROUTING -o {wan} -j MASQUERADE")),
            "{rules}"
        );
    });
    range.check("router reaches web over the lan", router_reaches_web);
    range.check("ps shows each network's wiring", Range::assert_wiring);
    range.check(
        "web reaches the wan as router",
        web_reaches_the_wan_as_router,
    );
    range.check("doctor passes at configured memory", |r| {
        r.assert_doctor_passes(&[ROUTER, WEB]);
    });
    range.finish();
}

fn masquerade_packets(r: &Range) -> u64 {
    let wan = r.iface(ROUTER, WAN);
    r.iptables_packets(ROUTER, "nat", "POSTROUTING", |rule| {
        rule.target == "MASQUERADE" && rule.outbound == wan
    })
}

/// Fields `key=value` of a conntrack entry, in order.
fn conntrack_fields(line: &str) -> Vec<(&str, &str)> {
    line.split_whitespace()
        .filter_map(|word| word.split_once('='))
        .collect()
}

fn web_reaches_the_wan_as_router(r: &mut Range) {
    let (web_ip, router_wan, host_wan) = (r.ip(WEB, LAN), r.ip(ROUTER, WAN), r.host_ip(WAN));
    let nat_before = masquerade_packets(r);
    let listener = HostListener::start();
    let port = listener.port;
    let (rc, body) = r.rc(
        WEB,
        &format!("wget -T {PROBE_TIMEOUT_S} -qO- http://{host_wan}:{port}/"),
        PROBE_TIMEOUT_S + 8,
    );
    let accepted = listener.accepted();
    let token = listener.token.clone();
    drop(listener);

    // netfilter in router's kernel rewrote the connection's source to router's
    // WAN address, whether or not anything on the WAN answered.
    assert!(masquerade_packets(r) > nat_before);
    let conntrack = r.exec(ROUTER, "cat /proc/net/nf_conntrack");
    let (web, host, router, port) = (
        web_ip.to_string(),
        host_wan.to_string(),
        router_wan.to_string(),
        port.to_string(),
    );
    let rewritten = conntrack.lines().any(|line| {
        let fields = conntrack_fields(line);
        fields.len() >= 8
            && fields[0] == ("src", web.as_str())
            && fields[1] == ("dst", host.as_str())
            && fields[3] == ("dport", port.as_str())
            && fields[4] == ("src", host.as_str())
            && fields[5] == ("dst", router.as_str())
            && fields[6] == ("sport", port.as_str())
    });
    assert!(
        rewritten,
        "no {web} -> {host}:{port} flow NATed to {router}:\n{conntrack}"
    );

    // Whether the host answers is the host firewall's call, and only on a host
    // network is the host there at all; when it does, it saw router, never web.
    if rc == 0 {
        assert_eq!(body.trim(), token);
        assert_eq!(accepted, [(host_wan, router_wan)]);
    } else {
        assert_eq!(accepted, []);
    }
}

fn router_reaches_web(r: &mut Range) {
    let url = format!("http://{}", r.ip(WEB, LAN));
    let page = r.exec(ROUTER, &format!("wget -T {PROBE_TIMEOUT_S} -qO- {url}/"));
    assert!(page.contains("pontoon quickstart"), "{page}");
    // A token only this boot of web knows proves the answer came from it.
    let token = token::<16>();
    r.exec(WEB, &format!("echo {token} > /var/www/check-{token}.txt"));
    let body = r.exec(
        ROUTER,
        &format!("wget -T {PROBE_TIMEOUT_S} -qO- {url}/check-{token}.txt"),
    );
    assert_eq!(body.trim(), token);
}
