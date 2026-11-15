//! A client on an internal LAN reaches a WAN server only through a masquerading router.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::process::Command;
use std::time::Duration;

use crate::harness::{HostListener, Range, run, text, token};
use crate::pcap;

const CLIENT: &str = "client";
const ROUTER: &str = "router";
const INET: &str = "inet";
const VMS: [&str; 3] = [CLIENT, ROUTER, INET];
const LAN: &str = "lan";
const WAN: &str = "wan";
const HTTP_PORT: u16 = 80;

/// Bounds a connection meant to fail; router answers an unroutable one with ICMP at once.
const PROBE_TIMEOUT_S: u64 = 2;

/// One rule per match and target a stateful firewall such as ufw loads, in a
/// chain of its own so nothing it does reaches the router's traffic.
const STATEFUL_PROBE_RULES: [&str; 6] = [
    "-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
    "-m state --state INVALID -j DROP",
    "-m limit --limit 3/min -j LOG --log-prefix probe",
    "-m recent --set",
    "-p tcp -m multiport --dports 22,80 -m comment --comment probe -j REJECT",
    "-m addrtype --dst-type MULTICAST -j RETURN",
];

#[test]
fn range() {
    let Some(mut range) = Range::up("nat-office") else {
        return;
    };
    range.check("all vms running and healthy", |r| {
        r.assert_running(&VMS);
        for vm in VMS {
            r.wait_healthy(vm);
        }
    });
    range.check("each vm holds exactly its addresses", |r| {
        for vm in VMS {
            for net in r.networks_of(vm) {
                assert_eq!(
                    r.ipv4_addrs(vm, &r.iface(vm, &net)),
                    [r.address(vm, &net)],
                    "{vm} on {net}"
                );
            }
        }
    });
    range.check(
        "routes send the lan out through router and nowhere else",
        routes,
    );
    range.check("router forwards ipv4 only and masquerades on wan", |r| {
        let wan = r.iface(ROUTER, WAN);
        assert_eq!(wan, "eth1");
        assert_eq!(r.exec(ROUTER, "cat /proc/sys/net/ipv4/ip_forward"), "1");
        // The guests have IPv6 link-local addresses; router must not carry IPv6 between LAN and WAN.
        assert_eq!(
            r.exec(ROUTER, "cat /proc/sys/net/ipv6/conf/all/forwarding"),
            "0"
        );
        let rules = r.exec(ROUTER, "iptables -t nat -S POSTROUTING");
        assert!(
            rules
                .lines()
                .any(|rule| rule == format!("-A POSTROUTING -o {wan} -j MASQUERADE")),
            "{rules}"
        );
    });
    range.check("router kernel supports stateful filtering", |r| {
        r.exec(ROUTER, "test -r /proc/net/nf_conntrack");
        let chain = format!("probe-{}", token::<3>());
        for tool in ["iptables", "ip6tables"] {
            r.exec(ROUTER, &format!("{tool} -N {chain}"));
            let added: Vec<(&str, i32, String)> = STATEFUL_PROBE_RULES
                .iter()
                .map(|rule| {
                    let (rc, out) = r.rc(ROUTER, &format!("{tool} -A {chain} {rule}"), 10);
                    (*rule, rc, out)
                })
                .collect();
            r.exec(ROUTER, &format!("{tool} -F {chain} && {tool} -X {chain}"));
            for (rule, rc, out) in added {
                assert_eq!(rc, 0, "{tool} rejected `{rule}`: {out}");
            }
        }
    });
    range.check(
        "client fetches from inet through router nat",
        client_fetches_through_nat,
    );
    range.check(
        "client reaches the host only at its wan address and only as router",
        client_reaches_host_only_as_router,
    );
    range.check(
        "without router forwarding client reaches nothing beyond the lan",
        without_forwarding,
    );
    range.check("ps shows each network's wiring", Range::assert_wiring);
    range.check("doctor passes at configured memory", |r| {
        r.assert_doctor_passes(&VMS);
    });
    range.check("memory headroom after traffic", |r| r.assert_headroom(&VMS));
    range.finish();
}

/// client's wget of `url`: exit status and the body, stripped.
fn fetch(r: &Range, url: &str) -> (i32, String) {
    let (rc, out) = r.rc(
        CLIENT,
        &format!("wget -T {PROBE_TIMEOUT_S} -qO- {url}"),
        PROBE_TIMEOUT_S + 8,
    );
    (rc, out.trim().to_owned())
}

fn masquerade_packets(r: &Range) -> u64 {
    let wan = r.iface(ROUTER, WAN);
    r.iptables_packets(ROUTER, "nat", "POSTROUTING", |rule| {
        rule.target == "MASQUERADE" && rule.outbound == wan
    })
}

fn routes(r: &mut Range) {
    let router_lan = r.ip(ROUTER, LAN).to_string();
    let lan_eth = r.iface(CLIENT, LAN);
    let routes = r.exec(CLIENT, "ip -4 route show");
    let defaults: Vec<Vec<&str>> = routes
        .lines()
        .filter(|line| line.starts_with("default"))
        .map(|line| line.split_whitespace().take(5).collect())
        .collect();
    assert_eq!(
        defaults,
        [[
            "default",
            "via",
            router_lan.as_str(),
            "dev",
            lan_eth.as_str()
        ]],
        "{routes}"
    );
    // The default and the LAN's connected route.
    assert_eq!(routes.lines().count(), 2, "{routes}");
    let get = r.exec(CLIENT, &format!("ip route get {}", r.ip(INET, WAN)));
    assert!(get.contains(&format!("via {router_lan} ")), "{get}");

    // No default on router or inet: router forwards between its two subnets
    // only, and inet's replies reach the LAN only through router's masquerade.
    for vm in [ROUTER, INET] {
        let routes = r.exec(vm, "ip -4 route show");
        assert!(
            !routes.lines().any(|line| line.starts_with("default")),
            "{vm}: {routes}"
        );
    }
    let (rc, out) = r.rc(INET, &format!("ip route get {}", r.ip(CLIENT, LAN)), 10);
    assert!(
        rc != 0 && out.to_lowercase().contains("unreachable"),
        "{out}"
    );
}

fn client_fetches_through_nat(r: &mut Range) {
    let (client_ip, router_wan, inet_ip) = (r.ip(CLIENT, LAN), r.ip(ROUTER, WAN), r.ip(INET, WAN));
    let caps = [
        ("router-lan", r.capture(ROUTER, LAN)),
        ("router-wan", r.capture(ROUTER, WAN)),
        ("inet-wan", r.capture(INET, WAN)),
    ];
    let before: Vec<usize> = caps
        .iter()
        .map(|(_, path)| pcap::frames(path).len())
        .collect();
    let nat_before = masquerade_packets(r);

    // A token only this boot of inet holds: the answer can only come from it.
    let token = token::<16>();
    r.exec(INET, &format!("echo {token} > /var/www/check-{token}.txt"));
    assert_eq!(
        fetch(r, &format!("http://{inet_ip}/check-{token}.txt")),
        (0, token)
    );

    // netfilter in the guest kernel matched the request's first packet and rewrote it.
    assert!(masquerade_packets(r) > nat_before);

    let new: Vec<Vec<Vec<u8>>> = caps
        .iter()
        .zip(&before)
        .map(|((_, path), skip)| pcap::frames_after(path, *skip))
        .collect();
    let to_inet: Vec<Vec<pcap::Flow>> = new
        .iter()
        .map(|frames| {
            frames
                .iter()
                .filter_map(|frame| pcap::tcp_flow(frame))
                .filter(|flow| (flow.dst, flow.dport) == (inet_ip, HTTP_PORT))
                .collect()
        })
        .collect();

    // On the LAN the request still carries client's address...
    let lan_seen: BTreeSet<_> = to_inet[0]
        .iter()
        .map(|flow| (flow.src_mac.clone(), flow.dst_mac.clone(), flow.src))
        .collect();
    assert_eq!(
        lan_seen,
        BTreeSet::from([(r.mac(CLIENT, 0), r.mac(ROUTER, 0), client_ip)]),
        "{:?}",
        to_inet[0]
    );
    // ...and on the WAN, router's, sent from router's WAN NIC.
    for (index, (name, path)) in caps.iter().enumerate().skip(1) {
        assert!(
            !to_inet[index].is_empty(),
            "no TCP to {inet_ip}:{HTTP_PORT} in {name} {}",
            path.display()
        );
        let seen: BTreeSet<_> = to_inet[index]
            .iter()
            .map(|flow| (flow.src_mac.clone(), flow.src))
            .collect();
        assert_eq!(
            seen,
            BTreeSet::from([(r.mac(ROUTER, 1), router_wan)]),
            "{name}: {:?}",
            to_inet[index]
        );
    }

    // client's LAN address never appears on the WAN, in this fetch or before it.
    for (name, frames) in [
        ("router-wan", new[1].clone()),
        ("inet-wan", pcap::frames(&caps[2].1)),
    ] {
        let leaked: Vec<_> = frames
            .iter()
            .filter_map(|frame| pcap::ipv4_hosts(frame))
            .filter(|(src, dst)| *src == client_ip || *dst == client_ip)
            .collect();
        assert!(
            leaked.is_empty(),
            "{client_ip} on the WAN in {name}: {leaked:?}"
        );
    }
}

fn host_addresses() -> Vec<Ipv4Addr> {
    let out = run(
        Command::new("ip").args(["-o", "-4", "addr", "show"]),
        None,
        Duration::from_secs(10),
    );
    text(&out.stdout)
        .lines()
        .filter_map(|line| line.split_whitespace().nth(3))
        .filter_map(|cidr| cidr.split('/').next()?.parse().ok())
        .collect()
}

fn client_reaches_host_only_as_router(r: &mut Range) {
    let (host_wan, router_wan) = (r.host_ip(WAN), r.ip(ROUTER, WAN));
    // Every other host address: other bridges, docker, the uplink. router has no route to any of them.
    let others: BTreeSet<Ipv4Addr> = host_addresses()
        .into_iter()
        .filter(|addr| !addr.is_loopback() && *addr != host_wan)
        .collect();
    let listener = HostListener::start();
    let port = listener.port;
    // Whether the host answers at all is the host firewall's call (ufw, for
    // one, drops it), and only a host network has the host on it; what
    // pontoon owns is that nothing else is reachable.
    let (rc, body) = fetch(r, &format!("http://{host_wan}:{port}/"));
    let host_answers = rc == 0;
    if host_answers {
        assert_eq!(body, listener.token);
    }
    let reached: Vec<Ipv4Addr> = others
        .iter()
        .copied()
        .filter(|addr| fetch(r, &format!("http://{addr}:{port}/")).0 == 0)
        .collect();
    let accepted = listener.accepted();
    drop(listener);
    assert!(
        reached.is_empty(),
        "client reached host addresses beyond the WAN: {reached:?}"
    );
    // The one connection the host took came in on the WAN from router's
    // address: the host never sees client's LAN address.
    let expected = if host_answers {
        vec![(host_wan, router_wan)]
    } else {
        vec![]
    };
    assert_eq!(accepted, expected);
}

fn without_forwarding(r: &mut Range) {
    let inet_ip = r.ip(INET, WAN);
    let token = token::<16>();
    r.exec(INET, &format!("echo {token} > /var/www/check-{token}.txt"));
    let url = format!("http://{inet_ip}/check-{token}.txt");
    assert_eq!(
        fetch(r, &url),
        (0, token.clone()),
        "client cannot reach inet through router"
    );

    let listener = HostListener::start();
    r.exec(ROUTER, "echo 0 > /proc/sys/net/ipv4/ip_forward");
    let to_inet = fetch(r, &url).0;
    let to_host = fetch(r, &format!("http://{}:{}/", r.host_ip(WAN), listener.port)).0;
    r.exec(ROUTER, "echo 1 > /proc/sys/net/ipv4/ip_forward");
    let accepted = listener.accepted();
    drop(listener);
    assert_ne!(to_inet, 0, "client reached inet with router not forwarding");
    assert_ne!(to_host, 0, "client reached the host directly");
    assert_eq!(accepted, []);
    assert_eq!(fetch(r, &url), (0, token));
    r.wait_healthy(ROUTER);
}
