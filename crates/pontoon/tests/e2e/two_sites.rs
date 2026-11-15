//! Two LAN sites joined by a point-to-point link, routed without NAT, with an
//! allow-list at site B and NAT only upstream.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::Ipv4Addr;
use std::process::Command;
use std::time::Duration;

use crate::harness::{Range, Rule, run, text, token};
use crate::pcap;

const INET: &str = "inet";
const ROUTER_A: &str = "router-a";
const APP_A: &str = "app-a";
const ROUTER_B: &str = "router-b";
const DB_B: &str = "db-b";
const SVC_B: &str = "svc-b";
const VMS: [&str; 6] = [INET, ROUTER_A, APP_A, ROUTER_B, DB_B, SVC_B];

const UP: &str = "up";
const SITE_A: &str = "site-a";
const SITE_B: &str = "site-b";
const P2P: &str = "p2p";

const PG_PORT: u16 = 5432;
const HTTP_PORT: u16 = 80;

/// Bounds a connection meant to fail: router-b drops it without an answer.
const PROBE_TIMEOUT_S: u64 = 2;

#[test]
fn range() {
    let Some(mut range) = Range::up("two-sites") else {
        return;
    };
    range.check("all vms cold-booted by this up and healthy", |r| {
        for vm in VMS {
            // A fresh QEMU from this `up`, not one left running by an earlier run.
            assert!(
                r.up_output.contains(&format!("[{vm}] launched (pid=")),
                "{}",
                r.up_output
            );
        }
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
        "every declared route and no other is installed on every vm",
        routes,
    );
    range.check(
        "routers forward, and only router-a nats, and only upstream",
        router_rules,
    );
    range.check(
        "app-a gets a row from db-b, which sees app-a's real address",
        app_reads_db,
    );
    range.check(
        "masquerade never applies on the link",
        no_masquerade_on_link,
    );
    range.check(
        "app-a to svc-b is dropped at router-b and counted",
        app_to_svc_dropped,
    );
    range.check(
        "site b cannot open a connection into site a but replies to app-a pass",
        site_b_cannot_open_into_site_a,
    );
    range.check(
        "app-a reaches inet as router-a and never as itself",
        app_reaches_inet_as_router,
    );
    range.check(
        "link is one socketpair joining the two routers alone",
        link_is_one_socketpair,
    );
    range.check("ps shows each network's wiring", Range::assert_wiring);
    range.check("doctor passes at configured memory", |r| {
        r.assert_doctor_passes(&VMS);
    });
    range.check("memory headroom after traffic", |r| r.assert_headroom(&VMS));
    range.finish();
}

fn fetch(r: &Range, vm: &str, url: &str) -> (i32, String) {
    let (rc, out) = r.rc(
        vm,
        &format!("wget -T {PROBE_TIMEOUT_S} -qO- {url}"),
        PROBE_TIMEOUT_S + 8,
    );
    (rc, out.trim().to_owned())
}

fn masquerade_packets(r: &Range) -> u64 {
    let up = r.iface(ROUTER_A, UP);
    r.iptables_packets(ROUTER_A, "nat", "POSTROUTING", |rule| {
        rule.target == "MASQUERADE" && rule.outbound == up
    })
}

fn has_word(rule: &Rule, word: &str) -> bool {
    rule.extra.split_whitespace().any(|extra| extra == word)
}

fn allow_packets(r: &Range) -> u64 {
    let (src, dst) = (
        r.ip(APP_A, SITE_A).to_string(),
        r.ip(DB_B, SITE_B).to_string(),
    );
    r.iptables_packets(ROUTER_B, "filter", "FORWARD", |rule| {
        rule.target == "ACCEPT"
            && (rule.prot == "tcp" || rule.prot == "6")
            && rule.source == src
            && rule.destination == dst
            && has_word(rule, &format!("dpt:{PG_PORT}"))
    })
}

/// Packets in from site A that no earlier rule let through.
fn drop_packets(r: &Range) -> u64 {
    let p2p = r.iface(ROUTER_B, P2P);
    r.iptables_packets(ROUTER_B, "filter", "FORWARD", |rule| {
        rule.target == "DROP" && rule.inbound == p2p && rule.outbound == "*"
    })
}

/// Packets from site B towards site A that were not replies.
fn drop_out_packets(r: &Range) -> u64 {
    let p2p = r.iface(ROUTER_B, P2P);
    r.iptables_packets(ROUTER_B, "filter", "FORWARD", |rule| {
        rule.target == "DROP" && rule.inbound == "*" && rule.outbound == p2p
    })
}

fn established_packets(r: &Range) -> u64 {
    r.iptables_packets(ROUTER_B, "filter", "FORWARD", |rule| {
        rule.target == "ACCEPT" && rule.extra.ends_with("ctstate RELATED,ESTABLISHED")
    })
}

/// psql on db-b over its own loopback, as its environment configures it.
fn psql_db(sql: &str) -> String {
    format!(
        r#"psql -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 -tAc "{sql}""#
    )
}

type Route = (String, Option<String>, String);

fn in_subnet(addr: Ipv4Addr, cidr: &str) -> bool {
    let (base, prefix) = cidr.split_once('/').expect("CIDR");
    let base: Ipv4Addr = base.parse().expect("IPv4");
    let prefix: u32 = prefix.parse().expect("prefix");
    let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
    u32::from(addr) & mask == u32::from(base) & mask
}

/// (destination, gateway, device) of every IPv4 route pontoon.yml gives `vm`: connected, default and net.route.
fn expected_routes(r: &Range, vm: &str) -> BTreeSet<Route> {
    let svc = &r.cfg["services"][vm];
    let mut routes = BTreeSet::new();
    let mut on_link = Vec::new();
    for net in r.networks_of(vm) {
        let subnet = r.subnet(&net);
        let iface = r.iface(vm, &net);
        routes.insert((subnet.clone(), None, iface.clone()));
        if let Some(gateway) = svc["networks"][&net]["gateway"].as_str() {
            routes.insert((
                "default".to_owned(),
                Some(gateway.to_owned()),
                iface.clone(),
            ));
        }
        on_link.push((subnet, iface));
    }
    let spec = svc["kernel_args"]["net.route"].as_str().unwrap_or("");
    for pair in spec.split(',').filter(|pair| !pair.is_empty()) {
        let (dest, gateway) = pair.split_once('=').expect("DEST=GATEWAY");
        let addr: Ipv4Addr = gateway.parse().expect("gateway");
        let devs: Vec<&String> = on_link
            .iter()
            .filter(|(subnet, _)| in_subnet(addr, subnet))
            .map(|(_, iface)| iface)
            .collect();
        assert_eq!(devs.len(), 1, "{vm}: gateway {gateway} on {devs:?}");
        routes.insert((dest.to_owned(), Some(gateway.to_owned()), devs[0].clone()));
    }
    routes
}

fn installed_routes(r: &Range, vm: &str) -> BTreeSet<Route> {
    r.exec(vm, "ip -4 route show")
        .lines()
        .map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            let after = |key: &str| {
                words
                    .iter()
                    .position(|word| *word == key)
                    .map(|at| words[at + 1].to_owned())
            };
            (
                words[0].to_owned(),
                after("via"),
                after("dev").expect("dev"),
            )
        })
        .collect()
}

fn routes(r: &mut Range) {
    for vm in VMS {
        assert_eq!(installed_routes(r, vm), expected_routes(r, vm), "{vm}");
        let console = fs::read_to_string(r.vm_log(vm)).unwrap_or_default();
        assert!(
            !console.contains("not in FIB"),
            "{vm} gave up installing a route:\n{console}"
        );
    }
    // The two the sites depend on, spelled out: each router reaches the other site over p2p.
    let a = installed_routes(r, ROUTER_A);
    let via_b = (
        r.subnet(SITE_B),
        Some(r.ip(ROUTER_B, P2P).to_string()),
        r.iface(ROUTER_A, P2P),
    );
    assert!(a.contains(&via_b), "{a:?}");
    let b = installed_routes(r, ROUTER_B);
    let via_a = (
        r.subnet(SITE_A),
        Some(r.ip(ROUTER_A, P2P).to_string()),
        r.iface(ROUTER_B, P2P),
    );
    assert!(b.contains(&via_a), "{b:?}");
    // inet has no way back to either site: answers reach app-a only through router-a's NAT.
    for target in [r.ip(APP_A, SITE_A), r.ip(DB_B, SITE_B)] {
        let (rc, out) = r.rc(INET, &format!("ip route get {target}"), 10);
        assert!(
            rc != 0 && out.to_lowercase().contains("unreachable"),
            "{out}"
        );
    }
}

fn appended(rules: &str) -> Vec<&str> {
    rules
        .lines()
        .filter(|rule| rule.starts_with("-A"))
        .collect()
}

fn router_rules(r: &mut Range) {
    for vm in [ROUTER_A, ROUTER_B] {
        assert_eq!(r.exec(vm, "cat /proc/sys/net/ipv4/ip_forward"), "1", "{vm}");
        assert_eq!(
            r.exec(vm, "cat /proc/sys/net/ipv6/conf/all/forwarding"),
            "0",
            "{vm}"
        );
    }
    let nat_a = r.exec(ROUTER_A, "iptables -t nat -S");
    let masquerade = format!("-A POSTROUTING -o {} -j MASQUERADE", r.iface(ROUTER_A, UP));
    assert_eq!(appended(&nat_a), [masquerade.as_str()], "{nat_a}");
    let nat_b = r.exec(ROUTER_B, "iptables -t nat -S");
    assert!(appended(&nat_b).is_empty(), "{nat_b}");
    let (p2p, src, dst) = (
        r.iface(ROUTER_B, P2P),
        r.ip(APP_A, SITE_A),
        r.ip(DB_B, SITE_B),
    );
    let forward = r.exec(ROUTER_B, "iptables -S FORWARD");
    assert_eq!(
        forward.lines().collect::<Vec<_>>(),
        [
            "-P FORWARD ACCEPT".to_owned(),
            "-A FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT".to_owned(),
            format!(
                "-A FORWARD -s {src}/32 -d {dst}/32 -i {p2p} -p tcp -m tcp --dport {PG_PORT} -m conntrack --ctstate NEW -j ACCEPT"
            ),
            format!("-A FORWARD -i {p2p} -j DROP"),
            format!("-A FORWARD -o {p2p} -j DROP"),
        ]
    );
}

/// The TCP flows of the frames after `skip` in the capture at each path.
fn new_flows(paths: &[std::path::PathBuf], skip: &[usize]) -> Vec<Vec<pcap::Flow>> {
    paths
        .iter()
        .zip(skip)
        .map(|(path, skip)| {
            pcap::frames_after(path, *skip)
                .iter()
                .filter_map(|frame| pcap::tcp_flow(frame))
                .collect()
        })
        .collect()
}

fn counts(paths: &[std::path::PathBuf]) -> Vec<usize> {
    paths.iter().map(|path| pcap::frames(path).len()).collect()
}

fn app_reads_db(r: &mut Range) {
    let (app_ip, db_ip) = (r.ip(APP_A, SITE_A), r.ip(DB_B, SITE_B));
    let caps = [
        r.capture(ROUTER_A, P2P),
        r.capture(ROUTER_B, P2P),
        r.capture(DB_B, SITE_B),
    ];
    let before = counts(&caps);
    let (allow_before, nat_before) = (allow_packets(r), masquerade_packets(r));

    // A row only this boot of db-b holds: the answer can only come from it.
    let token = token::<16>();
    r.exec(
        DB_B,
        &psql_db(&format!(
            "create table if not exists checks (token text); insert into checks values ('{token}')"
        )),
    );
    let row = r.exec(
        APP_A,
        &format!(r#"psql -tAc "select token, host(inet_client_addr()) from checks where token = '{token}'""#),
    );
    // postgres itself reports the connection as coming from app-a: no NAT between the sites.
    assert_eq!(row.trim(), format!("{token}|{app_ip}"));

    assert!(
        allow_packets(r) > allow_before,
        "router-b's allow rule matched none of the connection"
    );
    // Nothing left router-a on up, so its MASQUERADE saw no new flow.
    assert_eq!(masquerade_packets(r), nat_before);

    let to_db: Vec<Vec<pcap::Flow>> = new_flows(&caps, &before)
        .into_iter()
        .map(|flows| {
            flows
                .into_iter()
                .filter(|flow| (flow.dst, flow.dport) == (db_ip, PG_PORT))
                .collect()
        })
        .collect();
    for (path, flows) in caps.iter().zip(&to_db) {
        assert!(
            !flows.is_empty(),
            "no TCP to {db_ip}:{PG_PORT} in {}",
            path.display()
        );
        assert!(
            flows.iter().all(|flow| flow.src == app_ip),
            "{}: {flows:?}",
            path.display()
        );
    }
    // On the link, each frame leaves router-a's p2p NIC; into db-b, router-b's site-b NIC.
    for flows in &to_db[..2] {
        assert!(
            flows.iter().all(|flow| flow.src_mac == r.mac(ROUTER_A, 1)),
            "{flows:?}"
        );
    }
    assert!(
        to_db[2]
            .iter()
            .all(|flow| flow.src_mac == r.mac(ROUTER_B, 1)),
        "{:?}",
        to_db[2]
    );
}

fn no_masquerade_on_link(r: &mut Range) {
    let (app_ip, db_ip) = (r.ip(APP_A, SITE_A), r.ip(DB_B, SITE_B));
    assert_eq!(r.exec(APP_A, "psql -tAc 'select 1'").trim(), "1");
    let link_end = r.ip(ROUTER_A, P2P);
    let others: Vec<Ipv4Addr> = [UP, SITE_A].iter().map(|net| r.ip(ROUTER_A, net)).collect();
    for vm in [ROUTER_A, ROUTER_B] {
        let frames = pcap::frames(&r.capture(vm, P2P));
        let to_db: Vec<pcap::Flow> = frames
            .iter()
            .filter_map(|frame| pcap::tcp_flow(frame))
            .filter(|flow| (flow.dst, flow.dport) == (db_ip, PG_PORT))
            .collect();
        assert!(
            !to_db.is_empty(),
            "{vm}'s p2p capture holds no TCP to {db_ip}:{PG_PORT}"
        );
        assert!(to_db.iter().all(|flow| flow.src == app_ip), "{to_db:?}");
        // Nothing on the link, in either direction, carries a router-a address
        // but its own p2p one ({link_end}): no frame was rewritten on its way to site B.
        let rewritten: Vec<_> = frames
            .iter()
            .filter_map(|frame| pcap::ipv4_hosts(frame))
            .filter(|(src, dst)| others.contains(src) || others.contains(dst))
            .collect();
        assert!(
            rewritten.is_empty(),
            "router-a's site-a or up address on the link (its end is {link_end}) in {vm}'s capture: {rewritten:?}"
        );
    }
}

fn app_to_svc_dropped(r: &mut Range) {
    let (app_ip, svc_ip) = (r.ip(APP_A, SITE_A), r.ip(SVC_B, SITE_B));
    let url = format!("http://{svc_ip}:{HTTP_PORT}/");
    // svc-b serves its own site: what follows is router-b's doing, not svc-b being down.
    let (rc, body) = fetch(r, DB_B, &url);
    assert!(rc == 0 && body.contains("svc-b"), "{body}");

    let caps = [r.capture(ROUTER_B, P2P), r.capture(ROUTER_B, SITE_B)];
    let before = counts(&caps);
    let drop_before = drop_packets(r);

    assert_ne!(
        fetch(r, APP_A, &url).0,
        0,
        "app-a reached svc-b through router-b"
    );

    assert!(
        drop_packets(r) > drop_before,
        "router-b's DROP counter did not rise"
    );
    let to_svc: Vec<Vec<pcap::Flow>> = new_flows(&caps, &before)
        .into_iter()
        .map(|flows| {
            flows
                .into_iter()
                .filter(|flow| flow.src == app_ip && (flow.dst, flow.dport) == (svc_ip, HTTP_PORT))
                .collect()
        })
        .collect();
    assert!(
        !to_svc[0].is_empty(),
        "app-a's request never reached router-b"
    );
    assert!(
        to_svc[1].is_empty(),
        "router-b forwarded app-a's request into site B: {:?}",
        to_svc[1]
    );

    // Anything else from site A, not just TCP: ping to db-b is dropped too.
    let drop_before = drop_packets(r);
    let ping = format!("ping -c 1 -W {PROBE_TIMEOUT_S} {}", r.ip(DB_B, SITE_B));
    assert_ne!(r.rc(APP_A, &ping, PROBE_TIMEOUT_S + 8).0, 0);
    assert!(drop_packets(r) > drop_before);
}

fn site_b_cannot_open_into_site_a(r: &mut Range) {
    let (app_ip, db_ip) = (r.ip(APP_A, SITE_A), r.ip(DB_B, SITE_B));
    let p2p_cap = r.capture(ROUTER_B, P2P);
    let before = pcap::frames(&p2p_cap).len();
    let (established_before, out_before) = (established_packets(r), drop_out_packets(r));

    // app-a's query: its replies leave site B only as part of a connection app-a opened.
    assert_eq!(r.exec(APP_A, "psql -tAc 'select 1'").trim(), "1");
    assert!(
        established_packets(r) > established_before,
        "no reply passed as part of an established connection"
    );
    assert_eq!(
        drop_out_packets(r),
        out_before,
        "router-b dropped part of app-a's connection on its way back"
    );
    let replies: BTreeSet<Ipv4Addr> = pcap::frames_after(&p2p_cap, before)
        .iter()
        .filter_map(|frame| pcap::tcp_flow(frame))
        .filter(|flow| (flow.src, flow.sport) == (db_ip, PG_PORT))
        .map(|flow| flow.dst)
        .collect();
    assert_eq!(replies, BTreeSet::from([app_ip]));

    // db-b starts a connection to app-a: its first packet is not a reply, so it never leaves on p2p.
    let before = pcap::frames(&p2p_cap).len();
    let port = 5000 + u16::from_str_radix(&token::<1>(), 16).expect("hex") * 3;
    assert_ne!(fetch(r, DB_B, &format!("http://{app_ip}:{port}/")).0, 0);
    assert!(
        drop_out_packets(r) > out_before,
        "router-b's DROP towards site A did not count db-b's connection"
    );
    let started: Vec<pcap::Flow> = pcap::frames_after(&p2p_cap, before)
        .iter()
        .filter_map(|frame| pcap::tcp_flow(frame))
        .filter(|flow| flow.src == db_ip && (flow.dst, flow.dport) == (app_ip, port))
        .collect();
    assert!(
        started.is_empty(),
        "router-b let db-b's connection out towards site A: {started:?}"
    );
}

fn app_reaches_inet_as_router(r: &mut Range) {
    let (app_ip, router_up, inet_ip) = (r.ip(APP_A, SITE_A), r.ip(ROUTER_A, UP), r.ip(INET, UP));
    let caps = [
        r.capture(ROUTER_A, SITE_A),
        r.capture(ROUTER_A, UP),
        r.capture(INET, UP),
    ];
    let before = counts(&caps);
    let nat_before = masquerade_packets(r);

    let token = token::<16>();
    r.exec(INET, &format!("echo {token} > /var/www/check-{token}.txt"));
    assert_eq!(
        fetch(r, APP_A, &format!("http://{inet_ip}/check-{token}.txt")),
        (0, token)
    );
    assert!(masquerade_packets(r) > nat_before);

    let to_inet: Vec<Vec<pcap::Flow>> = new_flows(&caps, &before)
        .into_iter()
        .map(|flows| {
            flows
                .into_iter()
                .filter(|flow| (flow.dst, flow.dport) == (inet_ip, HTTP_PORT))
                .collect()
        })
        .collect();
    let site_a: BTreeSet<_> = to_inet[0]
        .iter()
        .map(|flow| (flow.src_mac.clone(), flow.dst_mac.clone(), flow.src))
        .collect();
    assert_eq!(
        site_a,
        BTreeSet::from([(r.mac(APP_A, 0), r.mac(ROUTER_A, 0), app_ip)]),
        "{:?}",
        to_inet[0]
    );
    for (path, flows) in caps.iter().zip(&to_inet).skip(1) {
        assert!(
            !flows.is_empty(),
            "no TCP to {inet_ip}:{HTTP_PORT} in {}",
            path.display()
        );
        let seen: BTreeSet<_> = flows
            .iter()
            .map(|flow| (flow.src_mac.clone(), flow.src))
            .collect();
        assert_eq!(
            seen,
            BTreeSet::from([(r.mac(ROUTER_A, 2), router_up)]),
            "{flows:?}"
        );
    }

    // app-a's address never appears on up, in this fetch or any traffic before it.
    for path in &caps[1..] {
        let leaked: Vec<_> = pcap::frames(path)
            .iter()
            .filter_map(|frame| pcap::ipv4_hosts(frame))
            .filter(|(src, dst)| *src == app_ip || *dst == app_ip)
            .collect();
        assert!(
            leaked.is_empty(),
            "{app_ip} on up in {}: {leaked:?}",
            path.display()
        );
    }
}

/// (fd, socket inode) of the link end a router's QEMU was handed, from its command line and /proc.
fn link_end(pid: i32) -> (u32, u64) {
    let argv = fs::read(format!("/proc/{pid}/cmdline")).expect("cmdline");
    let netdevs: Vec<String> = argv
        .split(|byte| *byte == 0)
        .filter(|arg| arg.starts_with(b"stream,"))
        .map(|arg| String::from_utf8_lossy(arg).into_owned())
        .collect();
    assert_eq!(netdevs.len(), 1, "{netdevs:?}");
    let netdev = &netdevs[0];
    let options: Vec<&str> = netdev.split(',').collect();
    assert!(
        options.contains(&"server=off") && options.contains(&"addr.type=fd"),
        "{netdev}"
    );
    let fd: u32 = options
        .iter()
        .find_map(|option| option.strip_prefix("addr.str="))
        .and_then(|fd| fd.parse().ok())
        .unwrap_or_else(|| panic!("no fd in {netdev}"));
    let target = fs::read_link(format!("/proc/{pid}/fd/{fd}")).expect("fd link");
    let target = target.to_string_lossy();
    let inode = target
        .strip_prefix("socket:[")
        .and_then(|rest| rest.strip_suffix(']'))
        .and_then(|inode| inode.parse().ok())
        .unwrap_or_else(|| panic!("fd {fd} of {pid} is {target}, not a socket"));
    (fd, inode)
}

fn ss(args: &[&str]) -> Vec<Vec<String>> {
    let out = run(
        Command::new("ss").arg("-Hn").args(args),
        None,
        Duration::from_secs(10),
    );
    assert!(out.status.success(), "ss {args:?}: {}", text(&out.stderr));
    text(&out.stdout)
        .lines()
        .map(|line| line.split_whitespace().map(str::to_owned).collect())
        .collect()
}

/// The first `pid=N` in an `ss -p` row.
fn row_pid(row: &[String]) -> Option<i32> {
    let joined = row.join(" ");
    let rest = &joined[joined.find("pid=")? + 4..];
    rest[..rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len())]
        .parse()
        .ok()
}

fn link_is_one_socketpair(r: &mut Range) {
    let listener = r
        .vms()
        .into_iter()
        .filter(|vm| r.networks_of(vm).iter().any(|net| net == P2P))
        .collect::<Vec<_>>();
    // Its first and second VM in `services` order.
    assert_eq!(listener, [ROUTER_A, ROUTER_B]);
    let pids: BTreeMap<i32, &str> =
        [(r.pid(ROUTER_A), ROUTER_A), (r.pid(ROUTER_B), ROUTER_B)].into();
    let ends: BTreeMap<&str, (u32, u64)> =
        pids.iter().map(|(pid, vm)| (*vm, link_end(*pid))).collect();
    // Each QEMU took its end by fd, so no socket file exists for anything else to connect to.
    assert!(!r.run_dir.join("links").exists());
    // Columns under a state filter: netid, recv-q, send-q, local path and inode, peer path and inode, process.
    let conns: BTreeMap<u64, (u64, String, String)> = ss(&["-xp", "state", "established"])
        .into_iter()
        .filter(|row| row.len() >= 7)
        .filter_map(|row| {
            let inode = row[4].parse().ok()?;
            let peer = row[6].parse().ok()?;
            Some((inode, (peer, row[3].clone(), row[7..].join(" "))))
        })
        .collect();
    for (vm, other) in [(ROUTER_A, ROUTER_B), (ROUTER_B, ROUTER_A)] {
        let (fd, inode) = ends[vm];
        let (peer, path, process) = conns.get(&inode).unwrap_or_else(|| {
            panic!("{vm}'s link end (inode {inode}) is not an established Unix socket")
        });
        // Unnamed, held by this router's QEMU at that fd, its peer the other router's end.
        assert!(
            path == "*" && *peer == ends[other].1,
            "{vm}: {:?}",
            conns[&inode]
        );
        assert!(
            process.contains(&format!("pid={},fd={fd})", r.pid(vm))),
            "{vm}: {process}"
        );
    }
    // Every Unix socket a router's QEMU listens on is its own VM's.
    for row in ss(&["-lxp"]) {
        if let Some(vm) = row_pid(&row).and_then(|pid| pids.get(&pid)) {
            let own = format!("{}/", r.run_dir.join(vm).display());
            assert!(
                row.get(4).is_some_and(|path| path.starts_with(&own)),
                "{row:?}"
            );
        }
    }
    // No TCP listener exists for the link, nor any QEMU of this project listening on TCP beyond loopback.
    let project_pids: BTreeSet<i32> = VMS.iter().map(|vm| r.pid(vm)).collect();
    for row in ss(&["-ltp"]) {
        if let Some(pid) = row_pid(&row) {
            assert!(
                !pids.contains_key(&pid),
                "a router's QEMU listens on TCP: {row:?}"
            );
            if project_pids.contains(&pid) {
                assert!(row[3].starts_with("127.0.0.1:"), "{row:?}");
            }
        }
    }
}
