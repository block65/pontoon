//! A redis primary and two replicas from one layer, and a client, on one
//! network; the replicas started once the primary was healthy.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use crate::harness::{Range, epoch, parse_hms, process_started_at, token};
use crate::pcap;

const PRIMARY: &str = "cache-1";
const REPLICAS: [&str; 2] = ["cache-2", "cache-3"];
const CACHES: [&str; 3] = [PRIMARY, REPLICAS[0], REPLICAS[1]];
const CLIENT: &str = "client";
const VMS: [&str; 4] = [PRIMARY, REPLICAS[0], REPLICAS[1], CLIENT];
const NET: &str = "cache";
const REDIS_PORT: u16 = 6379;

/// 40,000 keys of 100 bytes, ~6 MB: more than the layer's 4 MB maxmemory.
const FILL_KEYS: u32 = 40_000;

#[test]
fn range() {
    let Some(mut range) = Range::up("cache-cluster") else {
        return;
    };
    range.check("all vms running and caches healthy", |r| {
        r.assert_running(&VMS);
        for vm in CACHES {
            r.wait_healthy(vm);
        }
    });
    range.check(
        "every vm has its own mac, interface and address",
        own_mac_and_address,
    );
    range.check("the primary serves both replicas", primary_serves_replicas);
    range.check("a write on the primary reaches both replicas", |r| {
        let (key, token) = write_through_client(r);
        for vm in REPLICAS {
            // Read on the replica's own loopback: the value is in its memory.
            assert_eq!(
                cli(r, vm, &format!("get {key}"), None),
                token,
                "{vm} does not hold {key}"
            );
        }
    });
    range.check(
        "replicas started only after the primary was healthy",
        replicas_started_after_primary,
    );
    range.check(
        "capture on the primary sees replication to each replica",
        capture_sees_replication,
    );
    range.check("ps shows each network's wiring", Range::assert_wiring);
    range.check("doctor passes at configured memory", |r| {
        r.assert_doctor_passes(&VMS);
    });
    // Last: it fills the cache, evicting the keys earlier checks wrote.
    range.check("memory headroom with the cache full", |r| {
        let primary = r.ip(PRIMARY, NET);
        let fill = format!(
            r#"v=$(printf "%0100d" 0); i=0; while [ $i -lt {FILL_KEYS} ]; do echo "SET fill:$i $v"; i=$((i+1)); done | redis-cli -h {primary} --pipe"#
        );
        let out = r.exec_timed(CLIENT, "root", &fill, 60);
        assert!(out.contains(&format!("errors: 0, replies: {FILL_KEYS}")), "{out}");
        cli(r, CLIENT, &format!("wait {} 5000", REPLICAS.len()), Some(primary));
        // The cap held: the primary evicted rather than grow past maxmemory.
        let evicted: u64 = info(r, PRIMARY, "stats")["evicted_keys"].parse().expect("evicted_keys");
        assert!(evicted > 0);
        r.assert_headroom(&VMS);
    });
    range.finish();
}

/// redis-cli on `vm`, against `host` over the network or the VM's own server over loopback.
fn cli(r: &Range, vm: &str, args: &str, host: Option<Ipv4Addr>) -> String {
    let target = host.map(|host| format!("-h {host} ")).unwrap_or_default();
    r.exec(vm, &format!("redis-cli {target}{args}"))
        .replace('\r', "")
}

fn info(r: &Range, vm: &str, section: &str) -> BTreeMap<String, String> {
    cli(r, vm, &format!("info {section}"), None)
        .lines()
        .filter_map(|line| line.split_once(':'))
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect()
}

/// A fresh key and value, SET on the primary by the client and acknowledged by both replicas.
fn write_through_client(r: &Range) -> (String, String) {
    let token = token::<16>();
    let key = format!("check:{token}");
    let primary = r.ip(PRIMARY, NET);
    assert_eq!(
        cli(r, CLIENT, &format!("set {key} {token}"), Some(primary)),
        "OK"
    );
    let acked = cli(
        r,
        CLIENT,
        &format!("wait {} 5000", REPLICAS.len()),
        Some(primary),
    );
    assert_eq!(
        acked,
        REPLICAS.len().to_string(),
        "replicas acknowledging the write"
    );
    (key, token)
}

fn own_mac_and_address(r: &mut Range) {
    let macs: BTreeMap<&str, String> = VMS
        .iter()
        .map(|vm| {
            (
                *vm,
                r.exec(
                    vm,
                    &format!("cat /sys/class/net/{}/address", r.iface(vm, NET)),
                ),
            )
        })
        .collect();
    let addrs: BTreeMap<&str, Vec<String>> = VMS
        .iter()
        .map(|vm| (*vm, r.ipv4_addrs(vm, &r.iface(vm, NET))))
        .collect();
    assert_eq!(
        macs.values().collect::<BTreeSet<_>>().len(),
        VMS.len(),
        "MACs not unique: {macs:?}"
    );
    assert_eq!(
        addrs.values().collect::<BTreeSet<_>>().len(),
        VMS.len(),
        "addresses not unique: {addrs:?}"
    );
    for vm in VMS {
        assert_eq!(macs[vm], r.mac(vm, 0), "{vm}: guest MAC");
        assert_eq!(addrs[vm], [r.address(vm, NET)], "{vm}");
    }
    // On the wire, each address answers from its own VM's MAC.
    for vm in CACHES {
        r.exec(CLIENT, &format!("ping -c 1 -W 2 {}", r.ip(vm, NET)));
    }
    let neigh = r.exec(
        CLIENT,
        &format!("ip neigh show dev {}", r.iface(CLIENT, NET)),
    );
    let learned: BTreeMap<&str, &str> = neigh
        .lines()
        .filter_map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            (words.get(1) == Some(&"lladdr")).then(|| (words[0], words[2]))
        })
        .collect();
    for vm in CACHES {
        let ip = r.ip(vm, NET).to_string();
        assert_eq!(
            learned.get(ip.as_str()).copied(),
            Some(macs[vm].as_str()),
            "client resolved {ip}:\n{neigh}"
        );
    }
}

fn primary_serves_replicas(r: &mut Range) {
    let primary = info(r, PRIMARY, "replication");
    assert_eq!(primary["role"], "master", "{primary:?}");
    assert_eq!(
        primary["connected_slaves"],
        REPLICAS.len().to_string(),
        "{primary:?}"
    );
    let online: BTreeSet<String> = primary
        .iter()
        .filter(|(key, value)| key.starts_with("slave") && value.contains("state=online"))
        .filter_map(|(_, value)| {
            value
                .split(',')
                .find_map(|field| field.strip_prefix("ip="))
                .map(str::to_owned)
        })
        .collect();
    let expected: BTreeSet<String> = REPLICAS
        .iter()
        .map(|vm| r.ip(vm, NET).to_string())
        .collect();
    assert_eq!(online, expected, "{primary:?}");
    for vm in REPLICAS {
        let info = info(r, vm, "replication");
        assert_eq!(info["role"], "slave", "{vm}: {info:?}");
        assert_eq!(
            info["master_host"],
            r.ip(PRIMARY, NET).to_string(),
            "{vm}: {info:?}"
        );
        assert_eq!(info["master_link_status"], "up", "{vm}: {info:?}");
        // A replica refuses writes, so a key on it can only have come from the primary.
        let out = cli(r, CLIENT, "set refused 1", Some(r.ip(vm, NET)));
        assert!(
            out.starts_with("READONLY"),
            "{vm} accepted a write: {out:?}"
        );
    }
}

fn redis_log(r: &Range, vm: &str) -> Vec<String> {
    r.exec(vm, "cat /tmp/redis.log")
        .lines()
        .map(str::to_owned)
        .collect()
}

/// A redis log line's time, by the guest's clock (kvmclock-synced, UTC: the image has no zone).
fn logged_at(line: &str) -> f64 {
    // 12:M 15 Oct 2026 01:02:03.456 * Ready to accept connections tcp
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let words: Vec<&str> = line.split_whitespace().collect();
    let parsed = (|| {
        let day = words.get(1)?.parse().ok()?;
        let month = MONTHS
            .iter()
            .position(|month| Some(month) == words.get(2))?;
        let year = words.get(3)?.parse().ok()?;
        let hms = parse_hms(words.get(4)?)?;
        Some(epoch(year, i32::try_from(month).ok()? + 1, day, hms))
    })();
    parsed.unwrap_or_else(|| panic!("no timestamp on redis log line: {line:?}"))
}

fn replicas_started_after_primary(r: &mut Range) {
    // pontoon's own account: cache-1 reported healthy before the replicas' tier launched.
    let up = &r.up_output;
    let healthy = up.find(&format!("[{PRIMARY}] healthy"));
    let launch = up.find(&format!("launching tier ({})", REPLICAS.join(", ")));
    assert!(
        matches!((healthy, launch), (Some(healthy), Some(launch)) if healthy < launch),
        "expected {PRIMARY} healthy before {REPLICAS:?} launched:\n{up}"
    );

    // Clocks: each replica's QEMU (host clock) began after redis on the primary accepted connections (its clock).
    let primary_log = redis_log(r, PRIMARY);
    let ready_line = primary_log
        .iter()
        .find(|line| line.contains("Ready to accept connections"))
        .unwrap_or_else(|| panic!("{PRIMARY}'s redis never logged ready"));
    let ready = logged_at(ready_line);
    assert!(process_started_at(r.pid(PRIMARY)) < ready);
    for vm in REPLICAS {
        let started = process_started_at(r.pid(vm));
        assert!(
            started > ready,
            "{vm}'s QEMU started at {started}, before redis ready at {ready}"
        );

        // A replica retries its primary every second until one connection
        // syncs. One attempt, and that one successful, means the primary was
        // already serving when the replica first tried.
        let log = redis_log(r, vm);
        let done = log
            .iter()
            .position(|line| line.contains("MASTER <-> REPLICA sync: Finished with success"))
            .unwrap_or_else(|| panic!("{vm} never finished a sync:\n{}", log.join("\n")));
        let attempts: Vec<&String> = log[..done]
            .iter()
            .filter(|line| line.contains("Connecting to MASTER"))
            .collect();
        assert_eq!(
            attempts.len(),
            1,
            "{vm}'s attempts to reach {PRIMARY}:\n{}",
            log.join("\n")
        );
        assert!(logged_at(attempts[0]) > ready);
    }
}

fn capture_sees_replication(r: &mut Range) {
    let primary_ip = r.ip(PRIMARY, NET);
    // QEMU writes cache-1's NIC traffic to a pcap in its state directory; reading it needs no root.
    let path = r.capture(PRIMARY, NET);
    let before = pcap::frames(&path).len();
    let (_, token) = write_through_client(r);

    let carrying: Vec<pcap::Flow> = pcap::frames_after(&path, before)
        .iter()
        .filter(|frame| pcap::contains(pcap::tcp_payload(frame), token.as_bytes()))
        .filter_map(|frame| pcap::tcp_flow(frame))
        .collect();
    // The client's SET came in on the primary's port; the replicas' copies left from it.
    let client_ip = r.ip(CLIENT, NET);
    assert!(
        carrying.iter().any(|flow| flow.src == client_ip && (flow.dst, flow.dport) == (primary_ip, REDIS_PORT)),
        "no SET from {client_ip} to {primary_ip}:{REDIS_PORT} in {}; token seen in {carrying:?}",
        path.display()
    );
    let replica_ips: Vec<Ipv4Addr> = REPLICAS.iter().map(|vm| r.ip(vm, NET)).collect();
    for vm in REPLICAS {
        let to_replica: Vec<&pcap::Flow> = carrying
            .iter()
            .filter(|flow| {
                (flow.src, flow.sport) == (primary_ip, REDIS_PORT) && flow.dst == r.ip(vm, NET)
            })
            .collect();
        assert!(
            !to_replica.is_empty(),
            "no replication of the token from {primary_ip}:{REDIS_PORT} to {vm} in {}",
            path.display()
        );
        for flow in to_replica {
            assert_eq!(
                (flow.src_mac.clone(), flow.dst_mac.clone()),
                (r.mac(PRIMARY, 0), r.mac(vm, 0)),
                "{flow:?}"
            );
        }
    }
    // Nothing carried it back towards the primary: replication runs one way.
    assert!(
        !carrying.iter().any(|flow| replica_ips.contains(&flow.src)),
        "{carrying:?}"
    );
}
