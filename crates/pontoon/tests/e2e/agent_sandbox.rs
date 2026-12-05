//! An agent VM whose only way out is a gateway that allowlists names,
//! firewalls the rest, and decrypts its TLS.

use std::collections::BTreeMap;
use std::fs;
use std::thread;
use std::time::{Duration, Instant};

use crate::harness::{Range, token};
use crate::pcap;

const AGENT: &str = "agent";
const GATEWAY: &str = "gateway";
const INET: &str = "inet";
const VMS: [&str; 3] = [AGENT, GATEWAY, INET];
const SANDBOX: &str = "sandbox";
const WAN: &str = "wan";

const ALLOWED: &str = "allowed.test";
const DENIED: &str = "denied.test";
const HTTPS_PORT: u16 = 443;
const SANDBOX_CA: &str = "/usr/local/share/ca-certificates/sandbox-ca.crt";

/// Bounds a connection meant to fail: gateway drops it without an answer.
const PROBE_TIMEOUT_S: u64 = 2;

/// How long nginx may take to write a request's log line after the response.
const LOG_WAIT: Duration = Duration::from_secs(3);

/// curl's exit statuses for the three ways a fetch fails here.
const CURL_COULD_NOT_RESOLVE: i32 = 6;
const CURL_TIMED_OUT: i32 = 28;
const CURL_TLS_CONNECT: i32 = 35;

#[test]
fn range() {
    let Some(mut range) = Range::up("agent-sandbox") else {
        return;
    };
    range.check("all vms running and healthy", |r| {
        r.assert_running(&VMS);
        for vm in VMS {
            r.wait_healthy(vm);
        }
    });
    range.check(
        "agent resolves through gateway and trusts its CA",
        agent_trusts_gateway,
    );
    range.check(
        "allowed fetch is decrypted and logged by gateway",
        allowed_fetch,
    );
    range.check("host header cannot steer an allowed connection elsewhere", |r| {
        let (_, token) = put_token(r, DENIED);
        let (rc, code) = curl(
            r,
            &format!("-o /dev/null -w '%{{http_code}}' -H 'Host: {DENIED}' https://{ALLOWED}/check-{token}.txt"),
        );
        assert_eq!((rc, code.as_str()), (0, "421"));
    });
    range.check("denied name fails at dns", |r| {
        let (rc, out) = curl(r, &format!("https://{DENIED}/"));
        assert_eq!(rc, CURL_COULD_NOT_RESOLVE, "{out}");
        // A name only this check asks for, so the log line can only be its answer.
        let name = format!("check-{}.{DENIED}", token::<4>());
        let (rc, out) = r.rc(AGENT, &format!("nslookup {name}"), 10);
        assert!(rc != 0 && out.contains("NXDOMAIN"), "{out}");
        wait_for_log(r, &[&format!("config {name} is NXDOMAIN")]);
    });
    range.check(
        "names gateway holds no certificate for fail the handshake",
        |r| {
            let inet_ip = r.ip(INET, WAN);
            // Dialling inet's address directly, by bare address (no SNI) or under the denied name.
            for args in [
                format!("https://{inet_ip}/"),
                format!("--resolve {DENIED}:{HTTPS_PORT}:{inet_ip} https://{DENIED}/"),
            ] {
                let (rc, out) = curl(r, &args);
                assert_eq!(rc, CURL_TLS_CONNECT, "{args}: {out}");
            }
        },
    );
    range.check("direct connection to inet fails at the firewall", |r| {
        let inet_ip = r.ip(INET, WAN);
        // inet answers on port 80: gateway itself reaches it.
        let page = r.exec(
            GATEWAY,
            &format!("wget -T {PROBE_TIMEOUT_S} -qO- http://{inet_ip}/"),
        );
        assert!(page.contains(ALLOWED), "{page}");
        let drops = forward_drops(r);
        let (rc, out) = curl(r, &format!("http://{inet_ip}/"));
        assert_eq!(rc, CURL_TIMED_OUT, "{out}");
        assert!(forward_drops(r) > drops);
        // Nor any resolver but gateway's.
        let (rc, out) = r.rc(
            AGENT,
            &format!("timeout {PROBE_TIMEOUT_S} nslookup {ALLOWED} {inet_ip}"),
            10,
        );
        assert_ne!(rc, 0, "{out}");
    });
    range.check("capture on the agent's network holds its traffic", |r| {
        let cap = r.capture(AGENT, SANDBOX);
        let size = fs::metadata(&cap).map_or(0, |meta| meta.len());
        assert!(size > 24, "{} holds no frames", cap.display());
        let agent_mac = r.mac(AGENT, 0);
        assert!(
            pcap::frames(&cap)
                .iter()
                .any(|frame| pcap::tcp_flow(frame).is_some_and(|flow| flow.src_mac == agent_mac)),
            "{}",
            cap.display()
        );
    });
    range.check("ps shows each network's wiring", Range::assert_wiring);
    range.check("doctor passes at configured memory", |r| {
        r.assert_doctor_passes(&VMS);
    });
    range.check("memory headroom after traffic", |r| r.assert_headroom(&VMS));
    range.finish();
}

/// agent's curl: exit status and the body, stripped.
fn curl(r: &Range, args: &str) -> (i32, String) {
    let (rc, out) = r.rc(
        AGENT,
        &format!("curl -sS --max-time {PROBE_TIMEOUT_S} {args}"),
        PROBE_TIMEOUT_S + 8,
    );
    (rc, out.trim().to_owned())
}

/// A file only this boot of inet holds under `site`'s root: (its path, its contents).
fn put_token(r: &Range, site: &str) -> (String, String) {
    let token = token::<16>();
    r.exec(
        INET,
        &format!("echo {token} > /var/www/{site}/check-{token}.txt"),
    );
    (format!("/check-{token}.txt"), token)
}

/// Wait for a line of gateway's console log holding every one of `parts`.
fn wait_for_log(r: &Range, parts: &[&str]) {
    let deadline = Instant::now() + LOG_WAIT;
    loop {
        let log = fs::read_to_string(r.vm_log(GATEWAY)).unwrap_or_default();
        if log
            .lines()
            .any(|line| parts.iter().all(|part| line.contains(part)))
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "no line holding {parts:?} in {}",
            r.vm_log(GATEWAY).display()
        );
        thread::sleep(Duration::from_millis(200));
    }
}

fn forward_drops(r: &Range) -> u64 {
    let sandbox = r.iface(GATEWAY, SANDBOX);
    r.iptables_packets(GATEWAY, "filter", "FORWARD", |rule| {
        rule.target == "DROP" && rule.inbound == sandbox && rule.outbound == "*"
    })
}

fn dnat_packets(r: &Range) -> u64 {
    let sandbox = r.iface(GATEWAY, SANDBOX);
    r.iptables_packets(GATEWAY, "nat", "PREROUTING", |rule| {
        rule.target == "DNAT"
            && rule.inbound == sandbox
            && rule.outbound == "*"
            && rule
                .extra
                .split_whitespace()
                .any(|word| word == format!("dpt:{HTTPS_PORT}"))
    })
}

fn allowed_fetch(r: &mut Range) {
    let (agent_ip, inet_ip) = (r.ip(AGENT, SANDBOX), r.ip(INET, WAN));
    let cap = r.capture(AGENT, SANDBOX);
    let before = pcap::frames(&cap).len();
    let dnat_before = dnat_packets(r);

    let (path, token) = put_token(r, ALLOWED);
    // Verified against the sandbox CA alone: the certificate agent sees is gateway's, not inet's.
    let (rc, body) = curl(r, &format!("--cacert {SANDBOX_CA} https://{ALLOWED}{path}"));
    assert_eq!((rc, body.as_str()), (0, token.as_str()));
    assert!(dnat_packets(r) > dnat_before);

    // gateway logged the request in the clear, and fetched it from inet.
    wait_for_log(
        r,
        &[
            &format!("https {agent_ip} sni={ALLOWED} \"GET {path} HTTP/1.1\" 200 "),
            &format!("upstream={inet_ip}:{HTTPS_PORT}"),
        ],
    );

    // On the wire agent dialled inet's address, and the token never crossed it in the clear.
    let frames = pcap::frames_after(&cap, before);
    let to_inet: Vec<&Vec<u8>> = frames
        .iter()
        .filter(|frame| {
            pcap::tcp_flow(frame).is_some_and(|flow| {
                flow.src == agent_ip && (flow.dst, flow.dport) == (inet_ip, HTTPS_PORT)
            })
        })
        .collect();
    assert!(
        !to_inet.is_empty(),
        "no TCP from {agent_ip} to {inet_ip}:{HTTPS_PORT} in {}",
        cap.display()
    );
    let sent: Vec<u8> = to_inet
        .iter()
        .flat_map(|frame| pcap::tcp_payload(frame).to_vec())
        .collect();
    assert!(
        pcap::contains(&sent, ALLOWED.as_bytes()),
        "no SNI in agent's ClientHello"
    );
    assert!(
        !frames
            .iter()
            .any(|frame| pcap::contains(frame, token.as_bytes())),
        "token {token} in the clear in {}",
        cap.display()
    );
}

fn agent_trusts_gateway(r: &mut Range) {
    let gw = r.ip(GATEWAY, SANDBOX).to_string();
    assert_eq!(
        r.exec(AGENT, "cat /etc/resolv.conf").trim(),
        format!("nameserver {gw}")
    );
    let routes = r.exec(AGENT, "ip -4 route show");
    let defaults: Vec<Vec<&str>> = routes
        .lines()
        .filter(|line| line.starts_with("default"))
        .map(|line| line.split_whitespace().take(3).collect())
        .collect();
    assert_eq!(defaults, [["default", "via", gw.as_str()]], "{routes}");
    // The CA is in the bundle OpenSSL reads, and the runtimes that keep their own are pointed at it.
    let ca = r.exec(AGENT, &format!("cat {SANDBOX_CA}"));
    let bundle = r.exec(AGENT, "cat /etc/ssl/certs/ca-certificates.crt");
    assert!(
        bundle.contains(ca.trim()),
        "sandbox CA missing from the bundle"
    );
    let env = r.exec(AGENT, "env");
    let env: BTreeMap<&str, &str> = env
        .lines()
        .filter_map(|line| line.split_once('='))
        .collect();
    assert_eq!(
        env.get("SSL_CERT_FILE"),
        Some(&"/etc/ssl/certs/ca-certificates.crt"),
        "{env:?}"
    );
    assert_eq!(env.get("NODE_EXTRA_CA_CERTS"), Some(&SANDBOX_CA), "{env:?}");
}
