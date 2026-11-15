//! An app VM and a postgres VM on one network, the app started only once the database is healthy.

use std::fs;
use std::process::Command;
use std::time::SystemTime;

use crate::harness::{Range, UP_TIMEOUT, epoch, parse_hms, process_started_at, run, text, token};
use crate::pcap;

const DB: &str = "db";
const WEB: &str = "web";
const NET: &str = "app-db";
const PG_PORT: u16 = 5432;

#[test]
fn range() {
    let Some(mut range) = Range::up("app-db") else {
        return;
    };
    range.check("both vms running and healthy", |r| {
        r.assert_running(&[DB, WEB]);
        r.wait_healthy(DB);
        r.wait_healthy(WEB);
    });
    range.check("ps shows each network's wiring", Range::assert_wiring);
    range.check("guest macs are distinct and as assigned", |r| {
        let mac = |vm: &str| {
            r.exec(
                vm,
                &format!("cat /sys/class/net/{}/address", r.iface(vm, NET)),
            )
        };
        let (db, web) = (mac(DB), mac(WEB));
        assert_ne!(db, web);
        assert_eq!(db, r.mac(DB, 0), "db's guest MAC");
        assert_eq!(web, r.mac(WEB, 0), "web's guest MAC");
    });
    range.check("each vm holds exactly its address", |r| {
        for vm in [DB, WEB] {
            assert_eq!(r.ipv4_addrs(vm, &r.iface(vm, NET)), [r.address(vm, NET)]);
        }
    });
    range.check("web reads a row written on db", |r| {
        let token = token::<16>();
        // Written through db's loopback, read back over the network: the row can only come from db.
        r.exec(DB, &psql(DB, &format!(
            "CREATE TABLE IF NOT EXISTS checks (token text); INSERT INTO checks VALUES ('{token}')"
        )));
        let out = r.exec(
            WEB,
            &psql(
                WEB,
                &format!("SELECT token FROM checks WHERE token = '{token}'"),
            ),
        );
        assert_eq!(out.trim(), token);
    });
    range.check(
        "web started only after db was healthy",
        web_started_after_db,
    );
    range.check("capture on db sees web reach db", |r| {
        let (web_ip, db_ip) = (r.ip(WEB, NET), r.ip(DB, NET));
        // QEMU writes db's NIC traffic to a pcap in db's state directory; reading it needs no root.
        let path = r.capture(DB, NET);
        let before = pcap::frames(&path).len();
        r.exec(WEB, &psql(WEB, "SELECT 1"));
        let flows: Vec<_> = pcap::frames_after(&path, before)
            .iter()
            .filter_map(|frame| pcap::tcp_flow(frame))
            .collect();
        let to_db: Vec<_> = flows
            .iter()
            .filter(|flow| flow.src == web_ip && (flow.dst, flow.dport) == (db_ip, PG_PORT))
            .collect();
        assert!(
            !to_db.is_empty(),
            "no TCP from {web_ip} to {db_ip}:{PG_PORT} in {}; saw {flows:?}",
            path.display()
        );
        for flow in to_db {
            assert_eq!(
                (flow.src_mac.clone(), flow.dst_mac.clone()),
                (r.mac(WEB, 0), r.mac(DB, 0)),
                "{flow:?}"
            );
        }
    });
    range.check("doctor passes at configured memory", |r| {
        r.assert_doctor_passes(&[DB, WEB]);
    });
    range.check("memory headroom with postgres serving", |r| {
        r.assert_headroom(&[DB, WEB]);
    });
    range.check(
        "environment reaches the guest but no host command line",
        environment_stays_off_command_lines,
    );
    // Last: it leaves both VMs on a password other than .env's.
    range.check(
        "changed environment applies on up and restart without a build",
        changed_environment_applies,
    );
    range.finish();
}

/// psql as each VM's environment configures it: db over its own loopback, web to db over the network.
fn psql(vm: &str, sql: &str) -> String {
    if vm == DB {
        format!(r#"psql -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tAc "{sql}""#)
    } else {
        format!(r#"psql -tAc "{sql}""#)
    }
}

/// When postgres in db first accepted connections, by its own log (guest clock, kvmclock-synced).
fn postgres_ready_at(r: &Range) -> f64 {
    let line = r.exec(
        DB,
        "grep -m1 'ready to accept connections' /tmp/postgres.log",
    );
    // 2026-10-15 01:02:03.456 UTC [12] LOG:  database system is ready to accept connections
    let mut words = line.split_whitespace();
    let parsed = (|| {
        let date: Vec<i32> = words
            .next()?
            .split('-')
            .map(str::parse)
            .collect::<Result<_, _>>()
            .ok()?;
        let hms = parse_hms(words.next()?)?;
        (words.next()? == "UTC" && date.len() == 3).then(|| epoch(date[0], date[1], date[2], hms))
    })();
    parsed.unwrap_or_else(|| panic!("no UTC timestamp on postgres ready line: {line:?}"))
}

fn web_started_after_db(r: &mut Range) {
    // pontoon's own account: db reported healthy before web's tier launched.
    let up = &r.up_output;
    let healthy = up.find(&format!("[{DB}] healthy"));
    let launch = up.find(&format!("launching tier ({WEB})"));
    assert!(
        matches!((healthy, launch), (Some(healthy), Some(launch)) if healthy < launch),
        "expected db healthy before web launched:\n{up}"
    );

    // Clocks: web's QEMU (host clock) began after postgres on db accepted connections (db's clock).
    let ready = postgres_ready_at(r);
    let web_start = process_started_at(r.pid(WEB));
    assert!(
        web_start > ready,
        "web's QEMU started at {web_start}, before postgres ready at {ready}"
    );
    assert!(process_started_at(r.pid(DB)) < ready);

    // web's boot made one login attempt as the app user, no retry. It succeeds
    // only if the app database already existed, which is what db's healthcheck tests.
    let status = r.exec(WEB, "cat /var/www/boot-query.status");
    let detail = r.exec(WEB, "cat /var/www/boot-query.txt");
    assert_eq!(
        status.trim(),
        "ok",
        "web's boot-time query failed:\n{detail}"
    );
    assert!(detail.contains("web booted against PostgreSQL"), "{detail}");
}

fn password(r: &Range) -> String {
    r.cfg["services"][DB]["environment"]["POSTGRES_PASSWORD"]
        .as_str()
        .expect("POSTGRES_PASSWORD")
        .to_owned()
}

fn environment_stays_off_command_lines(r: &mut Range) {
    let password = password(r);
    // pontoon exec runs in the environment the init exported to the services.
    assert_eq!(r.exec(DB, r#"printf %s "$POSTGRES_PASSWORD""#), password);
    assert_eq!(r.exec(WEB, r#"printf %s "$PGPASSWORD""#), password);
    // Every host user can read every process's command line, as `ps` shows it.
    for vm in [DB, WEB] {
        let argv = fs::read(format!("/proc/{}/cmdline", r.pid(vm))).expect("cmdline");
        assert!(
            !crate::pcap::contains(&argv, password.as_bytes()),
            "{vm}'s QEMU command line holds the password"
        );
    }
    let ps = run(
        Command::new("ps").args(["-eww", "-o", "args"]),
        None,
        std::time::Duration::from_secs(10),
    );
    assert!(!text(&ps.stdout).contains(&password));
    // The file that carried it over the share is gone once the init read it.
    for vm in [DB, WEB] {
        let share = r.run_dir.join(vm).join("share");
        assert!(share.is_dir(), "{vm} has no share at {}", share.display());
        let carrier = share.join(pontoon::booted::GUEST_ENV);
        assert!(
            !carrier.exists(),
            "{} left on the host after boot",
            carrier.display()
        );
    }
}

fn initrd_mtimes(r: &Range) -> Vec<SystemTime> {
    [DB, WEB]
        .iter()
        .map(|vm| {
            let initrd = r.build_dir().join(format!("initrd-{vm}.gz"));
            fs::metadata(&initrd)
                .and_then(|meta| meta.modified())
                .unwrap_or_else(|error| panic!("{}: {error}", initrd.display()))
        })
        .collect()
}

/// db and web both run with `password`, and `old` no longer logs in.
fn assert_runs_on(r: &Range, password: &str, old: &str) {
    assert_eq!(r.exec(DB, r#"printf %s "$POSTGRES_PASSWORD""#), password);
    // web's single boot-time login used the new value.
    assert_eq!(
        r.exec(WEB, "cat /var/www/boot-query.status").trim(),
        "ok",
        "{}",
        r.exec(WEB, "cat /var/www/boot-query.txt")
    );
    assert_eq!(r.exec(WEB, &psql(WEB, "SELECT 1")).trim(), "1");
    let (_, out) = r.rc(
        WEB,
        &format!(r#"PGPASSWORD={old} psql -tAc "SELECT 1""#),
        10,
    );
    assert!(out.contains("password authentication failed"), "{out}");
}

fn changed_environment_applies(r: &mut Range) {
    let built = initrd_mtimes(r);
    let original = password(r);

    // Shell over .env, as compose: a stopped project comes up with the new value.
    let second = token::<12>();
    r.pontoon(&["stop"]);
    let up = r.report_with(&["up"], &[("DB_PASSWORD", &second)], UP_TIMEOUT);
    assert!(up.contains("[db] healthy"), "{up}");
    assert_runs_on(r, &second, &original);

    // Running VMs are not recreated by up for a changed value; it says how to apply it.
    let third = token::<12>();
    let env = [("DB_PASSWORD", third.as_str())];
    let up = r.report_with(&["up"], &env, UP_TIMEOUT);
    assert!(
        up.contains("environment changed since launch for db web"),
        "{up}"
    );
    assert!(up.contains("pontoon restart db web"), "{up}");
    // One at a time: restart does not order by depends_on, and web logs in once, at boot.
    r.pontoon_with(&["restart", DB], &env, UP_TIMEOUT);
    r.wait_healthy(DB);
    r.pontoon_with(&["restart", WEB], &env, UP_TIMEOUT);
    assert_runs_on(r, &third, &second);

    assert_eq!(initrd_mtimes(r), built, "an initrd was rebuilt");
    assert!(
        r.report_with(&["up"], &env, UP_TIMEOUT)
            .contains("up to date")
    );
}
