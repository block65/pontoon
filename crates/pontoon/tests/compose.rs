//! Topology parsing and validation.

// REASON: durations here are small whole or half numbers, exact in an f64.
#![allow(clippy::float_cmp)]

use std::fs;
use std::path::{Path, PathBuf};

use pontoon::compose::Compose;
use pontoon::environ::Environ;
use pontoon::healthcheck::parse_duration;
use pontoon::validate::parse_memory;
use pontoon::yaml::Node;
use serde_json::{Value, json};

fn write(dir: &Path, yml: &str) -> PathBuf {
    let path = dir.join("pontoon.yml");
    fs::write(&path, yml).unwrap();
    path
}

fn load(yml: &str) -> anyhow::Result<Compose> {
    let dir = tempfile::tempdir().unwrap();
    Compose::load(
        &write(dir.path(), yml),
        &Environ::default(),
        &mut Vec::new(),
    )
}

fn error(yml: &str) -> String {
    format!("{:#}", load(yml).expect_err("expected an error"))
}

fn service(compose: &Compose, vm: &str) -> Value {
    compose.services.get(vm).unwrap().to_json()
}

#[test]
fn parse_memory_sizes() {
    assert_eq!(parse_memory("256m"), Some(256));
    assert_eq!(parse_memory("256M"), Some(256));
    assert_eq!(parse_memory("1g"), Some(1024));
    assert_eq!(parse_memory("2G"), Some(2048));
    assert_eq!(parse_memory("512"), Some(512));
    assert_eq!(parse_memory("12x"), None);
    assert_eq!(parse_memory("m"), None);
}

#[test]
fn minimal_topology_parses() {
    let compose = load(
        "networks:\n  perimeter: {subnet: 10.0.0.0/24}\nservices:\n  attacker:\n    layers: [base]\n    \
         networks:\n      perimeter: {ipv4_address: 10.0.0.10}\n",
    )
    .unwrap();
    assert_eq!(compose.service_names().collect::<Vec<_>>(), ["attacker"]);
    assert!(compose.networks.contains("perimeter"));
}

#[test]
fn kernel_path_resolves_against_the_compose_directory() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("vmlinuz"), b"").unwrap();
    let path = write(
        dir.path(),
        "defaults: {kernel: ./vmlinuz}\nservices:\n  vm: {layers: [base]}\n",
    );
    let compose = Compose::load(&path, &Environ::default(), &mut Vec::new()).unwrap();
    let kernel = fs::canonicalize(dir.path().join("vmlinuz")).unwrap();
    assert_eq!(
        compose.defaults.get("kernel").and_then(Node::as_str),
        kernel.to_str()
    );
    assert_eq!(compose.base, dir.path());
}

#[test]
fn link_network_resolves_listener_and_connector() {
    let compose = load(
        "networks:\n  wire: {link: true}\nservices:\n  entry:\n    layers: [base]\n    networks: {wire: {ipv4_address: 10.99.9.1}}\n  \
         exit:\n    layers: [base]\n    networks: {wire: {ipv4_address: 10.99.9.2}}\n",
    )
    .unwrap();
    let link = compose.link("wire").unwrap();
    assert_eq!(
        (link.listener.as_str(), link.connector.as_str()),
        ("entry", "exit")
    );
    assert_eq!(compose.host_networks().count(), 0);
}

#[test]
fn link_network_takes_exactly_two_vms() {
    let one = "networks:\n  wire: {link: true}\nservices:\n  entry:\n    layers: [base]\n    networks: {wire: {}}\n";
    assert_eq!(
        error(one),
        "link network 'wire' must connect exactly 2 services, got 1: ['entry']"
    );
    let three = "networks:\n  wire: {link: true}\nservices:\n  a: {layers: [base], networks: {wire: {}}}\n  b: {layers: [base], networks: {wire: {}}}\n  \
                 c: {layers: [base], networks: {wire: {}}}\n";
    assert!(error(three).contains("got 3: ['a', 'b', 'c']"));
}

fn two_vms(net_b: &str) -> String {
    format!(
        "networks:\n  lan: {{subnet: 10.9.0.0/24}}\n  dmz: {{subnet: 10.9.0.0/24}}\nservices:\n  \
         a: {{layers: [base], networks: {{lan: {{ipv4_address: 10.9.0.5}}}}}}\n  b: {{layers: [base], networks: {{{net_b}: {{ipv4_address: 10.9.0.5}}}}}}\n"
    )
}

#[test]
fn duplicate_address_on_a_network_is_rejected() {
    assert_eq!(
        error(&two_vms("lan")),
        "b: networks.lan.ipv4_address 10.9.0.5 is already a's"
    );
}

#[test]
fn same_address_on_different_networks_is_allowed() {
    load(&two_vms("dmz")).unwrap();
}

#[test]
fn vsock_is_off_unless_a_service_asks() {
    let compose =
        load("services:\n  a: {layers: [base]}\n  b: {layers: [base], vsock: true}\n").unwrap();
    assert_eq!(service(&compose, "a").get("vsock"), None);
    assert_eq!(service(&compose, "b")["vsock"], json!(true));
}

#[test]
fn vsock_must_be_a_boolean() {
    for bad in ["yes", "1", "{cid: 5}"] {
        assert!(
            error(&format!(
                "services:\n  a: {{layers: [base], vsock: {bad}}}\n"
            ))
            .starts_with("a: vsock must be true or false"),
            "{bad}"
        );
    }
}

const BAD_NAMES: [&str; 10] = [
    "../escape",
    ".hidden",
    "a/b",
    "x;touch pwned",
    "$(id)",
    "a b",
    "Upper",
    "-lead",
    "\"web\\n\"",
    "7",
];

#[test]
fn bad_service_name_is_rejected() {
    for bad in BAD_NAMES {
        let message = error(&format!("services:\n  {bad}: {{layers: [base]}}\n"));
        assert!(
            message.starts_with("invalid service name "),
            "{bad}: {message}"
        );
    }
    let too_long = "a".repeat(64);
    for not_a_hostname in ["far_router", "trail-", too_long.as_str()] {
        let message = error(&format!(
            "services:\n  {not_a_hostname}: {{layers: [base]}}\n"
        ));
        assert!(
            message.starts_with("invalid service name "),
            "{not_a_hostname}: {message}"
        );
    }
    assert_eq!(
        error("services:\n  \"it's\": {}\n"),
        "invalid service name \"it's\": it is the VM's hostname, so 1-63 lowercase letters, digits or '-', \
         starting and ending with a letter or digit"
    );
}

#[test]
fn bad_network_name_is_rejected() {
    for bad in BAD_NAMES {
        let yml = format!(
            "networks:\n  {bad}: {{subnet: 10.0.0.0/24}}\nservices:\n  vm:\n    layers: [base]\n    networks: {{{bad}: {{}}}}\n"
        );
        let message = error(&yml);
        assert!(
            message.starts_with("invalid network name "),
            "{bad}: {message}"
        );
    }
}

#[test]
fn bad_network_name_only_attached_is_rejected() {
    assert!(
        error("services:\n  vm:\n    layers: [base]\n    networks: {../x: {capture: true}}\n")
            .contains("invalid network name '../x'")
    );
}

#[test]
fn undeclared_network_is_rejected() {
    assert_eq!(
        error(
            "networks: {lan: {}}\nservices:\n  vm:\n    layers: [base]\n    networks: {lan: {}, wan: {}}\n"
        ),
        "vm: networks.wan is not declared under the top-level networks"
    );
}

#[test]
fn service_named_like_a_runtime_dir_entry_is_rejected() {
    assert!(error("services:\n  compose: {}\n").contains("service name 'compose' is reserved"));
    assert!(error("services:\n  volumes: {}\n").contains("service name 'volumes' is reserved"));
}

#[test]
fn removed_keys_are_rejected() {
    assert!(
        error("defaults: {initrd: ./x.gz}\nservices: {vm: {}}\n")
            .starts_with("defaults.initrd is no longer supported")
    );
    assert!(
        error("defaults: {mcp: {hide_tools: [vm_exec]}}\nservices: {vm: {}}\n")
            .starts_with("defaults.mcp is no longer supported")
    );
    assert!(
        error("services: {vm: {kernel: ./k}}\n").starts_with("vm: kernel is no longer supported")
    );
    assert!(
        error("services: {vm: {initrd: ./i}}\n").starts_with("vm: initrd is no longer supported")
    );
}

#[test]
fn unknown_keys_are_rejected_where_they_are() {
    let svc = "vm:\n    layers: [base]\n";
    for (yml, want) in [
        (
            format!("version: \"1\"\nservices:\n  {svc}"),
            "version is not supported",
        ),
        (
            format!("configs: {{}}\nservices:\n  {svc}"),
            "unknown key 'configs'; the top level takes",
        ),
        (
            format!("defaults: {{kernal: ./k}}\nservices:\n  {svc}"),
            "defaults: unknown key 'kernal'",
        ),
        (
            format!("build: {{envs: {{}}}}\nservices:\n  {svc}"),
            "build: unknown key 'envs'",
        ),
        (
            format!("vsock: {{cid: 9}}\nservices:\n  {svc}"),
            "vsock: unknown key 'cid'",
        ),
        (
            "networks:\n  lan: {driver: bridge}\nservices:\n  vm: {layers: [base], networks: {lan: }}\n"
                .to_owned(),
            "networks.lan: unknown key 'driver'",
        ),
        (
            format!("services:\n  {svc}    mcp: {{hide_tools: []}}\n"),
            "vm: unknown key 'mcp'; a service takes",
        ),
        (
            "networks:\n  lan: {}\nservices:\n  vm: {layers: [base], networks: {lan: {mac: x}}}\n"
                .to_owned(),
            "vm: networks.lan: unknown key 'mac'",
        ),
        (
            format!("services:\n  {svc}    healthcheck: {{test: [CMD, 'true'], disable: true}}\n"),
            "vm: healthcheck: unknown key 'disable'",
        ),
        (
            format!("services:\n  db: {{layers: [base]}}\n  {svc}    depends_on: {{db: {{required: true}}}}\n"),
            "vm: depends_on.db: unknown key 'required'",
        ),
    ] {
        let got = error(&yml);
        assert!(got.starts_with(want), "{yml}\n{got}");
    }
}

#[test]
fn removed_and_refused_keys_keep_their_own_messages() {
    assert!(
        error("services: {vm: {layers: [base], networks: {lan: {masquerade: true}}}}\nnetworks: {lan: }\n")
            .starts_with("vm: networks.lan.masquerade is not supported")
    );
}

#[test]
fn extension_fields_and_user_keyed_mappings_are_accepted() {
    load(
        "x-vm: &vm {layers: [base]}\nbuild: {env: {ANY_NAME: 1}}\nservices:\n  vm:\n    <<: *vm\n    \
         environment: {ANY_NAME: 1}\n    kernel_args: {any.arg: 1}\n",
    )
    .unwrap();
}

#[test]
fn network_flags_must_be_booleans() {
    for flag in ["internal", "link", "egress", "host"] {
        for bad in ["'false'", "yes", "0", "{}"] {
            let got = error(&format!(
                "networks:\n  lan: {{{flag}: {bad}}}\nservices:\n  vm: {{layers: [base]}}\n"
            ));
            assert!(
                got.starts_with(&format!("networks.lan.{flag} must be true or false")),
                "{flag}: {bad}\n{got}"
            );
        }
    }
}

#[test]
fn parse_duration_forms() {
    let seconds = |text: &str| parse_duration(&Node::string(text)).unwrap();
    assert_eq!(seconds("5s"), 5.0);
    assert_eq!(seconds("30s"), 30.0);
    assert_eq!(seconds("2m"), 120.0);
    assert_eq!(seconds("1m30s"), 90.0);
    assert_eq!(seconds("1.5"), 1.5);
    assert_eq!(parse_duration(&Node::int(10)).unwrap(), 10.0);
    assert_eq!(parse_duration(&Node::number(1.5)), Some(1.5));
    for bad in ["1h", "", "m", "s", "1m30", "-5", "inf", "nan"] {
        assert!(parse_duration(&Node::string(bad)).is_none(), "{bad}");
    }
}

#[test]
fn depends_on_short_form_becomes_long_form() {
    let compose =
        load("services:\n  db: {layers: [base]}\n  web: {layers: [base], depends_on: [db]}\n")
            .unwrap();
    assert_eq!(
        service(&compose, "web")["depends_on"],
        json!({"db": {"condition": "service_started"}})
    );
}

#[test]
fn depends_on_long_form() {
    let compose =
        load("services:\n  db: {layers: [base], healthcheck: {test: pg_isready}}\n  web: {layers: [base], depends_on: {db: {condition: service_healthy}}}\n")
            .unwrap();
    assert_eq!(
        service(&compose, "web")["depends_on"]["db"]["condition"],
        json!("service_healthy")
    );
}

#[test]
fn depends_on_is_checked() {
    assert_eq!(
        error("services:\n  web: {layers: [base], depends_on: [nonexistent]}\n"),
        "web: depends_on references unknown service 'nonexistent'"
    );
    assert_eq!(
        error(
            "services:\n  db: {layers: [base]}\n  web: {layers: [base], depends_on: {db: {condition: service_healthy}}}\n"
        ),
        "web: depends_on 'db' with condition 'service_healthy' but 'db' has no healthcheck"
    );
    assert_eq!(
        error(
            "services:\n  db: {layers: [base]}\n  web: {layers: [base], depends_on: {db: {condition: service_completed_successfully}}}\n"
        ),
        "web: condition 'service_completed_successfully' not supported (VMs are long-running)"
    );
    assert_eq!(
        error(
            "services:\n  db: {layers: [base]}\n  web: {layers: [base], depends_on: {db: {condition: service_ready}}}\n"
        ),
        "web: depends_on 'db' has unknown condition 'service_ready': use service_started or service_healthy"
    );
}

#[test]
fn masquerade_rejected_with_what_to_do_instead() {
    let message = error(
        "networks: {lan: {}, wan: {}}\nservices:\n  router:\n    layers: [base]\n    networks: {lan: {ipv4_address: 10.0.1.1}, \
         wan: {ipv4_address: 10.0.2.1, masquerade: true}}\n",
    );
    assert!(message.contains("router: networks.wan.masquerade is not supported"));
    assert!(message.contains("net.ipv4.ip_forward") && message.contains("MASQUERADE"));
    assert!(message.contains("kernel_args") && message.contains("init.sh"));
}

#[test]
fn circular_dependency_is_named() {
    assert_eq!(
        error(
            "services:\n  a: {layers: [base], depends_on: [b]}\n  b: {layers: [base], depends_on: [c]}\n  c: {layers: [base], depends_on: [a]}\n"
        ),
        "circular dependency: a -> b -> c -> a"
    );
}

#[test]
fn launch_order_tiers() {
    let order = |yml: &str| load(yml).unwrap().launch_order;
    assert_eq!(
        order("services:\n  a: {layers: [base]}\n  b: {layers: [base]}\n"),
        [vec!["a", "b"]]
    );
    assert_eq!(
        order(
            "services:\n  db: {layers: [base]}\n  cache: {layers: [base]}\n  web: {layers: [base], depends_on: [db, cache]}\n"
        ),
        [vec!["db", "cache"], vec!["web"]]
    );
    assert_eq!(
        order(
            "services:\n  c: {layers: [base], depends_on: [b]}\n  b: {layers: [base], depends_on: [a]}\n  a: {layers: [base]}\n"
        ),
        [vec!["a"], vec!["b"], vec!["c"]]
    );
}

#[test]
fn healthcheck_defaults() {
    let compose =
        load("services:\n  db: {layers: [base], healthcheck: {test: pg_isready}}\n").unwrap();
    assert_eq!(
        service(&compose, "db")["healthcheck"],
        json!({"test": "pg_isready", "interval": 10, "timeout": 5, "retries": 3, "start_period": 0})
    );
}

#[test]
fn healthcheck_custom_values() {
    let compose = load(
        "services:\n  db:\n    layers: [base]\n    healthcheck: {test: pg_isready, interval: 15s, timeout: 3s, retries: 5, start_period: 30s}\n",
    )
    .unwrap();
    assert_eq!(
        service(&compose, "db")["healthcheck"],
        json!({"test": "pg_isready", "interval": 15, "timeout": 3, "retries": 5, "start_period": 30})
    );
}

#[test]
fn healthcheck_cmd_list_form() {
    let compose = load(
        "services:\n  db: {layers: [base], healthcheck: {test: [CMD, pg_isready, -U, postgres]}}\n",
    )
    .unwrap();
    assert_eq!(
        service(&compose, "db")["healthcheck"]["test"],
        json!("pg_isready -U postgres")
    );
}

#[test]
fn healthcheck_test_forms_follow_compose() {
    let test = |form: &str| {
        let compose = load(&format!(
            "services:\n  db: {{layers: [base], healthcheck: {{test: {form}}}}}\n"
        ))
        .unwrap();
        service(&compose, "db")["healthcheck"]["test"].clone()
    };
    // CMD runs an argv: each word stays one word through the guest's shell.
    assert_eq!(
        test(r#"[CMD, sh, -c, "pg_isready -q && echo $$HOME's"]"#),
        json!(r#"sh -c 'pg_isready -q && echo $HOME'"'"'s'"#)
    );
    // CMD-SHELL and a plain string run through the shell as written.
    assert_eq!(
        test(r#"[CMD-SHELL, "pg_isready | grep -q ok"]"#),
        json!("pg_isready | grep -q ok")
    );
    assert_eq!(
        test(r#""pg_isready | grep -q ok""#),
        json!("pg_isready | grep -q ok")
    );
}

#[test]
fn healthcheck_none_disables_it() {
    let compose = load("services:\n  db: {layers: [base], healthcheck: {test: [NONE]}}\n").unwrap();
    assert_eq!(service(&compose, "db").get("healthcheck"), None);
}

#[test]
fn healthcheck_list_must_say_how_it_runs() {
    for bad in [
        "[pg_isready, -q]",
        "[CMD]",
        "[CMD-SHELL, a, b]",
        "[NONE, x]",
        "[]",
    ] {
        let error = error(&format!(
            "services:\n  db: {{layers: [base], healthcheck: {{test: {bad}}}}}\n"
        ));
        assert!(
            error.starts_with("db: healthcheck test must be a shell command, [\"CMD\""),
            "{bad}: {error}"
        );
    }
}

#[test]
fn healthcheck_durations_are_whole_seconds_however_written() {
    let compose = load(
        "services:\n  db: {layers: [base], healthcheck: {test: pg_isready, interval: 5, timeout: 5s, start_period: \"5\"}}\n",
    )
    .unwrap();
    let hc = &service(&compose, "db")["healthcheck"];
    for key in ["interval", "timeout", "start_period"] {
        assert_eq!(hc[key], json!(5), "{key}");
    }
    let compose =
        load("services:\n  db: {layers: [base], healthcheck: {test: pg_isready, interval: 1.5}}\n")
            .unwrap();
    assert_eq!(
        service(&compose, "db")["healthcheck"]["interval"],
        json!(1.5)
    );
}

#[test]
fn bad_healthcheck_duration_names_the_vm_and_field() {
    assert_eq!(
        error("services:\n  vm: {layers: [base], healthcheck: {test: \"true\", timeout: 1h}}\n"),
        "vm: healthcheck timeout '1h' is not a duration like 30s, 2m or 1m30s"
    );
    assert_eq!(
        error("services:\n  vm: {layers: [base], healthcheck: {test: \"true\", interval: true}}\n"),
        "vm: healthcheck interval True is not a duration like 30s, 2m or 1m30s"
    );
}

#[test]
fn healthcheck_requires_test() {
    assert_eq!(
        error("services:\n  vm: {layers: [base], healthcheck: {interval: 1s}}\n"),
        "vm: healthcheck requires 'test'"
    );
}

#[test]
fn yaml_1_2_scalars_keep_their_text_where_pontoon_reads_text() {
    let compose = load("defaults: {alpine: 3.20}\nservices:\n  vm: {layers: [base], memory: 512, kernel_args: {flag: yes, num: 3.10}}\n").unwrap();
    assert_eq!(
        compose.defaults.get("alpine").and_then(Node::as_str),
        Some("3.20")
    );
    assert_eq!(
        service(&compose, "vm"),
        json!({"layers": ["base"], "memory": "512", "kernel_args": {"flag": "yes", "num": "3.10"}})
    );
}

#[test]
fn quickstart_example_parses() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/quickstart/pontoon.yml");
    let compose = Compose::load(&path, &Environ::default(), &mut Vec::new()).unwrap();
    assert_eq!(
        compose.service_names().collect::<Vec<_>>(),
        ["router", "web"]
    );
    let router = service(&compose, "router");
    assert_eq!(
        router["networks"]["lan"]["ipv4_address"],
        json!("10.10.0.1")
    );
    assert_eq!(router["environment"], json!({"WAN_IFACE": "eth1"}));
    assert_eq!(router["kernel_args"]["svc.pre"], json!("router"));
    let web = service(&compose, "web");
    assert_eq!(web["networks"]["lan"]["gateway"], json!("10.10.0.1"));
    assert!(web["depends_on"].get("router").is_some());
    assert_eq!(
        web["healthcheck"]["test"],
        json!("wget -qO- http://127.0.0.1/")
    );
    assert_eq!(compose.launch_order, [vec!["router"], vec!["web"]]);
}

#[test]
fn a_service_without_layers_is_rejected() {
    assert_eq!(
        error("services:\n  vm: {}\n"),
        "vm: no layers; a VM boots the initrd `pontoon build` makes from them, \
         so list at least one, as `layers: [base]`"
    );
    for (bad, shown) in [("[]", "[]"), ("base", "'base'"), ("~", "None")] {
        assert_eq!(
            error(&format!("services:\n  vm: {{layers: {bad}}}\n")),
            format!("vm: layers must be a non-empty list of layer names, got {shown}")
        );
    }
    for bad in ["../up", ".", "a/b", "''", "7"] {
        assert!(
            error(&format!("services:\n  vm: {{layers: [base, {bad}]}}\n"))
                .ends_with("is not a layer directory name"),
            "{bad}"
        );
    }
}

#[test]
fn kernel_args_values_must_be_scalars() {
    for (bad, shown) in [("[a, b]", "['a', 'b']"), ("{k: v}", "{'k': 'v'}")] {
        assert_eq!(
            error(&format!(
                "services:\n  vm: {{layers: [base], kernel_args: {{svc.start: web, x: {bad}}}}}\n"
            )),
            format!("vm: kernel_args.x must be a string, number or boolean, got {shown}")
        );
    }
    let compose =
        load("services:\n  vm: {layers: [base], kernel_args: {flag: ~, n: 1}}\n").unwrap();
    assert_eq!(
        service(&compose, "vm")["kernel_args"],
        json!({"flag": "", "n": "1"})
    );
}

#[test]
fn started_services_must_be_layers_of_the_vm() {
    assert_eq!(
        error(
            "services:\n  vm: {layers: [base, web], kernel_args: {svc.pre: router, svc.start: web}}\n"
        ),
        "vm: kernel_args.svc.pre names 'router', which is not one of its layers; the stdlib init runs \
         /svc/router/start.sh, built from that layer's start:, so add router to layers"
    );
    assert!(
        error("services:\n  vm: {layers: [base, web], kernel_args: {svc.start: 'web,db'}}\n")
            .starts_with("vm: kernel_args.svc.start names 'db'")
    );
    load("services:\n  vm: {layers: [base, router, web], kernel_args: {svc.pre: router, svc.start: 'web,router'}}\n")
        .unwrap();
}

#[test]
fn a_project_init_reads_started_services_its_own_way() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("init.sh"), "#!/bin/sh\n").unwrap();
    let path = write(
        dir.path(),
        "services:\n  vm: {layers: [base], kernel_args: {svc.start: web}}\n",
    );
    Compose::load(&path, &Environ::default(), &mut Vec::new()).unwrap();
}

#[test]
fn build_directory_controls_images_and_default_kernel() -> anyhow::Result<()> {
    let compose = load("build:\n  directory: artifacts\nservices:\n  vm:\n    layers: [base]\n")?;
    assert_eq!(
        pontoon::initrd::build_dir(&compose),
        compose.base.join("artifacts")
    );
    assert_eq!(
        pontoon::initrd::initrd_path(&compose, "vm"),
        compose.base.join("artifacts/initrd-vm.gz")
    );
    assert!(
        error("build:\n  directory: 42\nservices:\n  vm:\n    layers: [base]\n")
            .contains("build.directory")
    );
    Ok(())
}

#[test]
fn shares_are_refused_for_mounts() {
    let out = error("services:\n  vm:\n    layers: [base]\n    shares: {data: /tmp}\n");
    assert!(
        out.contains("shares is no longer supported") && out.contains("mounts"),
        "{out}"
    );
}

#[test]
fn mounts_validate_read_only_and_reject_unknown_options() -> anyhow::Result<()> {
    let source = tempfile::tempdir()?;
    let config = |options: &str| {
        format!(
            "services:\n  vm:\n    layers: [base]\n    mounts:\n      - {{source: '{}', target: /data, {options}}}\n",
            source.path().display()
        )
    };
    load(&config("read_only: true"))?;
    load(&config("read_only: false"))?;
    assert!(error(&config("read_only: 'true'")).contains("read_only is required"));
    assert!(error(&config("read_only: true, readonly: true")).contains("unknown key"));
    Ok(())
}

#[test]
fn read_only_mount_is_enforced_in_qemu_arguments() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let compose = load(&format!(
        "services:\n  vm:\n    layers: [base]\n    mounts:\n      - {{source: '{0}', target: /data, read_only: true}}\n      - {{source: '{0}', target: /output, read_only: false}}\n",
        directory.path().display()
    ))?;
    let mut environment = Environ::default();
    environment.set("XDG_RUNTIME_DIR", directory.path().to_string_lossy());
    environment.set("XDG_STATE_HOME", directory.path().to_string_lossy());
    let project = pontoon::project::Project::new(compose, Some("readonly-test"), &environment)?;
    let arguments = pontoon::qemu::argv(&project, "vm", &|_| None)?;
    assert!(
        arguments
            .iter()
            .any(|value| value.starts_with("local,id=mount0,") && value.ends_with("readonly=on"))
    );
    assert!(
        arguments
            .iter()
            .any(|value| value.starts_with("local,id=mount1,") && value.ends_with("readonly=off"))
    );
    Ok(())
}

#[test]
fn a_volume_mount_is_a_directory_in_the_state_directory_seeded_while_writable() -> anyhow::Result<()>
{
    let directory = tempfile::tempdir()?;
    let data = tempfile::tempdir()?;
    let compose = load(&format!(
        "volumes:\n  home: {{}}\n  cache:\nservices:\n  vm:\n    layers: [base]\n    mounts:\n      \
         - {{source: {{volume: home}}, target: /home/pontoon, read_only: false}}\n      \
         - {{source: '{}', target: /data, read_only: false}}\n      \
         - {{source: {{volume: cache}}, read_only: true}}\n",
        data.path().display()
    ))?;
    assert_eq!(
        compose.volumes.iter().collect::<Vec<_>>(),
        ["cache", "home"]
    );
    let mut environment = Environ::default();
    environment.set("XDG_RUNTIME_DIR", directory.path().to_string_lossy());
    environment.set("XDG_STATE_HOME", directory.path().to_string_lossy());
    let project = pontoon::project::Project::new(compose, Some("vols"), &environment)?;
    let volumes = directory.path().join("pontoon/vols/volumes");
    assert_eq!(
        project.compose.volume_dirs("vm").collect::<Vec<_>>(),
        [
            volumes.join("home").to_str().unwrap(),
            volumes.join("cache").to_str().unwrap()
        ]
    );
    let mounts = &service(&project.compose, "vm")["mounts"];
    assert_eq!(mounts[0]["volume"], "home");
    assert_eq!(mounts[2]["target"], "/vols/cache");
    let cmdline = pontoon::qemu::kernel_cmdline(&project, "vm").unwrap();
    assert!(
        cmdline.contains(" mount.9p=m0:/home/pontoon:rw,m1:/data:rw,m2:/vols/cache:ro "),
        "{cmdline}"
    );
    // Only the writable volume: never a path, nor a read-only volume.
    assert!(cmdline.ends_with(" mount.seed=m0"), "{cmdline}");
    Ok(())
}

#[test]
fn a_volume_must_be_declared_and_named_validly() {
    let mount = "services:\n  vm:\n    layers: [base]\n    mounts:\n      - {source: {volume: home}, read_only: false}\n";
    assert!(
        error(mount)
            .contains("volume 'home' is not declared; declare it under the top-level volumes")
    );
    assert!(
        error(&format!("volumes: {{other: {{}}}}\n{mount}"))
            .contains("volume 'home' is not declared; the project declares other")
    );
    assert!(
        error("volumes: {Home: {}}\nservices:\n  vm: {layers: [base]}\n")
            .contains("invalid volume name")
    );
    assert!(
        error("volumes: {home: {driver: local}}\nservices:\n  vm: {layers: [base]}\n")
            .contains("volumes.home must be {}")
    );
    assert!(
        error("services:\n  vm:\n    layers: [base]\n    kernel_args: {mount.seed: m0}\n")
            .contains("kernel_args.mount.seed is pontoon's own")
    );
}

#[test]
fn boot_windows_are_commands_or_named_commands() {
    let compose = load(
        "services:\n  vm:\n    layers: [base]\n    boot:\n      - claude\n      - {name: server, run: cargo leptos watch}\n",
    )
    .unwrap();
    let svc = compose.services.get("vm").unwrap().as_map().unwrap();
    let windows: Vec<(String, String)> = pontoon::boot::windows(svc)
        .into_iter()
        .map(|window| (window.name, window.run))
        .collect();
    assert_eq!(
        windows,
        [
            ("claude".to_owned(), "claude".to_owned()),
            ("server".to_owned(), "cargo leptos watch".to_owned()),
        ]
    );
}

#[test]
fn malformed_boot_windows_are_rejected() {
    for (yml, message) in [
        ("boot: claude", "vm: boot must be a list of commands"),
        ("boot: ['']", "vm: each boot entry must be a command"),
        ("boot: [{name: x}]", "vm: each boot entry must be a command"),
        (
            "boot: [{name: 'a b', run: x}]",
            "vm: boot window name must be",
        ),
        ("boot: [{run: x}]", "vm: boot window name must be"),
        ("boot: [{name: x, run: y, user: root}]", "unknown"),
    ] {
        let error = error(&format!(
            "services:\n  vm:\n    layers: [base]\n    {yml}\n"
        ));
        assert!(error.contains(message), "{yml}: {error}");
    }
}
