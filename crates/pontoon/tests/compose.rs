//! Topology parsing and validation.

// REASON: durations here are small whole or half numbers, exact in an f64.
#![allow(clippy::float_cmp)]

use std::fs;
use std::path::{Path, PathBuf};

use pontoon::compose::Compose;
use pontoon::environ::Environ;
use pontoon::healthcheck::parse_duration;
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

/// The error placing a project that loads: what only its state directory decides.
fn placed_error(yml: &str) -> String {
    let directory = tempfile::tempdir().unwrap();
    let mut environment = Environ::default();
    environment.set("XDG_RUNTIME_DIR", directory.path().to_string_lossy());
    environment.set("XDG_STATE_HOME", directory.path().to_string_lossy());
    let compose = load(yml).unwrap();
    format!(
        "{:#}",
        pontoon::project::Project::new(compose, Some("p"), &environment)
            .expect_err("expected an error")
    )
}

fn service(compose: &Compose, vm: &str) -> Value {
    compose.services.get(vm).unwrap().to_json()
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
fn a_healthcheck_that_could_never_be_tried_is_refused() {
    for retries in ["0", "-1"] {
        assert_eq!(
            error(&format!(
                "services:\n  vm: {{layers: [base], healthcheck: {{test: \"true\", retries: {retries}}}}}\n"
            )),
            format!("vm: healthcheck retries must be at least 1, got {retries}")
        );
    }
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
    for bad in ["'a b'", "\"tab\\there\"", "' base'"] {
        assert!(
            error(&format!("services:\n  vm: {{layers: [base, {bad}]}}\n"))
                .ends_with("holds whitespace, which a layer directory name may not"),
            "{bad}"
        );
    }
    assert_eq!(
        error("services:\n  vm: {layers: [base, ssh, base]}\n"),
        "vm: layer base is listed twice; a VM takes each of its layers once"
    );
}

#[test]
fn memory_is_more_than_nothing() {
    for (memory, shown) in [("0", "0"), ("0m", "'0m'"), ("0g", "'0g'")] {
        assert_eq!(
            error(&format!(
                "services:\n  vm: {{layers: [base], memory: {memory}}}\n"
            )),
            format!("vm: memory {shown} is not a size like 256m or 1g"),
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
fn a_kernel_args_key_reaches_the_guest_as_config_shows_it() {
    let directory = tempfile::tempdir().unwrap();
    let mut environment = Environ::default();
    environment.set("XDG_RUNTIME_DIR", directory.path().to_string_lossy());
    environment.set("XDG_STATE_HOME", directory.path().to_string_lossy());
    let compose =
        load("services:\n  vm: {layers: [base], kernel_args: {true: 1, null: x, 7: y}}\n").unwrap();
    assert_eq!(
        service(&compose, "vm")["kernel_args"],
        json!({"true": "1", "null": "x", "7": "y"})
    );
    let project = pontoon::project::Project::new(compose, Some("p"), &environment).unwrap();
    let cmdline = pontoon::qemu::kernel_cmdline(&project, "vm")
        .unwrap()
        .unwrap();
    assert!(cmdline.ends_with(" true=1 null=x 7=y"), "{cmdline}");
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
fn build_is_a_mapping_and_its_env_a_mapping_of_values() {
    let svc = "services:\n  vm: {layers: [base]}\n";
    for (build, want) in [
        (
            "[1]",
            "build must be a mapping of env and directory, got [1]",
        ),
        (
            "vm/out",
            "build must be a mapping of env and directory, got 'vm/out'",
        ),
        (
            "{env: [A=b]}",
            "build.env must be a mapping of names to values, got ['A=b']",
        ),
        (
            "{env: {A: [b]}}",
            "build.env.A must be a string, number or boolean, got ['b']",
        ),
    ] {
        let message = error(&format!("build: {build}\n{svc}"));
        assert_eq!(message, want, "{build}");
    }
    for build in ["", "{}", "{env: }", "{env: {A: b, N: 1}}"] {
        if let Err(error) = load(&format!("build: {build}\n{svc}")) {
            panic!("{build}: {error:#}");
        }
    }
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
fn an_empty_kernel_is_the_shared_one() {
    let named = load("services:\n  vm: {layers: [base]}\n").unwrap();
    let empty = load("defaults: {kernel: ''}\nservices:\n  vm: {layers: [base]}\n").unwrap();
    assert_eq!(empty.defaults.to_json(), named.defaults.to_json());
    assert_eq!(empty.kernel_written, None);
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
        compose.volumes.keys().collect::<Vec<_>>(),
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
    let cmdline = pontoon::qemu::kernel_cmdline(&project, "vm")
        .unwrap()
        .unwrap();
    assert!(
        cmdline.contains(" mount.9p=m0:/home/pontoon:rw,m1:/data:rw,m2:/vols/cache:ro "),
        "{cmdline}"
    );
    // Only the writable volume: never a path, nor a read-only volume.
    assert!(cmdline.ends_with(" mount.seed=m0"), "{cmdline}");
    Ok(())
}

#[test]
fn a_disk_volume_is_an_image_in_the_state_directory_attached_by_serial() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let compose = load(
        "volumes:\n  home: {}\n  ci: {disk: 2g}\nservices:\n  vm:\n    layers: [base]\n    mounts:\n      \
         - {source: {volume: home}, target: /home/pontoon, read_only: false}\n      \
         - {source: {volume: ci}, target: /var/lib/ci, read_only: false}\n",
    )?;
    let mut environment = Environ::default();
    environment.set("XDG_RUNTIME_DIR", directory.path().to_string_lossy());
    environment.set("XDG_STATE_HOME", directory.path().to_string_lossy());
    let project = pontoon::project::Project::new(compose, Some("vols"), &environment)?;
    let volumes = directory.path().join("pontoon/vols/volumes");
    let image = volumes.join("ci.img");
    assert_eq!(
        project.compose.volume_dirs("vm").collect::<Vec<_>>(),
        [volumes.join("home").to_str().unwrap()]
    );
    assert_eq!(
        project.compose.volume_disks("vm").collect::<Vec<_>>(),
        [("ci", image.to_str().unwrap(), 2 << 30)]
    );
    let cmdline = pontoon::qemu::kernel_cmdline(&project, "vm")
        .unwrap()
        .unwrap();
    assert!(
        cmdline.contains(" mount.9p=m0:/home/pontoon:rw "),
        "{cmdline}"
    );
    // Both seeded while empty: the disk by its tag, which its serial carries.
    assert!(
        cmdline.contains(" mount.seed=m0,m1 mount.disk=m1:/var/lib/ci"),
        "{cmdline}"
    );
    let argv = pontoon::qemu::argv(&project, "vm", "3", &|_| None);
    let argv = argv.map_or_else(|error| format!("{error}"), |argv| argv.join(" "));
    // The home directory does not exist yet, so argv may refuse it; the
    // disk's drive is checked where the argv is built.
    if !argv.contains("is not an existing directory") {
        assert!(
            argv.contains(&format!(
                "file={},format=raw,if=none,id=vol1,cache=writeback,discard=unmap",
                image.display()
            )),
            "{argv}"
        );
        assert!(
            argv.contains("virtio-blk-pci,drive=vol1,serial=pontoon-m1"),
            "{argv}"
        );
        assert!(!argv.contains("mount_tag=m1"), "{argv}");
    }
    Ok(())
}

#[test]
fn a_disk_volume_is_mounted_read_write_and_overlaps_nothing() {
    let base = "volumes:\n  ci: {disk: 1g}\nservices:\n  vm:\n    layers: [base]\n    mounts:\n";
    let disk = "      - {source: {volume: ci}, target: /var/lib/ci, read_only: false}\n";
    let share = "      - {source: /tmp, target: /var/lib/ci/sub, read_only: false}\n";
    let message = placed_error(&format!("{base}{disk}{share}"));
    assert!(
        message.contains("overlaps the target /var/lib/ci"),
        "{message}"
    );
    assert!(
        error(&format!(
            "{base}      - {{source: {{volume: ci}}, target: /a, read_only: true}}\n"
        ))
        .contains("volume ci is a disk")
    );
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
            .contains("volumes.home: unknown key 'driver'; a volume takes disk")
    );
    assert!(
        error("services:\n  vm:\n    layers: [base]\n    kernel_args: {mount.seed: m0}\n")
            .contains("kernel_args.mount.seed is pontoon's own")
    );
    for key in ["reboot", "initramfs_options", "rootfstype", "net.dns"] {
        assert!(
            error(&format!(
                "services:\n  vm:\n    layers: [base]\n    kernel_args: {{{key}: x}}\n"
            ))
            .contains(&format!("kernel_args.{key} is pontoon's own"))
        );
    }
}

#[test]
fn a_scratch_disk_hides_no_mount_wherever_the_mount_gets_its_target() {
    let yml = |mount: &str, target: &str| {
        format!(
            "services:\n  vm:\n    layers: [base]\n    mounts: [{{source: /tmp/data, {mount}}}]\n    \
             scratch: {{size: 1g, target: {target}}}\n"
        )
    };
    for (mount, target, want) in [
        (
            "target: /data, read_only: true",
            "/data/x",
            "vm: scratch.target /data/x is inside the read-only mount at /data",
        ),
        (
            "target: /data, read_only: false",
            "/data",
            "vm: scratch.target /data would cover the mount at /data",
        ),
        // The mount's default target, /<project>/data.
        (
            "read_only: false",
            "/p",
            "vm: scratch.target /p would cover the mount at /p/data",
        ),
        (
            "read_only: true",
            "/p/data/x",
            "vm: scratch.target /p/data/x is inside the read-only mount at /p/data",
        ),
    ] {
        let message = placed_error(&yml(mount, target));
        assert!(message.contains(want), "{mount} {target}: {message}");
    }
}

#[test]
fn addresses_gateways_and_subnets_are_ipv4() {
    let yml = |subnet: &str, attachment: &str| {
        format!(
            "networks:\n  a: {{subnet: {subnet}}}\n  b: {{subnet: {subnet}}}\n\
             services:\n  vm:\n    layers: [base]\n    networks:\n      a: {{{attachment}}}\n  \
             peer:\n    layers: [base]\n    networks: {{a: {{ipv4_address: 10.1.0.9}}, b: {{ipv4_address: 10.1.0.2}}}}\n"
        )
    };
    for (subnet, attachment, want) in [
        (
            "10.1.0.0/24",
            "ipv4_address: '10.1.0.2 init=/bin/sh'",
            "vm: networks.a.ipv4_address '10.1.0.2 init=/bin/sh' is not an IPv4 address",
        ),
        (
            "10.1.0.0/24",
            "ipv4_address: 10.1.0.2/24",
            "vm: networks.a.ipv4_address '10.1.0.2/24' is not an IPv4 address",
        ),
        (
            "10.1.0.0/24",
            "ipv4_address: 10.1.0.2, gateway: '10.1.0.1 quiet'",
            "vm: networks.a.gateway '10.1.0.1 quiet' is not an IPv4 address",
        ),
        (
            "banana",
            "ipv4_address: 10.1.0.2",
            "networks.a: subnet banana is not an IPv4 ADDRESS/PREFIX",
        ),
        (
            "10.1.0.0/24",
            "ipv4_address: 10.2.0.2",
            "vm: networks.a.ipv4_address 10.2.0.2 is outside the network's subnet 10.1.0.0/24",
        ),
        (
            "10.1.0.0/24, egress: true",
            "ipv4_address: 10.1.0.254",
            "vm: networks.a.ipv4_address 10.1.0.254 is the address of the network's own gateway",
        ),
        (
            "10.1.0.0/24",
            "ipv4_address: 10.1.0.9",
            "peer: networks.a.ipv4_address 10.1.0.9 is already vm's",
        ),
    ] {
        let message = error(&yml(subnet, attachment));
        assert!(message.contains(want), "{subnet} {attachment}: {message}");
    }
    // Empty and null are unset, an address without a subnet is taken as
    // written, and isolated networks may share a subnet.
    for (subnet, attachment) in [
        ("10.1.0.0/24", "ipv4_address: 10.1.0.2, gateway: 10.1.0.1"),
        ("10.1.0.0/24", "ipv4_address: '', gateway: ''"),
        ("10.1.0.0/24", "ipv4_address: , gateway: "),
        ("''", "ipv4_address: 10.2.0.2"),
        ("", "ipv4_address: 10.2.0.2"),
        ("10.1.0.0/24", "ipv4_address: 10.1.0.254"),
    ] {
        if let Err(error) = load(&yml(subnet, attachment)) {
            panic!("{subnet} {attachment}: {error:#}");
        }
    }
}

#[test]
fn an_unset_gateway_on_a_later_network_keeps_the_default_route() {
    let directory = tempfile::tempdir().unwrap();
    let mut environment = Environ::default();
    environment.set("XDG_RUNTIME_DIR", directory.path().to_string_lossy());
    environment.set("XDG_STATE_HOME", directory.path().to_string_lossy());
    let compose = load(
        "networks:\n  a: {subnet: 10.1.0.0/24}\n  b: {subnet: 10.2.0.0/24}\n\
         services:\n  vm:\n    layers: [base]\n    networks:\n      \
         a: {ipv4_address: 10.1.0.2, gateway: 10.1.0.1}\n      \
         b: {ipv4_address: 10.2.0.2, gateway: ''}\n",
    )
    .unwrap();
    let project = pontoon::project::Project::new(compose, Some("p"), &environment).unwrap();
    let cmdline = pontoon::qemu::kernel_cmdline(&project, "vm")
        .unwrap()
        .unwrap();
    assert!(
        cmdline.split(' ').any(|arg| arg == "net.gw=10.1.0.1"),
        "{cmdline}"
    );
}

#[test]
fn a_capture_s_snaplen_fits_a_pcap_header() {
    let yml = |snaplen: u64| {
        format!(
            "networks: {{lan: }}\nservices:\n  vm:\n    layers: [base]\n    \
             networks: {{lan: {{capture: {{snaplen: {snaplen}}}}}}}\n"
        )
    };
    let most = u64::from(u32::MAX);
    load(&yml(most)).unwrap();
    assert_eq!(
        error(&yml(most + 1)),
        "vm: networks.lan.capture.snaplen must be a number of bytes from 1 to 4294967295, got 4294967296"
    );
}

#[test]
fn a_vm_takes_one_gateway() {
    let yml = "networks:\n  a: {subnet: 10.1.0.0/24}\n  b: {subnet: 10.2.0.0/24}\n\
               services:\n  vm:\n    layers: [base]\n    networks:\n      \
               a: {ipv4_address: 10.1.0.2, gateway: 10.1.0.1}\n      \
               b: {ipv4_address: 10.2.0.2, gateway: 10.2.0.1}\n";
    assert!(
        error(yml).contains("vm: networks.a and networks.b both set a gateway"),
        "{}",
        error(yml)
    );
    assert!(load(&yml.replace(", gateway: 10.2.0.1", "")).is_ok());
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
