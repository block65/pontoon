//! The host side of networks: what `network up` and `network down` do, the
//! launch preflight against a sysfs tree, and the real thing in a private
//! network namespace.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use pontoon::compose::Compose;
use pontoon::environ::Environ;
use pontoon::hostnet::{Cidr, Iface, Step, check, plan_down, plan_up};
use pontoon::network::{IFALIAS_MAX, alias, bridge, tap, vm_id};
use pontoon::project::Project;

/// The TAP pontoon names for `vm`'s `iface`th interface, as its id puts it.
fn tap_of(project: &str, vm: &str, iface: usize) -> String {
    tap(project, vm_id([vm], vm).unwrap(), vm, iface)
}

fn random_project() -> String {
    let name = format!("p{}", pontoon::random::hex::<6>().unwrap());
    println!("project name: {name}");
    name
}

/// A project from `yml` written to a pontoon.yml in its own directory.
struct Topology {
    dir: tempfile::TempDir,
    project: Project,
}

impl Topology {
    fn new(name: &str, yml: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pontoon.yml");
        fs::write(&path, yml).unwrap();
        let env = Environ::default();
        let compose = Compose::load(&path, &env, &mut Vec::new()).unwrap();
        let project = Project::new(compose, Some(name), &env).unwrap();
        Self { dir, project }
    }

    fn compose(&self) -> PathBuf {
        self.dir.path().join("pontoon.yml")
    }
}

/// One VM on network `net`, declared as `cfg`.
fn one_vm_on(net: &str, cfg: &str) -> String {
    format!(
        "networks:\n  {net}: {cfg}\nservices:\n  vm:\n    layers: [base]\n    networks: {{{net}: {{}}}}\n"
    )
}

/// VMs `a` and `b`, each with one interface on `lan`.
const TWO_ON_LAN: &str = "\
networks:
  lan: {host: true, subnet: 10.9.5.0/24}
services:
  a:
    layers: [base]
    networks: {lan: {}}
  b:
    layers: [base]
    networks: {lan: {}}
";

/// Both VMs of [`TWO_ON_LAN`], or of any two-VM topology named `a` and `b`.
fn both() -> Vec<String> {
    vec!["a".to_owned(), "b".to_owned()]
}

/// A directory laid out as /sys/class/net.
struct FakeSys(tempfile::TempDir);

impl FakeSys {
    fn new() -> Self {
        Self(tempfile::tempdir().unwrap())
    }

    fn path(&self) -> &Path {
        self.0.path()
    }

    fn add(&self, name: &str, alias: &str, master: Option<&str>, is_bridge: bool) -> &Self {
        let dir = self.path().join(name);
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("ifalias"), format!("{alias}\n")).unwrap();
        fs::write(dir.join("flags"), "0x1003\n").unwrap();
        if let Some(master) = master {
            std::os::unix::fs::symlink(format!("../{master}"), dir.join("master")).unwrap();
        }
        if is_bridge {
            fs::create_dir(dir.join("bridge")).unwrap();
        }
        self
    }

    /// Take interface `name` down, as one made and never brought up is.
    fn set_down(&self, name: &str) -> &Self {
        fs::write(self.path().join(name).join("flags"), "0x1002\n").unwrap();
        self
    }
}

fn position(steps: &[Step], step: &Step) -> usize {
    steps
        .iter()
        .position(|candidate| candidate == step)
        .unwrap_or_else(|| panic!("{step:?} not in {steps:#?}"))
}

#[test]
fn alias_names_the_project_and_its_compose_file() {
    let name = random_project();
    let topology = Topology::new(&name, TWO_ON_LAN);
    assert_eq!(
        topology.project.alias(),
        format!(
            "pontoon {name} {}",
            topology.compose().canonicalize().unwrap().display()
        )
    );
}

#[test]
fn alias_is_cut_to_the_kernel_limit_on_a_character_boundary() {
    let path = PathBuf::from(format!("/{}/pontoon.yml", "é".repeat(200)));
    let cut = alias("demo", &path);
    assert!(
        cut.len() <= IFALIAS_MAX && cut.len() >= IFALIAS_MAX - 1,
        "{}",
        cut.len()
    );
    assert!(format!("pontoon demo {}", path.display()).starts_with(&cut));
}

#[test]
fn a_service_added_ahead_of_running_vms_leaves_their_taps_and_macs_alone() {
    let name = random_project();
    let before = Topology::new(&name, TWO_ON_LAN);
    let after = Topology::new(
        &name,
        &TWO_ON_LAN.replace(
            "services:\n",
            "services:\n  cache:\n    layers: [base]\n    networks: {lan: {}}\n",
        ),
    );
    assert_eq!(after.project.compose.service_index("a"), Some(1));
    for vm in ["a", "b"] {
        assert_eq!(after.project.tap(vm, 0), before.project.tap(vm, 0), "{vm}");
        assert_eq!(after.project.mac(vm, 0), before.project.mac(vm, 0), "{vm}");
    }
}

#[test]
fn internal_bridge_and_taps_lose_ipv6_before_coming_up() {
    let name = random_project();
    let topology = Topology::new(
        &name,
        &one_vm_on("lan", "{host: true, subnet: 10.9.3.0/24, internal: true}"),
    );
    let steps = plan_up(&topology.project, FakeSys::new().path(), &[], 1000).unwrap();
    for dev in [bridge(&name, "lan"), tap_of(&name, "vm", 0)] {
        assert!(
            position(&steps, &Step::DisableIpv6(dev.clone())) < position(&steps, &Step::Up(dev)),
            "{steps:#?}"
        );
    }
    assert!(
        !steps
            .iter()
            .any(|step| matches!(step, Step::AddAddress(..))),
        "{steps:#?}"
    );
}

#[test]
fn host_addressed_bridge_keeps_ipv6_and_takes_254() {
    for cfg in [
        "{host: true, subnet: 10.9.4.0/24}",
        "{host: true, subnet: 10.9.4.0/24, internal: false}",
    ] {
        let name = random_project();
        let topology = Topology::new(&name, &one_vm_on("wan", cfg));
        let steps = plan_up(&topology.project, FakeSys::new().path(), &[], 1000).unwrap();
        let br = bridge(&name, "wan");
        assert!(
            !steps
                .iter()
                .any(|step| matches!(step, Step::DisableIpv6(_))),
            "{cfg}: {steps:#?}"
        );
        let added = Step::AddAddress(br.clone(), Cidr::parse("10.9.4.254/24").unwrap());
        assert!(
            position(&steps, &Step::Up(br)) < position(&steps, &added),
            "{cfg}"
        );
    }
}

#[test]
fn egress_bridge_and_taps_lose_ipv6_and_keep_254() {
    let name = random_project();
    let topology = Topology::new(
        &name,
        &one_vm_on("out", "{host: true, subnet: 10.9.6.0/24, egress: true}"),
    );
    let sys = FakeSys::new();
    let steps = plan_up(&topology.project, sys.path(), &[], 1000).unwrap();
    let br = bridge(&name, "out");
    for dev in [br.clone(), tap_of(&name, "vm", 0)] {
        assert!(
            position(&steps, &Step::DisableIpv6(dev.clone())) < position(&steps, &Step::Up(dev)),
            "{steps:#?}"
        );
    }
    let added = Step::AddAddress(br.clone(), Cidr::parse("10.9.6.254/24").unwrap());
    assert!(steps.contains(&added), "{steps:#?}");

    // Made before the network asked for egress: IPv6 goes off all the same.
    let ours = topology.project.alias();
    sys.add(&br, &ours, None, true)
        .add(&tap_of(&name, "vm", 0), &ours, Some(&br), false);
    let addresses = [(br.clone(), Cidr::parse("10.9.6.254/24").unwrap())];
    let again = plan_up(&topology.project, sys.path(), &addresses, 1000).unwrap();
    assert_eq!(
        again,
        [
            Step::DisableIpv6(br),
            Step::DisableIpv6(tap_of(&name, "vm", 0))
        ]
    );
}

#[test]
fn a_new_tap_is_owned_marked_and_attached_before_it_comes_up() {
    let name = random_project();
    let topology = Topology::new(&name, TWO_ON_LAN);
    let steps = plan_up(&topology.project, FakeSys::new().path(), &[], 4242).unwrap();
    let (br, tap_b) = (bridge(&name, "lan"), tap_of(&name, "b", 0));
    let order = [
        Step::CreateBridge(br.clone()),
        Step::CreateTap(tap_b.clone(), 4242),
        Step::SetAlias(tap_b.clone(), topology.project.alias()),
        Step::SetMaster(tap_b.clone(), br),
        Step::Up(tap_b),
    ];
    let positions: Vec<usize> = order.iter().map(|step| position(&steps, step)).collect();
    assert!(positions.is_sorted(), "{steps:#?}");
}

#[test]
fn a_network_without_host_gets_no_bridge_or_tap() {
    let name = random_project();
    let topology = Topology::new(
        &name,
        &one_vm_on("lan", "{subnet: 10.9.11.0/24, egress: true}"),
    );
    assert_eq!(
        plan_up(&topology.project, FakeSys::new().path(), &[], 0).unwrap(),
        []
    );
    check(&topology.project, &["vm".to_owned()], FakeSys::new().path()).unwrap();
}

#[test]
fn a_link_network_gets_no_bridge_or_tap() {
    let name = random_project();
    let yml = "\
networks:
  wire: {link: true}
services:
  a:
    layers: [base]
    networks: {wire: {}}
  b:
    layers: [base]
    networks: {wire: {}}
";
    let topology = Topology::new(&name, yml);
    assert_eq!(
        plan_up(&topology.project, FakeSys::new().path(), &[], 0).unwrap(),
        []
    );
    check(&topology.project, &both(), FakeSys::new().path()).unwrap();
}

#[test]
fn network_up_moves_an_existing_tap_to_its_bridge() {
    let name = random_project();
    let topology = Topology::new(&name, TWO_ON_LAN);
    let ours = topology.project.alias();
    let br = bridge(&name, "lan");
    let sys = FakeSys::new();
    sys.add(&br, &ours, None, true)
        .add("pbxxxx-dmz", &ours, None, true)
        .add(&tap_of(&name, "a", 0), &ours, Some(&br), false)
        .add(&tap_of(&name, "b", 0), &ours, Some("pbxxxx-dmz"), false);
    let addresses = [(br.clone(), Cidr::parse("10.9.5.254/24").unwrap())];
    let steps = plan_up(&topology.project, sys.path(), &addresses, 0).unwrap();
    assert_eq!(steps, [Step::SetMaster(tap_of(&name, "b", 0), br)]);
}

#[test]
fn network_up_finishes_interfaces_an_earlier_run_left_half_made() {
    let name = random_project();
    let topology = Topology::new(
        &name,
        "\
networks:
  lan: {host: true, subnet: 10.9.12.0/24, internal: true}
  wan: {host: true, subnet: 10.9.13.0/24}
services:
  vm:
    layers: [base]
    networks: {lan: {}, wan: {}}
",
    );
    let ours = topology.project.alias();
    let (lan, wan) = (bridge(&name, "lan"), bridge(&name, "wan"));
    let (first_tap, second_tap) = (tap_of(&name, "vm", 0), tap_of(&name, "vm", 1));
    let host = Cidr::parse("10.9.13.254/24").unwrap();
    let sys = FakeSys::new();
    // Each as a run that died after marking it left it: down, no address, on no bridge.
    sys.add(&lan, &ours, None, true)
        .add(&wan, &ours, None, true)
        .add(&first_tap, &ours, None, false)
        .add(&second_tap, &ours, Some(&wan), false);
    for iface in [&lan, &wan, &first_tap, &second_tap] {
        sys.set_down(iface);
    }
    let steps = plan_up(&topology.project, sys.path(), &[], 0).unwrap();
    assert_eq!(
        steps,
        [
            Step::DisableIpv6(lan.clone()),
            Step::Up(lan.clone()),
            Step::Up(wan.clone()),
            Step::AddAddress(wan.clone(), host),
            Step::DisableIpv6(first_tap.clone()),
            Step::SetMaster(first_tap.clone(), lan.clone()),
            Step::Up(first_tap.clone()),
            Step::Up(second_tap.clone()),
        ]
    );

    // Up but for the address: only the address is added.
    for iface in [&lan, &wan, &first_tap, &second_tap] {
        fs::write(sys.path().join(iface).join("flags"), "0x1003\n").unwrap();
    }
    fs::remove_file(sys.path().join(&first_tap).join("master")).ok();
    std::os::unix::fs::symlink(
        format!("../{lan}"),
        sys.path().join(&first_tap).join("master"),
    )
    .unwrap();
    assert_eq!(
        plan_up(&topology.project, sys.path(), &[], 0).unwrap(),
        [Step::AddAddress(wan.clone(), host)]
    );
    // Finished, `network up` changes nothing.
    assert_eq!(
        plan_up(&topology.project, sys.path(), &[(wan, host)], 0).unwrap(),
        []
    );
}

#[test]
fn a_half_made_bridge_is_not_given_a_subnet_routed_elsewhere() {
    let name = random_project();
    let topology = Topology::new(&name, TWO_ON_LAN);
    let sys = FakeSys::new();
    sys.add(&bridge(&name, "lan"), &topology.project.alias(), None, true);
    let addresses = [("br-lan".to_owned(), Cidr::parse("10.9.5.1/24").unwrap())];
    let error = plan_up(&topology.project, sys.path(), &addresses, 0)
        .unwrap_err()
        .to_string();
    assert!(error.contains("br-lan: 10.9.5.1/24"), "{error}");
}

#[test]
fn network_up_refuses_interfaces_another_project_owns_before_changing_anything() {
    let name = random_project();
    let topology = Topology::new(&name, TWO_ON_LAN);
    let sys = FakeSys::new();
    sys.add(
        &tap_of(&name, "b", 0),
        "pontoon other /y/pontoon.yml",
        None,
        false,
    )
    .add(&bridge(&name, "lan"), "", None, true);
    let error = plan_up(&topology.project, sys.path(), &[], 0)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("alias 'pontoon other /y/pontoon.yml'"),
        "{error}"
    );
    assert!(
        error.contains(&format!("{}: no pontoon alias", bridge(&name, "lan"))),
        "{error}"
    );
}

#[test]
fn network_up_refuses_a_subnet_routed_elsewhere() {
    let name = random_project();
    let topology = Topology::new(&name, TWO_ON_LAN);
    let addresses = [("br-lan".to_owned(), Cidr::parse("10.9.5.1/24").unwrap())];
    let error = plan_up(&topology.project, FakeSys::new().path(), &addresses, 0)
        .unwrap_err()
        .to_string();
    assert!(error.contains("br-lan: 10.9.5.1/24"), "{error}");
}

#[test]
fn an_existing_bridge_is_not_checked_for_clashes_again() {
    let name = random_project();
    let topology = Topology::new(&name, TWO_ON_LAN);
    let br = bridge(&name, "lan");
    let sys = FakeSys::new();
    sys.add(&br, &topology.project.alias(), None, true);
    let addresses = [(br, Cidr::parse("10.9.5.254/24").unwrap())];
    plan_up(&topology.project, sys.path(), &addresses, 0).unwrap();
}

#[test]
fn network_up_refuses_a_subnet_without_a_254_host_address() {
    let name = random_project();
    for subnet in ["10.9.6.16/28", "10.9.6.0/25", "10.9.6.0/31"] {
        let topology = Topology::new(
            &name,
            &one_vm_on("wan", &format!("{{host: true, subnet: {subnet}}}")),
        );
        let error = plan_up(&topology.project, FakeSys::new().path(), &[], 0).unwrap_err();
        assert!(error.to_string().contains(subnet), "{subnet}: {error}");
    }
    let topology = Topology::new(
        &name,
        &one_vm_on("wan", "{host: true, subnet: 10.9.6.128/25}"),
    );
    let steps = plan_up(&topology.project, FakeSys::new().path(), &[], 0).unwrap();
    assert!(steps.contains(&Step::AddAddress(
        bridge(&name, "wan"),
        Cidr::parse("10.9.6.254/25").unwrap()
    )));
}

#[test]
fn network_down_goes_by_alias_taps_first_and_leaves_others() {
    let name = random_project();
    let topology = Topology::new(&name, TWO_ON_LAN);
    let ours = topology.project.alias();
    let sys = FakeSys::new();
    sys.add("aaaa-renamed-br", &ours, None, true)
        .add("tproabcd123e0", &ours, Some("aaaa-renamed-br"), false)
        .add("tother-0e0", "pontoon other /y/pontoon.yml", None, false)
        .add("eth0", "", None, false)
        .add("zz-our-tap", &ours, None, false);
    let names = plan_down(&topology.project, &Iface::list(sys.path()).unwrap());
    assert_eq!(names, ["tproabcd123e0", "zz-our-tap", "aaaa-renamed-br"]);
}

#[test]
fn launch_refuses_missing_taps_and_names_the_fix() {
    let name = random_project();
    let topology = Topology::new(&name, TWO_ON_LAN);
    let error = check(&topology.project, &both(), FakeSys::new().path())
        .unwrap_err()
        .to_string();
    assert!(
        error.contains(&format!("sudo pontoon -p {name} network up")),
        "{error}"
    );
    assert!(
        error.contains(&format!("missing: {}", tap_of(&name, "b", 0))),
        "{error}"
    );
}

#[test]
fn launch_checks_only_the_taps_of_the_vms_it_launches() {
    let name = random_project();
    let topology = Topology::new(&name, TWO_ON_LAN);
    let ours = topology.project.alias();
    let br = bridge(&name, "lan");
    let sys = FakeSys::new();
    sys.add(&br, &ours, None, true)
        .add(&tap_of(&name, "a", 0), &ours, Some(&br), false);
    check(&topology.project, &["a".to_owned()], sys.path()).unwrap();
    let error = check(&topology.project, &["b".to_owned()], sys.path())
        .unwrap_err()
        .to_string();
    assert!(
        error.contains(&format!("sudo pontoon -p {name} network up")),
        "{error}"
    );
    assert!(
        error.contains(&format!("missing: {}", tap_of(&name, "b", 0))),
        "{error}"
    );
    assert!(!error.contains(&tap_of(&name, "a", 0)), "{error}");
}

#[test]
fn launch_refuses_a_tap_on_another_bridge() {
    let name = random_project();
    let topology = Topology::new(&name, TWO_ON_LAN);
    let ours = topology.project.alias();
    let br = bridge(&name, "lan");
    let sys = FakeSys::new();
    sys.add(&br, &ours, None, true)
        .add(&tap_of(&name, "a", 0), &ours, Some(&br), false)
        .add(&tap_of(&name, "b", 0), &ours, Some("pbxxxx-dmz"), false);
    let error = check(&topology.project, &both(), sys.path())
        .unwrap_err()
        .to_string();
    assert!(error.contains("wrong bridge"), "{error}");
    assert!(
        error.contains(&format!(
            "{}: on pbxxxx-dmz, want {br}",
            tap_of(&name, "b", 0)
        )),
        "{error}"
    );
    assert!(!error.contains(&tap_of(&name, "a", 0)), "{error}");
}

#[test]
fn launch_refuses_a_tap_another_project_owns() {
    let name = random_project();
    let topology = Topology::new(&name, TWO_ON_LAN);
    let br = bridge(&name, "lan");
    let sys = FakeSys::new();
    sys.add(&br, &topology.project.alias(), None, true)
        .add(
            &tap_of(&name, "a", 0),
            &topology.project.alias(),
            Some(&br),
            false,
        )
        .add(
            &tap_of(&name, "b", 0),
            "pontoon other /y/pontoon.yml",
            Some(&br),
            false,
        );
    let error = check(&topology.project, &both(), sys.path())
        .unwrap_err()
        .to_string();
    assert!(error.contains("pontoon other"), "{error}");
}

#[test]
fn launch_accepts_the_project_s_own_taps_on_their_bridges() {
    let name = random_project();
    let topology = Topology::new(&name, TWO_ON_LAN);
    let ours = topology.project.alias();
    let br = bridge(&name, "lan");
    let sys = FakeSys::new();
    sys.add(&br, &ours, None, true)
        .add(&tap_of(&name, "a", 0), &ours, Some(&br), false)
        .add(&tap_of(&name, "b", 0), &ours, Some(&br), false);
    check(&topology.project, &both(), sys.path()).unwrap();
}

fn pontoon(compose: &Path, project: &str, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_pontoon"))
        .arg("-f")
        .arg(compose)
        .args(["-p", project])
        .args(args)
        .env_remove("SUDO_UID")
        // Never the developer's own config.yml: a directory that holds none.
        .env("XDG_CONFIG_HOME", compose.with_file_name(".no-config"))
        .output()
        .unwrap()
}

#[test]
fn network_up_without_privilege_says_to_use_sudo() {
    let name = random_project();
    let topology = Topology::new(&name, TWO_ON_LAN);
    let output = pontoon(&topology.compose(), &name, &["network", "up"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("run with sudo"), "{stderr}");
    assert!(
        !Path::new("/sys/class/net")
            .join(bridge(&name, "lan"))
            .exists()
    );
}

#[test]
fn network_command_line_is_checked() {
    let name = random_project();
    let topology = Topology::new(&name, TWO_ON_LAN);
    for args in [
        &["network"][..],
        &["network", "sideways"],
        &["network", "up", "extra"],
        &["network", "tcpdump", "lan"],
    ] {
        let output = pontoon(&topology.compose(), &name, args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
    }
}

/// An interface as the namespace shell script reports it.
#[derive(Debug, Default)]
struct Seen {
    alias: String,
    master: String,
    ipv6_disabled: bool,
    up: bool,
    owner: String,
    addresses: Vec<String>,
}

/// Run `script` as root in a new user, network and mount namespace with
/// sysfs remounted for it; `$PONTOON` is the binary and `dump` prints the
/// namespace's interfaces for [`parse_dump`].
fn in_netns(script: &str) -> String {
    let prelude = r#"
set -u
mount -t sysfs sysfs /sys || exit 97
dump() {
  echo "-- $1"
  for dir in /sys/class/net/*; do
    name=${dir##*/}
    master=$(readlink "$dir/master" || true)
    echo "iface $name|$(cat "$dir/ifalias")|${master##*/}|$(cat /proc/sys/net/ipv6/conf/$name/disable_ipv6)|$(cat "$dir/flags")|$(cat "$dir/owner" 2>/dev/null || true)"
  done
  ip -o -4 addr show | while read -r _ name _ cidr _; do echo "addr $name|$cidr"; done
}
"#;
    let output = Command::new("unshare")
        .args(["-rnm", "sh", "-c", &format!("{prelude}\n{script}")])
        .env("PONTOON", env!("CARGO_BIN_EXE_pontoon"))
        .env_remove("SUDO_UID")
        // Never the developer's own config.yml: a directory that holds none.
        .env(
            "XDG_CONFIG_HOME",
            std::env::temp_dir().join(format!("pontoon-netns-no-config-{}", std::process::id())),
        )
        .output()
        .expect("unshare (util-linux) runs");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        output.status.success(),
        "these tests need unprivileged user namespaces (unshare -rnm)\nstatus {}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );
    format!("{stdout}{stderr}")
}

/// The interfaces each `dump LABEL` printed, by label.
fn parse_dump(output: &str) -> BTreeMap<String, BTreeMap<String, Seen>> {
    let mut dumps: BTreeMap<String, BTreeMap<String, Seen>> = BTreeMap::new();
    let mut label = String::new();
    for line in output.lines() {
        if let Some(rest) = line.strip_prefix("-- ") {
            rest.clone_into(&mut label);
            dumps.entry(label.clone()).or_default();
        } else if let Some(rest) = line.strip_prefix("iface ") {
            let fields: Vec<&str> = rest.split('|').collect();
            let flags = u32::from_str_radix(fields[4].trim_start_matches("0x"), 16).unwrap();
            dumps.get_mut(&label).unwrap().insert(
                fields[0].to_owned(),
                Seen {
                    alias: fields[1].to_owned(),
                    master: fields[2].to_owned(),
                    ipv6_disabled: fields[3] == "1",
                    up: flags & 1 == 1,
                    owner: fields[5].to_owned(),
                    addresses: Vec::new(),
                },
            );
        } else if let Some(rest) = line.strip_prefix("addr ") {
            let (name, cidr) = rest.split_once('|').unwrap();
            if let Some(seen) = dumps.get_mut(&label).unwrap().get_mut(name) {
                seen.addresses.push(cidr.to_owned());
            }
        }
    }
    dumps
}

/// A router on an internal `lan` and a host-addressed `wan`, a client on `lan`, a link to a peer.
fn routed(order: &str) -> String {
    format!(
        "\
networks:
  lan: {{host: true, subnet: 10.9.7.0/24, internal: true}}
  wan: {{host: true, subnet: 10.9.8.0/24}}
  wire: {{link: true}}
services:
  router:
    layers: [base]
    networks: {{{order}, wire: {{}}}}
  client:
    layers: [base]
    networks: {{lan: {{}}}}
  peer:
    layers: [base]
    networks: {{wire: {{}}}}
"
    )
}

#[test]
fn network_up_and_down_for_real() {
    let name = random_project();
    let topology = Topology::new(&name, &routed("lan: {}, wan: {}"));
    let compose = topology.compose();
    let reordered = topology.dir.path().join("reordered.yml");
    fs::write(&reordered, routed("wan: {}, lan: {}")).unwrap();
    let ours = topology.project.alias();
    let other_alias = format!("pontoon other {}", compose.display());
    let script = format!(
        r#"
F={compose}; R={reordered}; P={name}
ip link add pbffff-other type bridge
ip link set dev pbffff-other alias '{other_alias}'
"$PONTOON" -f "$F" -p "$P" network up
dump up
"$PONTOON" -f "$F" -p "$P" network up 2>&1 | sed 's/^/again: /'
# The same file with the router's networks swapped: TAP names stay, bridges change.
cp "$R" "$F"
"$PONTOON" -f "$F" -p "$P" network up
dump reordered
"$PONTOON" -f "$F" -p "$P" network down
dump down
"#,
        compose = compose.display(),
        reordered = reordered.display(),
    );
    let output = in_netns(&script);
    let dumps = parse_dump(&output);
    let (lan, wan) = (bridge(&name, "lan"), bridge(&name, "wan"));
    let (router_0, router_1, client) = (
        tap_of(&name, "router", 0),
        tap_of(&name, "router", 1),
        tap_of(&name, "client", 0),
    );

    let up = &dumps["up"];
    let ours_seen: Vec<&String> = up
        .iter()
        .filter(|(_, seen)| seen.alias == ours)
        .map(|(n, _)| n)
        .collect();
    assert_eq!(ours_seen.len(), 5, "{output}");
    for (iface, master, internal) in [
        (&lan, "", true),
        (&wan, "", false),
        (&router_0, lan.as_str(), true),
        (&router_1, wan.as_str(), false),
        (&client, lan.as_str(), true),
    ] {
        let seen = &up[iface];
        assert!(seen.up, "{iface} down\n{output}");
        assert_eq!(seen.master, master, "{iface}\n{output}");
        assert_eq!(seen.ipv6_disabled, internal, "{iface}\n{output}");
    }
    for tap_name in [&router_0, &router_1, &client] {
        assert_eq!(up[tap_name].owner, "0", "{tap_name}\n{output}");
    }
    assert_eq!(up[&wan].addresses, ["10.9.8.254/24"], "{output}");
    assert!(up[&lan].addresses.is_empty(), "{output}");
    assert!(!output.contains("again: network up: created"), "{output}");
    assert!(
        output.contains("again: network up: bridges and TAPs ready"),
        "{output}"
    );

    let reordered = &dumps["reordered"];
    assert_eq!(reordered[&router_0].master, wan, "{output}");
    assert_eq!(reordered[&router_1].master, lan, "{output}");
    assert!(
        output.contains(&format!("network up: moved TAP {router_0} to bridge {wan}")),
        "{output}"
    );

    let down = &dumps["down"];
    assert!(!down.values().any(|seen| seen.alias == ours), "{output}");
    assert_eq!(down["pbffff-other"].alias, other_alias, "{output}");
    assert!(down.contains_key("lo"));
}

#[test]
fn network_up_for_real_finishes_what_an_earlier_run_left_half_made() {
    let name = random_project();
    let topology = Topology::new(&name, &routed("lan: {}, wan: {}"));
    let ours = topology.project.alias();
    let (lan, wan) = (bridge(&name, "lan"), bridge(&name, "wan"));
    let (router_0, router_1) = (tap_of(&name, "router", 0), tap_of(&name, "router", 1));
    // As a run that died midway leaves them: made and marked, and no more.
    let script = format!(
        r#"
F={compose}; P={name}
for br in {lan} {wan}; do
  ip link add "$br" type bridge
  ip link set dev "$br" alias '{ours}'
done
for tap in {router_0} {router_1}; do
  ip tuntap add dev "$tap" mode tap user 0
  ip link set dev "$tap" alias '{ours}'
done
dump before
"$PONTOON" -f "$F" -p "$P" network up
dump after
"$PONTOON" -f "$F" -p "$P" network up 2>&1 | sed 's/^/again: /'
"#,
        compose = topology.compose().display(),
    );
    let output = in_netns(&script);
    let dumps = parse_dump(&output);
    assert!(!dumps["before"][&wan].up, "{output}");
    let after = &dumps["after"];
    for (iface, master, internal) in [
        (&lan, "", true),
        (&wan, "", false),
        (&router_0, lan.as_str(), true),
        (&router_1, wan.as_str(), false),
    ] {
        let seen = &after[iface];
        assert!(seen.up, "{iface} down\n{output}");
        assert_eq!(seen.master, master, "{iface}\n{output}");
        assert_eq!(seen.ipv6_disabled, internal, "{iface}\n{output}");
    }
    assert_eq!(after[&wan].addresses, ["10.9.8.254/24"], "{output}");
    assert!(after[&lan].addresses.is_empty(), "{output}");
    assert!(!output.contains("again: network up: moved"), "{output}");
    assert!(
        output.contains("again: network up: bridges and TAPs ready"),
        "{output}"
    );
}

#[test]
fn network_up_for_real_refuses_without_touching_the_host() {
    let name = random_project();
    let topology = Topology::new(&name, &routed("lan: {}, wan: {}"));
    let script = format!(
        r#"
F={compose}; P={name}
ip link add {client} type bridge
"$PONTOON" -f "$F" -p "$P" network up; echo "foreign: $?"
dump foreign
ip link del {client}
ip link add d0 type dummy
ip addr add 10.9.8.9/24 dev d0
"$PONTOON" -f "$F" -p "$P" network up; echo "clash: $?"
dump clash
"#,
        compose = topology.compose().display(),
        client = tap_of(&name, "client", 0),
    );
    let output = in_netns(&script);
    let dumps = parse_dump(&output);
    assert!(output.contains("foreign: 1"), "{output}");
    assert!(output.contains("no pontoon alias"), "{output}");
    assert_eq!(dumps["foreign"].len(), 2, "{output}");
    assert!(output.contains("clash: 1"), "{output}");
    assert!(output.contains("d0: 10.9.8.9/24"), "{output}");
    assert_eq!(dumps["clash"].len(), 2, "{output}");
}

/// An egress network beside an internal one, and an uplink with the default route.
const EGRESS: &str = "\
networks:
  out: {host: true, subnet: 10.9.9.0/24, egress: true}
  lan: {host: true, subnet: 10.9.10.0/24, internal: true}
services:
  gateway:
    layers: [base]
    networks: {out: {}, lan: {}}
";

/// Run [`EGRESS`] through `network up` and `down` with the switch off and on,
/// iptables dumped after each by label; the whole output and the dumps.
fn egress_rules_by_label(name: &str, compose: &Path) -> (String, BTreeMap<String, Vec<String>>) {
    let script = format!(
        r#"
F={compose}; P={name}
rules() {{ echo "-- $1"; iptables -S; iptables -t nat -S; echo "ip_forward $(cat /proc/sys/net/ipv4/ip_forward)"; }}
# A stand-in for Docker: its chain, its jump and its DROP policy, which pontoon leaves alone.
iptables -N DOCKER-USER && iptables -A DOCKER-USER -j RETURN && iptables -A FORWARD -j DOCKER-USER
iptables -P FORWARD DROP
ip link add up0 type dummy && ip addr add 192.0.2.1/24 dev up0 && ip link set up0 up
ip route add default via 192.0.2.254
echo 0 > /proc/sys/net/ipv4/ip_forward
PONTOON_IPTABLES=false "$PONTOON" -f "$F" -p "$P" network up 2>&1 | sed 's/^/off: /'
rules off
"$PONTOON" -f "$F" -p "$P" network up
rules up
"$PONTOON" -f "$F" -p "$P" network up 2>&1 | sed 's/^/again: /'
rules again
PONTOON_IPTABLES=false "$PONTOON" -f "$F" -p "$P" network down >/dev/null 2>&1
rules kept
"$PONTOON" -f "$F" -p "$P" network down
rules down
"$PONTOON" -f "$F" -p "$P" network down 2>&1 | sed 's/^/down again: /'
"#,
        compose = compose.display(),
    );
    let output = in_netns(&script);
    let section = |label: &str| -> Vec<String> {
        output
            .split(&format!("-- {label}\n"))
            .nth(1)
            .unwrap_or_default()
            .lines()
            .take_while(|line| !line.starts_with("-- "))
            .filter(|line| line.starts_with('-') || line.starts_with("ip_forward"))
            .map(str::to_owned)
            .collect()
    };
    let dumps = ["off", "up", "again", "kept", "down"]
        .into_iter()
        .map(|label| (label.to_owned(), section(label)))
        .collect();
    (output, dumps)
}

#[test]
fn egress_rules_for_real() {
    if Command::new("iptables").arg("--version").output().is_err() {
        println!("skipped: no iptables on this host");
        return;
    }
    let name = random_project();
    let topology = Topology::new(&name, EGRESS);
    let (output, dumps) = egress_rules_by_label(&name, &topology.compose());
    let section = |label: &str| dumps[label].clone();
    let out = bridge(&name, "out");
    let fwd = pontoon::egress::Hook::Forward.chain(&name);
    let input = pontoon::egress::Hook::Input.chain(&name);
    let nat = pontoon::egress::Hook::Nat.chain(&name);
    let mentions_ours = |lines: &[String]| lines.iter().any(|line| line.contains("PONTOON-"));

    let off = section("off");
    assert!(!mentions_ours(&off), "{output}");
    assert!(off.contains(&"ip_forward 0".to_owned()), "{output}");

    let up = section("up");
    for want in [
        format!("-A FORWARD -j {fwd}"),
        "-A FORWARD -j DOCKER-USER".to_owned(),
        "-A DOCKER-USER -j RETURN".to_owned(),
        "-P FORWARD DROP".to_owned(),
        format!("-A INPUT -j {input}"),
        format!("-A POSTROUTING -j {nat}"),
        format!("-A {fwd} -s 10.9.9.0/24 -i {out} -o up0 -j ACCEPT"),
        format!("-A {fwd} -d 192.0.2.0/24 -i {out} -j DROP"),
        format!("-A {fwd} -d 10.0.0.0/8 -i {out} -j DROP"),
        format!("-A {fwd} -i {out} -j DROP"),
        format!("-A {nat} -s 10.9.9.0/24 -o up0 -j MASQUERADE"),
        "ip_forward 1".to_owned(),
    ] {
        assert!(up.contains(&want), "missing {want}\n{output}");
    }
    let forward_jumps = |lines: &[String]| {
        lines
            .iter()
            .filter(|line| **line == format!("-A FORWARD -j {fwd}"))
            .count()
    };
    assert_eq!(
        up.iter()
            .position(|line| *line == format!("-A FORWARD -j {fwd}")),
        up.iter().position(|line| line.starts_with("-A FORWARD")),
        "pontoon's jump comes first\n{output}"
    );
    assert!(
        !up.iter()
            .any(|line| line.contains("pb") && line.contains(&bridge(&name, "lan"))),
        "the internal network gets no rules\n{output}"
    );
    assert!(output.contains(&format!(
        "network up: egress on {out} to public IPv4 via up0"
    )));

    let again = section("again");
    assert_eq!(forward_jumps(&again), 1, "{output}");
    assert_eq!(again, up, "a second up changes nothing\n{output}");
    assert_eq!(
        section("kept"),
        up,
        "the switch off leaves the rules\n{output}"
    );

    let down = section("down");
    assert!(!mentions_ours(&down), "{output}");
    for kept in [
        "-A FORWARD -j DOCKER-USER",
        "-A DOCKER-USER -j RETURN",
        "-P FORWARD DROP",
        "ip_forward 1",
    ] {
        assert!(down.contains(&kept.to_owned()), "missing {kept}\n{output}");
    }
    assert!(
        !output.contains("down again: network down: removed"),
        "{output}"
    );
}

#[test]
fn egress_forwards_only_public_traffic_for_real() {
    if Command::new("iptables").arg("--version").output().is_err() {
        println!("skipped: no iptables on this host");
        return;
    }
    let name = random_project();
    let topology = Topology::new(&name, EGRESS);
    // A VM stand-in on the bridge, and an "internet" namespace behind the
    // uplink holding a public address and the host's LAN gateway.
    let script = format!(
        r#"
F={compose}; P={name}; BR={out}
mount -t tmpfs tmpfs /run
iptables -P FORWARD DROP
ip netns add inet; ip netns add vm
ip link add up0 type veth peer name wan0 netns inet
ip addr add 192.0.2.1/24 dev up0; ip link set up0 up
ip -n inet addr add 192.0.2.254/24 dev wan0; ip -n inet link set wan0 up; ip -n inet link set lo up
ip -n inet addr add 198.51.100.1/32 dev lo
ip route add default via 192.0.2.254
"$PONTOON" -f "$F" -p "$P" network up 2>/dev/null
ip link add vport type veth peer name eth0 netns vm
ip link set vport master "$BR"; ip link set vport up
ip -n vm addr add 10.9.9.2/24 dev eth0; ip -n vm addr add 10.77.0.5/24 dev eth0
ip -n vm link set eth0 up; ip -n vm route add default via 10.9.9.254
try() {{ if ip netns exec vm ping -c1 -W1 "$@" >/dev/null 2>&1; then echo reached; else echo blocked; fi; }}
echo "public: $(try 198.51.100.1)"
echo "host lan: $(try 192.0.2.254)"
echo "host on the bridge: $(try 10.9.9.254)"
echo "host on the uplink: $(try 192.0.2.1)"
echo "spoofed source: $(try -I 10.77.0.5 198.51.100.1)"
"$PONTOON" -f "$F" -p "$P" network down 2>/dev/null
"#,
        compose = topology.compose().display(),
        out = bridge(&name, "out"),
    );
    let output = in_netns(&script);
    for want in [
        "public: reached",
        "host lan: blocked",
        "host on the bridge: blocked",
        "host on the uplink: blocked",
        "spoofed source: blocked",
    ] {
        assert!(output.contains(want), "missing {want}\n{output}");
    }
}

/// A network for runners, with egress, beside one for a cache whose `allow`
/// opens one LAN port.
const ALLOW: &str = "\
networks:
  runners: {host: true, subnet: 10.9.11.0/24, egress: true}
  upstream: {host: true, subnet: 10.9.12.0/24, egress: true, allow: [\"192.0.2.254:9080\"]}
services:
  cache:
    layers: [base]
    networks: {runners: {}, upstream: {}}
";

#[test]
fn allow_opens_its_port_to_its_own_network_alone_for_real() {
    if !(have("iptables") && have("python3")) {
        println!("skipped: needs iptables and python3");
        return;
    }
    let name = random_project();
    let topology = Topology::new(&name, ALLOW);
    // Stand-ins for a runner on one bridge and the cache on the other; the
    // LAN host behind the uplink listens on the allowed port and the next,
    // and a public address on the allowed port.
    let script = format!(
        r#"
F={compose}; P={name}
mount -t tmpfs tmpfs /run
iptables -P FORWARD DROP
ip netns add inet; ip netns add runner; ip netns add cache
ip link add up0 type veth peer name wan0 netns inet
ip addr add 192.0.2.1/24 dev up0; ip link set up0 up
ip -n inet addr add 192.0.2.254/24 dev wan0; ip -n inet link set wan0 up; ip -n inet link set lo up
ip -n inet addr add 198.51.100.1/32 dev lo
ip -n inet route add 10.0.0.0/8 via 192.0.2.1
ip route add default via 192.0.2.254
"$PONTOON" -f "$F" -p "$P" network up 2>/dev/null
for at in 192.0.2.254:9080 192.0.2.254:9081 198.51.100.1:9080; do
  ip netns exec inet python3 -I -c "
import socket, sys
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((sys.argv[1], int(sys.argv[2]))); s.listen()
while True: s.accept()[0].close()" "${{at%:*}}" "${{at#*:}}" >/dev/null 2>&1 &
done
attach() {{ ip link add "v$1" type veth peer name eth0 netns "$1"; ip link set "v$1" master "$2"; ip link set "v$1" up
  ip -n "$1" addr add "$3/24" dev eth0; ip -n "$1" link set eth0 up; ip -n "$1" route add default via "$4"; }}
attach runner {runners} 10.9.11.2 10.9.11.254
attach cache {upstream} 10.9.12.5 10.9.12.254
sleep 0.5
tcp() {{ if ip netns exec "$1" python3 -I -c "
import socket, sys
s = socket.socket(); s.settimeout(2)
if len(sys.argv) > 3: s.bind((sys.argv[3], 0))
s.connect((sys.argv[1], int(sys.argv[2])))" "$2" "$3" ${{4:-}} 2>/dev/null; then echo reached; else echo blocked; fi; }}
echo "cache allowed port: $(tcp cache 192.0.2.254 9080)"
echo "cache next port: $(tcp cache 192.0.2.254 9081)"
echo "cache public: $(tcp cache 198.51.100.1 9080)"
echo "runner allowed port: $(tcp runner 192.0.2.254 9080)"
ip -n runner addr add 10.9.12.5/32 dev eth0
echo "runner as the cache: $(tcp runner 192.0.2.254 9080 10.9.12.5)"
"$PONTOON" -f "$F" -p "$P" network down 2>/dev/null
kill $(jobs -p)
"#,
        compose = topology.compose().display(),
        runners = bridge(&name, "runners"),
        upstream = bridge(&name, "upstream"),
    );
    let output = in_netns(&script);
    for want in [
        "cache allowed port: reached",
        "cache next port: blocked",
        "cache public: reached",
        "runner allowed port: blocked",
        "runner as the cache: blocked",
    ] {
        assert!(output.contains(want), "missing {want}\n{output}");
    }
}

/// Whether `program` runs here, for tests that need a tool the host may lack.
fn have(program: &str) -> bool {
    Command::new(program).arg("--version").output().is_ok()
}

#[test]
fn a_capability_binary_hands_net_admin_only_to_a_trusted_iptables_with_a_clean_environment() {
    if !(have("iptables") && have("setcap") && have("setpriv")) {
        println!("skipped: needs iptables, setcap and setpriv");
        return;
    }
    let name = random_project();
    let topology = Topology::new(&name, EGRESS);
    // Not /tmp: a tmpfs may not keep file capabilities.
    let work = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    // pontoon as installed: CAP_NET_ADMIN from its file, run by a user who is
    // not root. A planted iptables earlier in PATH, and LD_PRELOAD, must not
    // reach anything it runs; the real iptables, wrapped to record what it
    // was given, must get the capability and pontoon must keep none ambient.
    let script = format!(
        r#"
W={work}; F={compose}; P={name}
cp "$PONTOON" "$W/pontoon-cap" && setcap cap_net_admin=ep "$W/pontoon-cap" || exit 96
REAL=$(readlink -f "$(command -v iptables)")
cp "$REAL" "$W/multi"
mkdir "$W/planted"
printf '#!/bin/sh\ntouch %s/planted-ran\n' "$W" > "$W/planted/iptables"; chmod 755 "$W/planted/iptables"
printf '%s\n' '#!/bin/sh' \
  "{{ grep CapAmb /proc/\$\$/status; grep CapAmb /proc/\$PPID/status | sed s/CapAmb/ParentAmb/; echo \"env \$(tr '\\0' ' ' < /proc/\$\$/environ)\"; }} >> $W/log" \
  "exec $W/multi iptables \"\$@\"" > "$W/wrapper"
chmod 755 "$W/wrapper"
mount --bind "$W/wrapper" "$REAL" || exit 95
PATH="$W/planted:$PATH" LD_PRELOAD=/nonexistent.so setpriv --securebits +noroot,+noroot_locked \
  --inh-caps -all --ambient-caps -all -- "$W/pontoon-cap" -f "$F" -p "$P" network up > "$W/up.out" 2>&1
echo "up: $?"
grep -v LD_PRELOAD "$W/up.out"
"$W/multi" iptables -S | grep -c "^-N PONTOON-" | sed 's/^/chains: /'
test -e "$W/planted-ran" && echo "planted ran"
sort -u "$W/log"
"#,
        work = work.path().display(),
        compose = topology.compose().display(),
    );
    let output = in_netns(&script);
    for want in [
        "up: 0",
        "chains: 2",
        "CapAmb:\t0000000000001000",
        "ParentAmb:\t0000000000000000",
        "env LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin \n",
    ] {
        assert!(output.contains(want), "missing {want:?}\n{output}");
    }
    assert!(!output.contains("planted ran"), "{output}");
    assert!(!output.contains("LD_PRELOAD="), "{output}");
}
