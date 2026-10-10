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
use pontoon::network::{IFALIAS_MAX, alias, bridge, tap};
use pontoon::project::Project;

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
  lan: {subnet: 10.9.5.0/24}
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
        if let Some(master) = master {
            std::os::unix::fs::symlink(format!("../{master}"), dir.join("master")).unwrap();
        }
        if is_bridge {
            fs::create_dir(dir.join("bridge")).unwrap();
        }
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
fn internal_bridge_and_taps_lose_ipv6_before_coming_up() {
    let name = random_project();
    let topology = Topology::new(
        &name,
        &one_vm_on("lan", "{subnet: 10.9.3.0/24, internal: true}"),
    );
    let steps = plan_up(&topology.project, FakeSys::new().path(), &[], 1000).unwrap();
    for dev in [bridge(&name, "lan"), tap(&name, 0, "vm", 0)] {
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
        "{subnet: 10.9.4.0/24}",
        "{subnet: 10.9.4.0/24, internal: false}",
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
fn a_new_tap_is_owned_marked_and_attached_before_it_comes_up() {
    let name = random_project();
    let topology = Topology::new(&name, TWO_ON_LAN);
    let steps = plan_up(&topology.project, FakeSys::new().path(), &[], 4242).unwrap();
    let (br, tap_b) = (bridge(&name, "lan"), tap(&name, 1, "b", 0));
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
        .add(&tap(&name, 0, "a", 0), &ours, Some(&br), false)
        .add(&tap(&name, 1, "b", 0), &ours, Some("pbxxxx-dmz"), false);
    let steps = plan_up(&topology.project, sys.path(), &[], 0).unwrap();
    assert_eq!(steps, [Step::SetMaster(tap(&name, 1, "b", 0), br)]);
}

#[test]
fn network_up_refuses_interfaces_another_project_owns_before_changing_anything() {
    let name = random_project();
    let topology = Topology::new(&name, TWO_ON_LAN);
    let sys = FakeSys::new();
    sys.add(
        &tap(&name, 1, "b", 0),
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
    for subnet in ["10.9.6.16/28", "10.9.6.0/25", "10.9.6.0/31", "not-a-subnet"] {
        let topology = Topology::new(&name, &one_vm_on("wan", &format!("{{subnet: {subnet}}}")));
        let error = plan_up(&topology.project, FakeSys::new().path(), &[], 0).unwrap_err();
        assert!(error.to_string().contains(subnet), "{subnet}: {error}");
    }
    let topology = Topology::new(&name, &one_vm_on("wan", "{subnet: 10.9.6.128/25}"));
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
        error.contains(&format!("missing: {}", tap(&name, 1, "b", 0))),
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
        .add(&tap(&name, 0, "a", 0), &ours, Some(&br), false);
    check(&topology.project, &["a".to_owned()], sys.path()).unwrap();
    let error = check(&topology.project, &["b".to_owned()], sys.path())
        .unwrap_err()
        .to_string();
    assert!(
        error.contains(&format!("sudo pontoon -p {name} network up")),
        "{error}"
    );
    assert!(
        error.contains(&format!("missing: {}", tap(&name, 1, "b", 0))),
        "{error}"
    );
    assert!(!error.contains(&tap(&name, 0, "a", 0)), "{error}");
}

#[test]
fn launch_refuses_a_tap_on_another_bridge() {
    let name = random_project();
    let topology = Topology::new(&name, TWO_ON_LAN);
    let ours = topology.project.alias();
    let br = bridge(&name, "lan");
    let sys = FakeSys::new();
    sys.add(&br, &ours, None, true)
        .add(&tap(&name, 0, "a", 0), &ours, Some(&br), false)
        .add(&tap(&name, 1, "b", 0), &ours, Some("pbxxxx-dmz"), false);
    let error = check(&topology.project, &both(), sys.path())
        .unwrap_err()
        .to_string();
    assert!(error.contains("wrong bridge"), "{error}");
    assert!(
        error.contains(&format!(
            "{}: on pbxxxx-dmz, want {br}",
            tap(&name, 1, "b", 0)
        )),
        "{error}"
    );
    assert!(!error.contains(&tap(&name, 0, "a", 0)), "{error}");
}

#[test]
fn launch_refuses_a_tap_another_project_owns() {
    let name = random_project();
    let topology = Topology::new(&name, TWO_ON_LAN);
    let br = bridge(&name, "lan");
    let sys = FakeSys::new();
    sys.add(&br, &topology.project.alias(), None, true)
        .add(
            &tap(&name, 0, "a", 0),
            &topology.project.alias(),
            Some(&br),
            false,
        )
        .add(
            &tap(&name, 1, "b", 0),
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
        .add(&tap(&name, 0, "a", 0), &ours, Some(&br), false)
        .add(&tap(&name, 1, "b", 0), &ours, Some(&br), false);
    check(&topology.project, &both(), sys.path()).unwrap();
}

fn pontoon(compose: &Path, project: &str, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_pontoon"))
        .arg("-f")
        .arg(compose)
        .args(["-p", project])
        .args(args)
        .env_remove("SUDO_UID")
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
  lan: {{subnet: 10.9.7.0/24, internal: true}}
  wan: {{subnet: 10.9.8.0/24}}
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
        tap(&name, 0, "router", 0),
        tap(&name, 0, "router", 1),
        tap(&name, 1, "client", 0),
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
        client = tap(&name, 1, "client", 0),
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
