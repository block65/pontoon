//! The host side of a project's `host: true` networks: a bridge per network
//! and a TAP per VM interface on one, each carrying the project's alias.
//!
//! `network up` and `network down` change them, and the host rules
//! [`crate::egress`] makes, and need `CAP_NET_ADMIN`; so does a launch that
//! makes them itself, which it does when it has that capability. [`check`]
//! only reads sysfs, so `up` and `start` can run it before launching VMs.

use std::fmt;
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};

use crate::compose::attachments;
use crate::egress;
use crate::netlink::{self, Netlink, Request};
use crate::project::Project;
use crate::yaml::{Node, repr_str};

/// Where the kernel lists the host's interfaces.
pub const SYS_CLASS_NET: &str = "/sys/class/net";

/// The bit of an interface's sysfs `flags` set once it has been brought up.
// REASON: IFF_UP is 1, which fits either sign.
#[allow(clippy::cast_sign_loss)]
const IFF_UP: u32 = libc::IFF_UP as u32;

/// An interface as sysfs shows it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Iface {
    /// Its name.
    pub name: String,
    /// Its alias; empty when it has none.
    pub alias: String,
    /// The bridge it is enslaved to.
    pub master: Option<String>,
    /// Whether it is a bridge.
    pub bridge: bool,
    /// Whether it has been brought up.
    pub up: bool,
}

impl Iface {
    /// Interface `name` under `sys` (a `/sys/class/net`), if it exists.
    #[must_use]
    pub fn read(sys: &Path, name: &str) -> Option<Self> {
        let dir = sys.join(name);
        if !dir.exists() {
            return None;
        }
        let alias = std::fs::read_to_string(dir.join("ifalias")).unwrap_or_default();
        let master = std::fs::read_link(dir.join("master"))
            .ok()
            .and_then(|link| Some(link.file_name()?.to_string_lossy().into_owned()));
        let flags = std::fs::read_to_string(dir.join("flags"))
            .ok()
            .and_then(|flags| u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16).ok());
        Some(Self {
            name: name.to_owned(),
            alias: alias.trim_end_matches('\n').to_owned(),
            master,
            bridge: dir.join("bridge").is_dir(),
            up: flags.is_some_and(|flags| flags & IFF_UP != 0),
        })
    }

    /// Every interface under `sys`, by name.
    ///
    /// # Errors
    /// `sys` cannot be listed.
    pub fn list(sys: &Path) -> Result<Vec<Self>> {
        let mut names: Vec<String> = std::fs::read_dir(sys)
            .with_context(|| format!("cannot list {}", sys.display()))?
            .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
            .collect();
        names.sort();
        Ok(names
            .iter()
            .filter_map(|name| Self::read(sys, name))
            .collect())
    }
}

/// An IPv4 address with its prefix length, as `10.0.0.1/24`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    /// The address.
    pub address: Ipv4Addr,
    /// The prefix length, 0 to 32.
    pub prefix: u8,
}

impl Cidr {
    /// `ADDRESS/PREFIX`, the address need not be the network's.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let (address, prefix) = text.split_once('/')?;
        let prefix: u8 = prefix.parse().ok()?;
        (prefix <= 32).then_some(Self {
            address: address.parse().ok()?,
            prefix,
        })
    }

    fn mask(prefix: u8) -> u32 {
        u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0)
    }

    fn network_bits(self, prefix: u8) -> u32 {
        u32::from(self.address) & Self::mask(prefix)
    }

    /// The network itself, host bits cleared: `10.0.0.7/24` is `10.0.0.0/24`.
    #[must_use]
    pub fn network(self) -> Self {
        Self {
            address: Ipv4Addr::from(self.network_bits(self.prefix)),
            prefix: self.prefix,
        }
    }

    /// Whether the two networks share an address.
    #[must_use]
    pub fn overlaps(self, other: Self) -> bool {
        let shorter = self.prefix.min(other.prefix);
        self.network_bits(shorter) == other.network_bits(shorter)
    }

    /// The subnet's broadcast address: every host bit set.
    #[must_use]
    pub fn broadcast(self) -> Ipv4Addr {
        Ipv4Addr::from(self.network_bits(self.prefix) | !Self::mask(self.prefix))
    }

    /// Whether `address` lies in this network.
    #[must_use]
    pub fn contains(self, address: Ipv4Addr) -> bool {
        Self {
            address,
            prefix: 32,
        }
        .overlaps(self)
    }

    /// The host's address on a bridge for this subnet: the written address with
    /// its last octet 254, when that is a host address of the subnet.
    #[must_use]
    pub fn host_address(self) -> Option<Self> {
        let [a, b, c, _] = self.address.octets();
        let address = Ipv4Addr::new(a, b, c, 254);
        let host = Self {
            address,
            prefix: self.prefix,
        };
        let bits = u32::from(address);
        let network = self.network_bits(self.prefix);
        let broadcast = network | !Self::mask(self.prefix);
        (self.prefix <= 30 && host.overlaps(self) && bits != network && bits != broadcast)
            .then_some(host)
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.address, self.prefix)
    }
}

/// Addresses on other interfaces that would take routing for `subnet` away from `own`.
///
/// A broader overlapping prefix (a VPN's 10.0.0.0/8, say) is not a conflict:
/// the bridge's more specific route still wins. An equal or narrower one is,
/// which is what a second project on the same subnet produces.
#[must_use]
pub fn subnet_conflicts<'a>(
    subnet: Cidr,
    own: &str,
    addresses: &'a [(String, Cidr)],
) -> Vec<&'a (String, Cidr)> {
    addresses
        .iter()
        .filter(|(iface, cidr)| {
            iface != own && cidr.prefix >= subnet.prefix && cidr.overlaps(subnet)
        })
        .collect()
}

/// A host network's bridge.
#[derive(Debug, Clone, PartialEq)]
struct Bridge {
    network: String,
    name: String,
    internal: bool,
    /// Routed out through the host: `egress`, or an `allow`.
    egress: bool,
    subnet: Option<String>,
}

impl Bridge {
    /// Whether the host keeps IPv6 off it and its TAPs: an internal network
    /// gives the host no address on it, and an egress network forwards IPv4 only.
    fn no_ipv6(&self) -> bool {
        self.internal || self.egress
    }
}

/// A VM interface's TAP and the bridge it belongs on.
#[derive(Debug, Clone, PartialEq)]
struct Tap {
    vm: String,
    name: String,
    bridge: String,
    no_ipv6: bool,
}

fn bridges(project: &Project) -> Vec<Bridge> {
    project
        .compose
        .host_networks()
        .map(|network| {
            let cfg = project.compose.networks.get(network).and_then(Node::as_map);
            let field = |key: &str| {
                cfg.and_then(|cfg| cfg.get(key))
                    .filter(|value| value.truthy())
            };
            let flag = |key: &str| field(key).and_then(Node::as_bool) == Some(true);
            Bridge {
                network: network.to_owned(),
                name: project.bridge(network),
                internal: flag("internal"),
                // The one place that decides which networks are routed out.
                egress: project.compose.routed(network),
                subnet: field("subnet").map(Node::to_text),
            }
        })
        .collect()
}

fn taps(project: &Project) -> Vec<Tap> {
    let bridges = bridges(project);
    let mut out = Vec::new();
    for (vm, svc) in project.compose.services() {
        for (iface, (network, _)) in attachments(svc).enumerate() {
            let Some(bridge) = bridges.iter().find(|bridge| bridge.network == network) else {
                continue;
            };
            let Some(name) = project.tap(vm, iface) else {
                continue;
            };
            out.push(Tap {
                vm: vm.to_owned(),
                name,
                bridge: bridge.name.clone(),
                no_ipv6: bridge.no_ipv6(),
            });
        }
    }
    out
}

/// Interfaces with this project's names but another owner's alias.
///
/// Names carry only a 4-hex project hash, so two projects can map to the same
/// names; the alias is what tells them apart.
fn foreign(project: &Project, sys: &Path) -> Option<anyhow::Error> {
    let ours = project.alias();
    let names = bridges(project)
        .into_iter()
        .map(|bridge| bridge.name)
        .chain(taps(project).into_iter().map(|tap| tap.name));
    let found: Vec<Iface> = names
        .filter_map(|name| Iface::read(sys, &name))
        .filter(|iface| iface.alias != ours)
        .collect();
    if found.is_empty() {
        return None;
    }
    let mut lines = vec![
        "interfaces exist that belong to another pontoon project or were not made by pontoon:"
            .to_owned(),
    ];
    lines.extend(found.iter().map(|iface| {
        if iface.alias.is_empty() {
            format!("  {}: no pontoon alias", iface.name)
        } else {
            format!("  {}: alias {}", iface.name, repr_str(&iface.alias))
        }
    }));
    lines.push("  use a different project name (-p) or remove them".to_owned());
    Some(anyhow!(lines.join("\n")))
}

fn network_up_hint(project: &Project) -> String {
    format!(
        "run: sudo pontoon -p {} network up, or drop `host: true` from networks the host need not join",
        project.name
    )
}

/// Whether this process may change the host's interfaces: it holds
/// `CAP_NET_ADMIN`, as root or from pontoon's file capabilities.
#[must_use]
pub fn has_net_admin() -> bool {
    #[repr(C)]
    struct Header {
        version: u32,
        pid: i32,
    }
    const VERSION_3: u32 = 0x2008_0522;
    const CAP_NET_ADMIN: u32 = 12;
    let mut header = Header {
        version: VERSION_3,
        pid: 0,
    };
    let mut data = [0_u32; 6];
    // SAFETY: header and data are the version-3 layouts capget fills in.
    let rc = unsafe { libc::syscall(libc::SYS_capget, &raw mut header, data.as_mut_ptr()) };
    rc == 0 && data[0] & (1 << CAP_NET_ADMIN) != 0
}

/// Before launching `vms`: each of their TAPs exists and is on its network's
/// bridge, and none of the project's interfaces belongs to something else.
///
/// `sys` is `/sys/class/net`, or a tree laid out like it.
///
/// # Errors
/// A TAP of `vms` is missing or on the wrong bridge, or a project interface is owned by something else.
pub fn check(project: &Project, vms: &[String], sys: &Path) -> Result<()> {
    let taps: Vec<Tap> = taps(project)
        .into_iter()
        .filter(|tap| vms.contains(&tap.vm))
        .collect();
    let missing: Vec<&Tap> = taps
        .iter()
        .filter(|tap| !sys.join(&tap.name).exists())
        .collect();
    if !missing.is_empty() {
        let mut lines = vec![format!(
            "TAP interfaces not found — {}",
            network_up_hint(project)
        )];
        lines.extend(missing.iter().map(|tap| format!("  missing: {}", tap.name)));
        bail!(lines.join("\n"));
    }
    // Project-wide: a foreign alias on any of our names means the name hash collides with another project.
    if let Some(error) = foreign(project, sys) {
        return Err(error);
    }
    // A TAP's name carries its interface's place in its VM's networks, so reordering them can leave it on another network's bridge.
    let misplaced: Vec<String> = taps
        .iter()
        .filter_map(|tap| {
            let master = Iface::read(sys, &tap.name).and_then(|iface| iface.master);
            (master.as_deref() != Some(tap.bridge.as_str())).then(|| {
                let on = master.as_deref().unwrap_or("no bridge");
                format!("  {}: on {on}, want {}", tap.name, tap.bridge)
            })
        })
        .collect();
    if !misplaced.is_empty() {
        let hint = format!(
            "TAP interfaces on the wrong bridge — {}",
            network_up_hint(project)
        );
        bail!("{hint}\n{}", misplaced.join("\n"));
    }
    Ok(())
}

/// One change `network up` makes, in the order it makes them.
#[derive(Debug, Clone, PartialEq)]
pub enum Step {
    /// Create a bridge.
    CreateBridge(String),
    /// Create a persistent TAP the user with this uid may open.
    CreateTap(String, u32),
    /// Mark an interface as the project's.
    SetAlias(String, String),
    /// Keep the host from taking an IPv6 link-local address on an interface.
    DisableIpv6(String),
    /// Enslave an interface to a bridge.
    SetMaster(String, String),
    /// Bring an interface up.
    Up(String),
    /// Give an interface an address.
    AddAddress(String, Cidr),
    /// Remove an interface just created that could not be marked as the project's.
    Remove(String),
}

impl fmt::Display for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CreateBridge(name) => write!(f, "create bridge {name}"),
            Self::CreateTap(name, owner) => write!(f, "create TAP {name} for uid {owner}"),
            Self::SetAlias(name, _) => write!(f, "set the alias of {name}"),
            Self::DisableIpv6(name) => write!(f, "disable IPv6 on {name}"),
            Self::SetMaster(name, master) => write!(f, "attach {name} to {master}"),
            Self::Up(name) => write!(f, "bring {name} up"),
            Self::AddAddress(name, cidr) => write!(f, "add {cidr} to {name}"),
            Self::Remove(name) => write!(f, "remove {name}"),
        }
    }
}

/// What `network up` does to the host as `sys` and `addresses` show it, TAPs owned by `owner`.
///
/// Every check comes before any change, so a refusal leaves the host untouched.
/// An interface of the project's that a run which died midway left down, off
/// its bridge or without its address gets the steps it lacks; a finished one
/// gets none.
///
/// # Errors
/// An interface with this project's name belongs to something else, or the
/// subnet of a bridge without its address is unusable or already routed on
/// the host.
pub fn plan_up(
    project: &Project,
    sys: &Path,
    addresses: &[(String, Cidr)],
    owner: u32,
) -> Result<Vec<Step>> {
    if let Some(error) = foreign(project, sys) {
        return Err(error);
    }
    let alias = project.alias();
    let mut steps = Vec::new();
    // An internal network gives the host no address on it, IPv4 or IPv6, and
    // an egress network carries no IPv6: the bridge and its TAPs have IPv6
    // switched off before they come up, so no link-local address appears.
    let bridges = bridges(project);
    for bridge in &bridges {
        let existing = Iface::read(sys, &bridge.name);
        let has_address = addresses.iter().any(|(iface, _)| *iface == bridge.name);
        let host_address = match (&bridge.subnet, bridge.internal) {
            (Some(subnet), false) if !has_address => Some(host_address(bridge, subnet, addresses)?),
            _ => None,
        };
        if existing.is_none() {
            steps.push(Step::CreateBridge(bridge.name.clone()));
            steps.push(Step::SetAlias(bridge.name.clone(), alias.clone()));
        }
        // An interface that is up had its IPv6 switched off before it came
        // up; a network given egress after its bridge was made loses IPv6 now.
        let up = existing.as_ref().is_some_and(|iface| iface.up);
        if (!up && bridge.no_ipv6()) || (existing.is_some() && bridge.egress) {
            steps.push(Step::DisableIpv6(bridge.name.clone()));
        }
        if !up {
            steps.push(Step::Up(bridge.name.clone()));
        }
        if let Some(cidr) = host_address {
            steps.push(Step::AddAddress(bridge.name.clone(), cidr));
        }
    }
    for tap in taps(project) {
        let egress = bridges
            .iter()
            .any(|bridge| bridge.egress && bridge.name == tap.bridge);
        let existing = Iface::read(sys, &tap.name);
        if existing.is_none() {
            steps.push(Step::CreateTap(tap.name.clone(), owner));
            steps.push(Step::SetAlias(tap.name.clone(), alias.clone()));
        }
        let up = existing.as_ref().is_some_and(|iface| iface.up);
        if (!up && tap.no_ipv6) || (existing.is_some() && egress) {
            steps.push(Step::DisableIpv6(tap.name.clone()));
        }
        let on_bridge =
            existing.is_some_and(|iface| iface.master.as_deref() == Some(tap.bridge.as_str()));
        if !on_bridge {
            steps.push(Step::SetMaster(tap.name.clone(), tap.bridge));
        }
        if !up {
            steps.push(Step::Up(tap.name));
        }
    }
    Ok(steps)
}

/// The host's address on a non-internal bridge that has none, refusing a subnet routed elsewhere on the host.
fn host_address(bridge: &Bridge, subnet: &str, addresses: &[(String, Cidr)]) -> Result<Cidr> {
    let network = repr_str(&bridge.network);
    let cidr = Cidr::parse(subnet).ok_or_else(|| {
        anyhow!("network {network} subnet {subnet} is not an IPv4 ADDRESS/PREFIX")
    })?;
    let clashes = subnet_conflicts(cidr, &bridge.name, addresses);
    if !clashes.is_empty() {
        let mut lines = vec![format!(
            "network {network} subnet {subnet} is already routed on this host:"
        )];
        lines.extend(
            clashes
                .iter()
                .map(|(iface, other)| format!("  {iface}: {other}")),
        );
        lines.push(
            "  change the subnet, mark the network internal, or remove the other interface"
                .to_owned(),
        );
        bail!(lines.join("\n"));
    }
    cidr.host_address().ok_or_else(|| {
        anyhow!(
            "network {network} subnet {subnet} has no .254 address for the host — change the subnet or mark the network internal"
        )
    })
}

/// What `network down` removes: every interface carrying this project's alias,
/// whatever its name, TAPs before bridges.
#[must_use]
pub fn plan_down(project: &Project, ifaces: &[Iface]) -> Vec<String> {
    let ours = project.alias();
    let (bridges, others): (Vec<&Iface>, Vec<&Iface>) = ifaces
        .iter()
        .filter(|iface| iface.alias == ours)
        .partition(|iface| iface.bridge);
    others
        .into_iter()
        .chain(bridges)
        .map(|iface| iface.name.clone())
        .collect()
}

/// Every IPv4 address on the host, by interface name.
///
/// # Errors
/// The kernel refuses the address dump.
pub fn host_addresses(netlink: &mut Netlink) -> Result<Vec<(String, Cidr)>> {
    Ok(netlink
        .addresses()
        .context("cannot list the host's addresses")?
        .into_iter()
        .filter_map(|(index, address, prefix)| {
            Some((netlink::link_name(index)?, Cidr { address, prefix }))
        })
        .collect())
}

fn disable_ipv6(name: &str) -> io::Result<()> {
    match std::fs::write(format!("/proc/sys/net/ipv6/conf/{name}/disable_ipv6"), "1") {
        // A host without IPv6 has no such knob and nothing to switch off.
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

fn index_of(name: &str) -> io::Result<u32> {
    netlink::link_index(name).ok_or_else(|| io::Error::from_raw_os_error(libc::ENODEV))
}

fn apply(netlink: &mut Netlink, step: &Step) -> io::Result<()> {
    match step {
        Step::CreateBridge(name) => netlink.execute(&Request::new_bridge(name)),
        Step::CreateTap(name, owner) => netlink::create_tap(name, *owner),
        Step::SetAlias(name, alias) => netlink.execute(&Request::set_alias(name, alias)),
        Step::DisableIpv6(name) => disable_ipv6(name),
        Step::SetMaster(name, master) => {
            netlink.execute(&Request::set_master(name, index_of(master)?))
        }
        Step::Up(name) => netlink.execute(&Request::set_up(name)),
        Step::AddAddress(name, cidr) => netlink.execute(&Request::add_address(
            index_of(name)?,
            cidr.address,
            cidr.prefix,
        )),
        Step::Remove(name) => netlink.execute(&Request::delete_link(name)),
    }
}

/// Make each of `steps` with `apply`, reporting what was created or moved to `status`.
///
/// # Errors
/// The first step refused. A new interface refused its alias is removed
/// first: left unmarked, every later run would take it for someone else's.
fn carry_out(
    steps: &[Step],
    apply: &mut dyn FnMut(&Step) -> io::Result<()>,
    status: &mut impl Write,
) -> Result<()> {
    let mut created = Vec::new();
    for step in steps {
        if let Err(error) = apply(step) {
            if let Step::SetAlias(name, _) = step {
                let _ = apply(&Step::Remove(name.clone()));
            }
            return Err(refused(step, &error));
        }
        match step {
            Step::CreateBridge(name) => writeln!(status, "network up: created bridge {name}")?,
            Step::CreateTap(name, _) => {
                writeln!(status, "network up: created TAP {name}")?;
                created.push(name);
            }
            Step::SetMaster(name, master) if !created.contains(&name) => {
                writeln!(status, "network up: moved TAP {name} to bridge {master}")?;
            }
            _ => {}
        }
    }
    Ok(())
}

/// An error from a change to the host, saying so when the cause is missing privilege.
fn refused(what: &dyn fmt::Display, error: &io::Error) -> anyhow::Error {
    if matches!(error.raw_os_error(), Some(libc::EPERM | libc::EACCES)) {
        anyhow!("cannot {what}: {error} — network setup requires root; run with sudo")
    } else {
        anyhow!("cannot {what}: {error}")
    }
}

/// `pontoon network up`: create the project's bridges and TAPs, TAPs owned by
/// `owner`, move TAPs back to their bridges and finish any left half-made; with `iptables`, set up
/// egress as [`crate::egress`] describes. Status goes to `status`.
///
/// # Errors
/// A refusal from [`plan_up`], or the kernel or iptables refusing a change.
pub fn up(project: &Project, owner: u32, iptables: bool, status: &mut impl Write) -> Result<()> {
    let sys = Path::new(SYS_CLASS_NET);
    let mut netlink = Netlink::open().context("cannot open a netlink socket")?;
    let addresses = host_addresses(&mut netlink)?;
    let steps = plan_up(project, sys, &addresses, owner)?;
    carry_out(&steps, &mut |step| apply(&mut netlink, step), status)?;
    writeln!(status, "network up: bridges and TAPs ready")?;
    if iptables {
        egress_up(project, sys, &addresses, status)?;
    }
    Ok(())
}

/// The networks given egress, with their subnets.
fn egress_networks(project: &Project) -> Result<Vec<egress::Network>> {
    bridges(project)
        .into_iter()
        .filter(|bridge| bridge.egress)
        .map(|bridge| {
            let subnet = bridge.subnet.as_deref().unwrap_or_default();
            let subnet = Cidr::parse(subnet).ok_or_else(|| {
                anyhow!(
                    "network {} subnet {subnet} is not an IPv4 ADDRESS/PREFIX",
                    repr_str(&bridge.network)
                )
            })?;
            Ok(egress::Network {
                internet: project.compose.network_flag(&bridge.network, "egress"),
                allow: project.compose.allowed(&bridge.network)?.opened,
                bridge: bridge.name,
                subnet,
            })
        })
        .collect()
}

/// Forwarding on and the project's egress rules in place; with no egress
/// network, any left from an earlier `up` removed.
fn egress_up(
    project: &Project,
    sys: &Path,
    addresses: &[(String, Cidr)],
    status: &mut impl Write,
) -> Result<()> {
    let networks = egress_networks(project)?;
    let mut ipt = egress::HostIptables::new();
    if networks.is_empty() {
        // A project that never asked for egress must not need iptables to come up.
        match egress::down(&mut ipt, &project.name) {
            Ok(removed) => {
                for chain in removed {
                    writeln!(status, "network up: removed iptables chain {chain}")?;
                }
            }
            Err(error) => writeln!(
                status,
                "network up: warning: cannot check for egress rules left by an earlier up: {error}"
            )?,
        }
        return Ok(());
    }
    if egress::enable_forwarding(Path::new(egress::IP_FORWARD))
        .map_err(|error| refused(&"turn on IPv4 forwarding", &error))?
    {
        writeln!(status, "network up: turned on IPv4 forwarding")?;
    }
    let routes = std::fs::read_to_string(egress::ROUTES)
        .with_context(|| format!("cannot read {}", egress::ROUTES))?;
    let uplinks = egress::uplinks(&routes, &|iface| egress::made_by_pontoon(sys, iface));
    egress::up(
        &mut ipt,
        &project.name,
        &networks,
        &uplinks,
        &egress::denied(
            &addresses
                .iter()
                .filter(|(iface, _)| !egress::made_by_pontoon(sys, iface))
                .cloned()
                .collect::<Vec<_>>(),
        ),
    )?;
    egress::report(&networks, &uplinks, status)?;
    Ok(())
}

/// The project's egress rules removed. Failing to look for them fails only a
/// project that has egress networks, so one that never had any needs no iptables.
fn egress_down(project: &Project, status: &mut impl Write) -> Result<()> {
    let mut ipt = egress::HostIptables::new();
    match egress::down(&mut ipt, &project.name) {
        Ok(removed) => {
            for chain in removed {
                writeln!(status, "network down: removed iptables chain {chain}")?;
            }
            Ok(())
        }
        Err(error) if egress_networks(project).is_ok_and(|nets| nets.is_empty()) => {
            writeln!(
                status,
                "network down: warning: cannot check for egress rules: {error}"
            )?;
            Ok(())
        }
        Err(error) => Err(error),
    }
}

/// `pontoon network down`: with `iptables`, remove the project's egress
/// rules; then remove every interface carrying the project's alias.
///
/// # Errors
/// iptables or the kernel refusing a removal; the other interfaces are still attempted.
pub fn down(project: &Project, iptables: bool, status: &mut impl Write) -> Result<()> {
    if iptables {
        egress_down(project, status)?;
    }
    let names = plan_down(project, &Iface::list(Path::new(SYS_CLASS_NET))?);
    if names.is_empty() {
        writeln!(status, "network down: no interfaces to remove")?;
        return Ok(());
    }
    let mut netlink = Netlink::open().context("cannot open a netlink socket")?;
    let mut failures = Vec::new();
    for name in &names {
        match netlink.execute(&Request::delete_link(name)) {
            Ok(()) => writeln!(status, "network down: removed {name}")?,
            // Gone already: another `network down` removed it.
            Err(error) if error.raw_os_error() == Some(libc::ENODEV) => {}
            Err(error) => failures.push(refused(&format!("remove {name}"), &error).to_string()),
        }
    }
    if !failures.is_empty() {
        bail!(failures.join("\n"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cidr(text: &str) -> Cidr {
        Cidr::parse(text).unwrap()
    }

    fn conflicts(subnet: &str, addresses: &[(&str, &str)]) -> Vec<(String, Cidr)> {
        let addresses: Vec<(String, Cidr)> = addresses
            .iter()
            .map(|(iface, text)| ((*iface).to_owned(), cidr(text)))
            .collect();
        subnet_conflicts(cidr(subnet), "pbabcd-lan", &addresses)
            .into_iter()
            .cloned()
            .collect()
    }

    #[test]
    fn an_interface_refused_its_alias_is_removed_and_nothing_follows() {
        let alias = "pontoon p /x/pontoon.yml".to_owned();
        let steps = [
            Step::CreateBridge("pbabcd-lan".to_owned()),
            Step::SetAlias("pbabcd-lan".to_owned(), alias),
            Step::Up("pbabcd-lan".to_owned()),
        ];
        let mut applied = Vec::new();
        let error = carry_out(
            &steps,
            &mut |step| {
                applied.push(step.clone());
                match step {
                    Step::SetAlias(..) => Err(io::Error::from_raw_os_error(libc::ENOMEM)),
                    _ => Ok(()),
                }
            },
            &mut Vec::new(),
        )
        .unwrap_err();
        assert!(error.to_string().contains("set the alias"), "{error}");
        assert_eq!(
            applied[2..],
            [Step::Remove("pbabcd-lan".to_owned())],
            "{applied:#?}"
        );
    }

    #[test]
    fn broader_overlap_is_not_a_conflict() {
        // A VPN's /8 loses to the bridge's more specific route.
        assert_eq!(conflicts("10.10.0.0/24", &[("wg0", "10.1.2.3/8")]), []);
    }

    #[test]
    fn disjoint_subnet_is_not_a_conflict() {
        assert_eq!(conflicts("10.10.0.0/24", &[("eth0", "10.10.1.5/24")]), []);
        assert_eq!(conflicts("0.0.0.0/0", &[("eth0", "10.10.1.5/24")]).len(), 1);
    }

    #[test]
    fn cidr_parsing_refuses_what_is_not_one() {
        for bad in [
            "10.0.0.0",
            "10.0.0.0/33",
            "10.0.0/24",
            "10.0.0.0/-1",
            "::/0",
            "/24",
        ] {
            assert_eq!(Cidr::parse(bad), None, "{bad}");
        }
        assert_eq!(cidr("10.0.0.7/32").to_string(), "10.0.0.7/32");
    }

    #[test]
    fn the_host_address_is_254_within_the_subnet() {
        let host = |text: &str| cidr(text).host_address().map(|c| c.to_string());
        assert_eq!(host("10.9.4.0/24").as_deref(), Some("10.9.4.254/24"));
        assert_eq!(host("10.9.0.0/16").as_deref(), Some("10.9.0.254/16"));
        assert_eq!(host("10.9.4.128/25").as_deref(), Some("10.9.4.254/25"));
        assert_eq!(host("10.9.4.0/25"), None);
        assert_eq!(host("10.9.4.16/28"), None);
        assert_eq!(host("10.9.4.240/28").as_deref(), Some("10.9.4.254/28"));
        assert_eq!(host("10.9.4.252/30").as_deref(), Some("10.9.4.254/30"));
        assert_eq!(host("10.9.4.254/31"), None);
    }
}
