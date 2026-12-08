//! Internet egress for networks that ask for it: IPv4 forwarding on, and
//! iptables rules in the project's own chains.
//!
//! A project has three chains, each jumped to from the top of a built-in one:
//! `PONTOON-FWD-<hash>` from filter FORWARD, `PONTOON-IN-<hash>` from filter
//! INPUT and `PONTOON-NAT-<hash>` from nat POSTROUTING. `network up` rebuilds
//! them from the topology; `network down` removes the jumps and the chains and
//! nothing else. A jump from FORWARD runs before Docker's DROP policy, since
//! Docker's own FORWARD rules match only its interfaces, so DOCKER-USER is
//! left to its owner.
//!
//! An egress network's VMs reach only public IPv4 destinations, and the TCP
//! destinations its `allow` lists, through the interfaces the host's default
//! routes leave by, masqueraded; a network with `allow` alone reaches only those. Everything else
//! they send through or to the host is dropped, and nothing reaches them that
//! is not a reply. IPv6 is not forwarded: its bridge and TAPs have IPv6 off.

use std::fmt::Write as _;
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Result, anyhow, bail};

use crate::hostnet::{Cidr, Iface};
use crate::network::{self, ALIAS_PREFIX};
use crate::yaml::repr_str;

/// Set to `false` and pontoon leaves the host's iptables and `ip_forward` alone.
pub const ENV_IPTABLES: &str = "PONTOON_IPTABLES";

/// Where the kernel keeps IPv4 forwarding on or off.
pub const IP_FORWARD: &str = "/proc/sys/net/ipv4/ip_forward";

/// The host's IPv4 main routing table.
pub const ROUTES: &str = "/proc/net/route";

/// Destinations no egress network reaches, besides the host's own networks:
/// "this network", RFC 1918, CGNAT, loopback, link-local, multicast and reserved.
pub const PRIVATE: [&str; 9] = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
];

/// Whether `network up` manages host rules, from [`ENV_IPTABLES`].
///
/// # Errors
/// A value other than true, false, 1 or 0.
pub fn enabled(value: Option<&str>) -> Result<bool> {
    match value.filter(|value| !value.is_empty()) {
        None | Some("true" | "1") => Ok(true),
        Some("false" | "0") => Ok(false),
        Some(other) => bail!(
            "{ENV_IPTABLES} must be true or false, got {}",
            repr_str(other)
        ),
    }
}

/// A destination a network's `allow` opens: TCP to `port` on `dest`, which
/// may be a private one [`PRIVATE`] otherwise denies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Allow {
    /// The address or network, host bits cleared.
    pub dest: Cidr,
    /// The TCP port.
    pub port: u16,
}

impl Allow {
    /// `ADDRESS:PORT` or `ADDRESS/PREFIX:PORT`.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let (dest, port) = text.rsplit_once(':')?;
        let dest = if dest.contains('/') {
            Cidr::parse(dest)?
        } else {
            Cidr {
                address: dest.parse().ok()?,
                prefix: 32,
            }
        };
        let port: u16 = port.parse().ok().filter(|port| *port != 0)?;
        Some(Self {
            dest: dest.network(),
            port,
        })
    }

    /// Whether a flow to `address`:`port` is one this opens.
    #[must_use]
    pub fn admits(self, address: std::net::Ipv4Addr, port: u16) -> bool {
        self.port == port && self.dest.contains(address)
    }
}

impl std::fmt::Display for Allow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.dest.prefix == 32 {
            write!(f, "{}:{}", self.dest.address, self.port)
        } else {
            write!(f, "{}:{}", self.dest, self.port)
        }
    }
}

/// An entry of a network's `allow` as written: a host by address,
/// network or name, and a TCP port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowEntry {
    /// The address or network, or the name the host's resolver turns into addresses.
    pub host: AllowHost,
    /// The TCP port.
    pub port: u16,
}

/// What an [`AllowEntry`] names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AllowHost {
    /// An address (`/32`) or a network.
    Net(Cidr),
    /// A DNS name, resolved on the host: it may be one only the host's resolver knows.
    Name(String),
}

impl AllowEntry {
    /// `ADDRESS:PORT`, `ADDRESS/PREFIX:PORT` or `NAME:PORT`.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let (host, port) = text.rsplit_once(':')?;
        let port: u16 = port.parse().ok().filter(|port| *port != 0)?;
        let host = if let Some(allow) = Allow::parse(text) {
            AllowHost::Net(allow.dest)
        } else if is_dns_name(host) {
            AllowHost::Name(host.to_ascii_lowercase())
        } else {
            return None;
        };
        Some(Self { host, port })
    }

    /// The destinations it opens, a name's from the host's resolver now:
    /// its IPv4 addresses each and the name.
    ///
    /// # Errors
    /// A name the host cannot resolve to an IPv4 address.
    pub fn resolve(&self) -> Result<(Vec<Allow>, Option<&str>)> {
        match &self.host {
            AllowHost::Net(dest) => Ok((
                vec![Allow {
                    dest: *dest,
                    port: self.port,
                }],
                None,
            )),
            AllowHost::Name(name) => {
                use std::net::ToSocketAddrs as _;
                let mut addresses: Vec<std::net::Ipv4Addr> = (name.as_str(), self.port)
                    .to_socket_addrs()
                    .map_err(|error| anyhow!("cannot resolve {name}: {error}"))?
                    .filter_map(|addr| match addr.ip() {
                        std::net::IpAddr::V4(address) => Some(address),
                        std::net::IpAddr::V6(_) => None,
                    })
                    .collect();
                addresses.sort_unstable();
                addresses.dedup();
                if addresses.is_empty() {
                    bail!("{name} has no IPv4 address");
                }
                Ok((
                    addresses
                        .into_iter()
                        .map(|address| Allow {
                            dest: Cidr {
                                address,
                                prefix: 32,
                            },
                            port: self.port,
                        })
                        .collect(),
                    Some(name),
                ))
            }
        }
    }
}

/// Whether `text` is a DNS name: dot-separated labels of letters, digits and
/// hyphens, none starting or ending with a hyphen, with a letter somewhere
/// so an address that does not parse is not taken for a name.
fn is_dns_name(text: &str) -> bool {
    let text = text.strip_suffix('.').unwrap_or(text);
    !text.is_empty()
        && text.len() <= 253
        && text.bytes().any(|byte| byte.is_ascii_alphabetic())
        && text.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

/// What a network's `allow` opens, its names resolved by the host.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Resolved {
    /// The destinations, each once.
    pub opened: Vec<Allow>,
    /// Each name, with the addresses it resolved to.
    pub names: Vec<(String, Vec<Cidr>)>,
}

/// What `entries` open, names resolved by the host now.
///
/// # Errors
/// A name the host cannot resolve.
pub fn resolve_all(entries: &[AllowEntry]) -> Result<Resolved> {
    let mut opened = Vec::new();
    let mut names: Vec<(String, Vec<Cidr>)> = Vec::new();
    for entry in entries {
        let (allows, name) = entry.resolve()?;
        if let Some(name) = name
            && !names.iter().any(|(known, _)| known == name)
        {
            names.push((
                name.to_owned(),
                allows.iter().map(|allow| allow.dest).collect(),
            ));
        }
        for allow in allows {
            if !opened.contains(&allow) {
                opened.push(allow);
            }
        }
    }
    Ok(Resolved { opened, names })
}

/// A network routed through the host: its bridge and subnet, and what its
/// VMs reach there.
#[derive(Debug, Clone, PartialEq)]
pub struct Network {
    /// The host bridge.
    pub bridge: String,
    /// The subnet its VMs' addresses come from.
    pub subnet: Cidr,
    /// Public destinations, from `egress: true`.
    pub internet: bool,
    /// The destinations its `allow` opens, ahead of every denial.
    pub allow: Vec<Allow>,
}

/// A built-in chain a project's chain hangs off.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Hook {
    /// filter FORWARD: what VMs send through the host, and its replies.
    Forward,
    /// filter INPUT: what VMs send to the host itself.
    Input,
    /// nat POSTROUTING: masquerade out of the uplinks.
    Nat,
}

impl Hook {
    /// Every hook, in the order `up` builds them.
    pub const ALL: [Self; 3] = [Self::Forward, Self::Input, Self::Nat];

    fn table(self) -> &'static str {
        match self {
            Self::Forward | Self::Input => "filter",
            Self::Nat => "nat",
        }
    }

    fn parent(self) -> &'static str {
        match self {
            Self::Forward => "FORWARD",
            Self::Input => "INPUT",
            Self::Nat => "POSTROUTING",
        }
    }

    /// The project's chain on this hook.
    #[must_use]
    pub fn chain(self, project: &str) -> String {
        let kind = match self {
            Self::Forward => "FWD",
            Self::Input => "IN",
            Self::Nat => "NAT",
        };
        network::chain(project, kind)
    }
}

fn words(text: &str) -> Vec<String> {
    text.split_whitespace().map(str::to_owned).collect()
}

/// The rules of a project's chain on `hook`, each the arguments after `-A CHAIN`.
///
/// `uplinks` are the interfaces egress may leave by; `deny` are destinations
/// it may not reach, checked before them.
#[must_use]
pub fn rules(
    hook: Hook,
    networks: &[Network],
    uplinks: &[String],
    deny: &[Cidr],
) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    for net in networks {
        let (br, subnet) = (&net.bridge, net.subnet.network());
        match hook {
            Hook::Forward => {
                // Frames between two VMs on the bridge reach FORWARD only under
                // br_netfilter; they stay with whatever the host does to them.
                out.push(words(&format!("-i {br} -o {br} -j RETURN")));
                out.push(words(&format!(
                    "-o {br} -d {subnet} -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"
                )));
                out.push(words(&format!("-o {br} -j DROP")));
                // Keyed on the bridge a frame came in by, which a VM on
                // another network cannot choose, not on its source address.
                for allow in &net.allow {
                    for uplink in uplinks {
                        out.push(words(&format!(
                            "-i {br} -s {subnet} -d {} -o {uplink} -p tcp --dport {} -j ACCEPT",
                            allow.dest, allow.port
                        )));
                    }
                }
                if net.internet {
                    for dest in deny {
                        out.push(words(&format!("-i {br} -d {} -j DROP", dest.network())));
                    }
                    for uplink in uplinks {
                        out.push(words(&format!("-i {br} -s {subnet} -o {uplink} -j ACCEPT")));
                    }
                }
                out.push(words(&format!("-i {br} -j DROP")));
            }
            Hook::Input => {
                out.push(words(&format!(
                    "-i {br} -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN"
                )));
                out.push(words(&format!("-i {br} -j DROP")));
            }
            Hook::Nat => {
                for uplink in uplinks {
                    out.push(words(&format!("-s {subnet} -o {uplink} -j MASQUERADE")));
                }
            }
        }
    }
    out
}

/// Destinations egress is denied: [`PRIVATE`], then the network of each of `host_addresses`.
#[must_use]
pub fn denied(host_addresses: &[(String, Cidr)]) -> Vec<Cidr> {
    let mut out: Vec<Cidr> = PRIVATE
        .iter()
        .filter_map(|text| Cidr::parse(text))
        .collect();
    for (_, cidr) in host_addresses {
        let net = cidr.network();
        if !out.contains(&net) {
            out.push(net);
        }
    }
    out
}

/// The interfaces the default routes in `routes` (as [`ROUTES`] lists them)
/// leave by, other than those `pontoon` says are its own.
#[must_use]
pub fn uplinks(routes: &str, pontoons: &dyn Fn(&str) -> bool) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in routes.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [iface, destination, _, _, _, _, _, mask, ..] = fields[..] else {
            continue;
        };
        if destination == "00000000"
            && mask == "00000000"
            && !pontoons(iface)
            && !out.iter().any(|known| known == iface)
        {
            out.push(iface.to_owned());
        }
    }
    out
}

/// Whether `iface` carries a pontoon alias, any project's.
#[must_use]
pub fn made_by_pontoon(sys: &Path, iface: &str) -> bool {
    Iface::read(sys, iface).is_some_and(|iface| {
        iface.alias == ALIAS_PREFIX || iface.alias.starts_with(&format!("{ALIAS_PREFIX} "))
    })
}

/// Turn IPv4 forwarding on at `path`; whether it was off.
///
/// # Errors
/// The file cannot be read or written.
pub fn enable_forwarding(path: &Path) -> io::Result<bool> {
    if std::fs::read_to_string(path)?.trim() == "1" {
        return Ok(false);
    }
    std::fs::write(path, "1")?;
    Ok(true)
}

/// How iptables finished.
#[derive(Debug, Clone, PartialEq)]
pub struct Exit {
    /// Its exit status.
    pub code: i32,
    /// What it wrote to stderr.
    pub stderr: String,
}

/// Something that runs iptables.
pub trait Iptables {
    /// Run iptables with `args`.
    ///
    /// # Errors
    /// It cannot be started; [`io::ErrorKind::NotFound`] when it is not installed.
    fn run(&mut self, args: &[String]) -> io::Result<Exit>;
}

/// The directories `iptables` is looked for in, in order. `PATH` is not: the
/// installed pontoon carries `CAP_NET_ADMIN` for whoever may run it, so the
/// program it hands that capability to is never the caller's choice.
pub const TRUSTED_DIRS: [&str; 4] = ["/usr/sbin", "/usr/bin", "/sbin", "/bin"];

/// The whole environment iptables runs with; nothing of pontoon's caller's
/// reaches it, `LD_PRELOAD` included, which ambient capabilities do not make
/// the loader ignore.
pub const CHILD_ENV: [(&str, &str); 2] =
    [("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"), ("LC_ALL", "C")];

/// The first `iptables` in `dirs` that is an executable file no group or
/// other user may write, symlinks followed.
#[must_use]
pub fn find_iptables(dirs: &[&str]) -> Option<PathBuf> {
    dirs.iter()
        .map(|dir| Path::new(dir).join("iptables"))
        .find(|path| {
            std::fs::metadata(path).is_ok_and(|meta| {
                let mode = meta.permissions().mode();
                meta.is_file() && mode & 0o111 != 0 && mode & 0o022 == 0
            })
        })
}

/// The host's `iptables`, from [`TRUSTED_DIRS`].
#[derive(Debug)]
pub struct HostIptables {
    program: Option<PathBuf>,
}

impl HostIptables {
    /// The first trusted `iptables`, if there is one.
    #[must_use]
    pub fn new() -> Self {
        Self::at(find_iptables(&TRUSTED_DIRS))
    }

    /// The `iptables` at `program`; `None` when there is none.
    #[must_use]
    pub fn at(program: Option<PathBuf>) -> Self {
        Self { program }
    }
}

impl Default for HostIptables {
    fn default() -> Self {
        Self::new()
    }
}

impl Iptables for HostIptables {
    fn run(&mut self, args: &[String]) -> io::Result<Exit> {
        let Some(program) = &self.program else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("no iptables in {}", TRUSTED_DIRS.join(", ")),
            ));
        };
        let mut command = Command::new(program);
        command
            .arg("-w")
            .args(args)
            .env_clear()
            .envs(CHILD_ENV)
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(Stdio::null());
        // SAFETY: the hook runs between fork and exec and makes only the
        // async-signal-safe capget, capset and prctl calls, on stack memory.
        unsafe {
            command.pre_exec(|| {
                pass_net_admin_on();
                Ok(())
            });
        }
        let output = command.output()?;
        Ok(Exit {
            code: output.status.code().unwrap_or(-1),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        })
    }
}

/// In the child about to exec iptables: keep `CAP_NET_ADMIN` across the exec
/// when it is permitted, as it is when pontoon has it from its file rather
/// than from root, and exec would otherwise drop it. Only that child's sets
/// change; pontoon's own never do. Best effort: when it fails, iptables
/// reports the missing privilege.
fn pass_net_admin_on() {
    #[repr(C)]
    struct Header {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Data {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    const VERSION_3: u32 = 0x2008_0522;
    const CAP_NET_ADMIN: u32 = 12;
    let mut header = Header {
        version: VERSION_3,
        pid: 0,
    };
    let mut data = [Data::default(); 2];
    let bit = 1 << CAP_NET_ADMIN;
    // SAFETY: header and data are the version-3 layouts capget and capset take.
    unsafe {
        if libc::syscall(libc::SYS_capget, &raw mut header, data.as_mut_ptr()) != 0
            || data[0].permitted & bit == 0
        {
            return;
        }
        data[0].inheritable |= bit;
        if libc::syscall(libc::SYS_capset, &raw mut header, data.as_ptr()) != 0 {
            return;
        }
        libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_RAISE,
            libc::c_ulong::from(CAP_NET_ADMIN),
            0,
            0,
        );
    }
}

fn args(hook: Hook, rest: &str, chain: &str) -> Vec<String> {
    let mut out = vec!["-t".to_owned(), hook.table().to_owned()];
    out.extend(words(
        &rest
            .replace("{chain}", chain)
            .replace("{parent}", hook.parent()),
    ));
    out
}

fn failed(args: &[String], exit: &Exit) -> anyhow::Error {
    let mut message = format!("iptables {} failed (exit {})", args.join(" "), exit.code);
    if !exit.stderr.is_empty() {
        let _ = write!(message, ": {}", exit.stderr);
    }
    if exit.stderr.contains("Permission denied") {
        message.push_str(" — network setup requires root; run with sudo");
    }
    anyhow!(message)
}

fn not_installed(error: &io::Error) -> anyhow::Error {
    anyhow!(
        "cannot run iptables: {error} — install iptables, or set {ENV_IPTABLES}=false to leave the host's rules alone (no egress)"
    )
}

/// A yes-or-no question to iptables: exit 0 is yes, 1 is no.
fn ask(ipt: &mut dyn Iptables, args: &[String]) -> Result<bool> {
    let exit = ipt.run(args).map_err(|error| not_installed(&error))?;
    match exit.code {
        0 => Ok(true),
        1 => Ok(false),
        _ => Err(failed(args, &exit)),
    }
}

fn change(ipt: &mut dyn Iptables, args: &[String]) -> Result<()> {
    let exit = ipt.run(args).map_err(|error| not_installed(&error))?;
    if exit.code == 0 {
        Ok(())
    } else {
        Err(failed(args, &exit))
    }
}

/// Build the project's chains for `networks` and hook them in, replacing what
/// they held; with no networks, remove them as [`down`] does.
///
/// Each chain is filled before its jump goes in, so no half-built chain is in force.
///
/// # Errors
/// iptables is missing or refuses a change.
pub fn up(
    ipt: &mut dyn Iptables,
    project: &str,
    networks: &[Network],
    uplinks: &[String],
    deny: &[Cidr],
) -> Result<()> {
    if networks.is_empty() {
        down(ipt, project)?;
        return Ok(());
    }
    for hook in Hook::ALL {
        let chain = hook.chain(project);
        if ask(ipt, &args(hook, "-S {chain}", &chain))? {
            change(ipt, &args(hook, "-F {chain}", &chain))?;
        } else {
            change(ipt, &args(hook, "-N {chain}", &chain))?;
        }
        for rule in rules(hook, networks, uplinks, deny) {
            let mut append = args(hook, "-A {chain}", &chain);
            append.extend(rule);
            change(ipt, &append)?;
        }
        if !ask(ipt, &args(hook, "-C {parent} -j {chain}", &chain))? {
            change(ipt, &args(hook, "-I {parent} 1 -j {chain}", &chain))?;
        }
    }
    Ok(())
}

/// Remove the project's chains and the jumps to them; the chains removed.
/// No iptables installed means none to remove.
///
/// # Errors
/// iptables refuses a removal.
pub fn down(ipt: &mut dyn Iptables, project: &str) -> Result<Vec<String>> {
    let mut removed = Vec::new();
    for hook in Hook::ALL {
        let chain = hook.chain(project);
        let probe = args(hook, "-S {chain}", &chain);
        let exists = match ipt.run(&probe) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(removed),
            Err(error) => return Err(not_installed(&error)),
            Ok(exit) if exit.code == 0 => true,
            Ok(exit) if exit.code == 1 => false,
            Ok(exit) => return Err(failed(&probe, &exit)),
        };
        if !exists {
            continue;
        }
        // A jump inserted twice, by hand or by two racing `up`s, is removed too.
        while ask(ipt, &args(hook, "-C {parent} -j {chain}", &chain))? {
            change(ipt, &args(hook, "-D {parent} -j {chain}", &chain))?;
        }
        change(ipt, &args(hook, "-F {chain}", &chain))?;
        change(ipt, &args(hook, "-X {chain}", &chain))?;
        removed.push(format!("{} {chain}", hook.table()));
    }
    Ok(removed)
}

/// Report what [`up`] set up, one line per network.
///
/// # Errors
/// `status` cannot be written.
pub fn report(networks: &[Network], uplinks: &[String], status: &mut impl Write) -> io::Result<()> {
    for net in networks {
        if uplinks.is_empty() {
            writeln!(
                status,
                "network up: egress on {} blocked: the host has no default route; run network up again once it has one",
                net.bridge
            )?;
        } else {
            writeln!(
                status,
                "network up: egress on {} to public IPv4 via {}",
                net.bridge,
                uplinks.join(", ")
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    /// iptables as a map of chains to rules, each table's built-in chains present.
    #[derive(Default)]
    struct Fake {
        chains: BTreeMap<(String, String), Vec<String>>,
        calls: Vec<String>,
        missing: bool,
    }

    impl Fake {
        fn new() -> Self {
            let mut fake = Self::default();
            for (table, chain) in [
                ("filter", "INPUT"),
                ("filter", "FORWARD"),
                ("filter", "OUTPUT"),
                ("nat", "POSTROUTING"),
            ] {
                fake.chains
                    .insert((table.to_owned(), chain.to_owned()), Vec::new());
            }
            // Docker's, which pontoon must leave as it is.
            fake.chains.insert(
                ("filter".to_owned(), "DOCKER-USER".to_owned()),
                vec!["-j RETURN".to_owned()],
            );
            fake.rules("filter", "FORWARD")
                .push("-j DOCKER-USER".to_owned());
            fake
        }

        fn rules(&mut self, table: &str, chain: &str) -> &mut Vec<String> {
            self.chains
                .get_mut(&(table.to_owned(), chain.to_owned()))
                .unwrap()
        }

        fn exit(code: i32) -> Exit {
            Exit {
                code,
                stderr: String::new(),
            }
        }
    }

    impl Iptables for Fake {
        fn run(&mut self, args: &[String]) -> io::Result<Exit> {
            if self.missing {
                return Err(io::ErrorKind::NotFound.into());
            }
            self.calls.push(args.join(" "));
            let [flag, table, op, chain, rest @ ..] = args else {
                return Ok(Fake::exit(2));
            };
            assert_eq!(flag, "-t");
            let key = (table.clone(), chain.clone());
            let exists = self.chains.contains_key(&key);
            match op.as_str() {
                "-N" if exists => Ok(Fake::exit(1)),
                "-N" => {
                    self.chains.insert(key, Vec::new());
                    Ok(Fake::exit(0))
                }
                _ if !exists => Ok(Fake::exit(if op == "-S" { 1 } else { 2 })),
                "-S" => Ok(Fake::exit(0)),
                "-F" => {
                    self.chains.get_mut(&key).unwrap().clear();
                    Ok(Fake::exit(0))
                }
                "-X" => {
                    let target = format!("-j {chain}");
                    if self.chains.values().flatten().any(|rule| *rule == target)
                        || !self.chains[&key].is_empty()
                    {
                        return Ok(Fake::exit(4));
                    }
                    self.chains.remove(&key);
                    Ok(Fake::exit(0))
                }
                "-A" => {
                    self.chains.get_mut(&key).unwrap().push(rest.join(" "));
                    Ok(Fake::exit(0))
                }
                "-I" => {
                    let [position, rule @ ..] = rest else {
                        return Ok(Fake::exit(2));
                    };
                    let index = position.parse::<usize>().unwrap() - 1;
                    self.chains
                        .get_mut(&key)
                        .unwrap()
                        .insert(index, rule.join(" "));
                    Ok(Fake::exit(0))
                }
                "-C" | "-D" => {
                    let rule = rest.join(" ");
                    let rules = self.chains.get_mut(&key).unwrap();
                    let Some(index) = rules.iter().position(|r| *r == rule) else {
                        return Ok(Fake::exit(1));
                    };
                    if op == "-D" {
                        rules.remove(index);
                    }
                    Ok(Fake::exit(0))
                }
                _ => Ok(Fake::exit(2)),
            }
        }
    }

    fn cidr(text: &str) -> Cidr {
        Cidr::parse(text).unwrap()
    }

    fn lan() -> Vec<Network> {
        vec![Network {
            bridge: "pbabcd-lan".to_owned(),
            subnet: cidr("10.9.8.0/24"),
            internet: true,
            allow: Vec::new(),
        }]
    }

    fn eth0() -> Vec<String> {
        vec!["eth0".to_owned()]
    }

    const PROJECT: &str = "demo";

    #[test]
    fn forward_rules_admit_replies_and_send_only_public_traffic_out_the_uplink() {
        let rules: Vec<String> = rules(Hook::Forward, &lan(), &eth0(), &[cidr("10.0.0.0/8")])
            .iter()
            .map(|rule| rule.join(" "))
            .collect();
        assert_eq!(
            rules,
            [
                "-i pbabcd-lan -o pbabcd-lan -j RETURN",
                "-o pbabcd-lan -d 10.9.8.0/24 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
                "-o pbabcd-lan -j DROP",
                "-i pbabcd-lan -d 10.0.0.0/8 -j DROP",
                "-i pbabcd-lan -s 10.9.8.0/24 -o eth0 -j ACCEPT",
                "-i pbabcd-lan -j DROP",
            ]
        );
    }

    #[test]
    fn an_allowed_private_destination_is_accepted_from_its_bridge_ahead_of_the_denials() {
        let mut nets = lan();
        nets[0].allow = vec![Allow::parse("10.7.50.243:9080").unwrap()];
        let rules: Vec<String> = rules(Hook::Forward, &nets, &eth0(), &[cidr("10.0.0.0/8")])
            .iter()
            .map(|rule| rule.join(" "))
            .collect();
        assert_eq!(
            rules[3..],
            [
                "-i pbabcd-lan -s 10.9.8.0/24 -d 10.7.50.243/32 -o eth0 -p tcp --dport 9080 -j ACCEPT",
                "-i pbabcd-lan -d 10.0.0.0/8 -j DROP",
                "-i pbabcd-lan -s 10.9.8.0/24 -o eth0 -j ACCEPT",
                "-i pbabcd-lan -j DROP",
            ]
        );
    }

    #[test]
    fn a_network_with_allow_and_no_egress_reaches_only_what_it_allows() {
        let mut nets = lan();
        nets[0].internet = false;
        nets[0].allow = vec![Allow::parse("192.168.4.0/24:443").unwrap()];
        let rules: Vec<String> = rules(Hook::Forward, &nets, &eth0(), &[cidr("10.0.0.0/8")])
            .iter()
            .map(|rule| rule.join(" "))
            .collect();
        assert_eq!(
            rules[3..],
            [
                "-i pbabcd-lan -s 10.9.8.0/24 -d 192.168.4.0/24 -o eth0 -p tcp --dport 443 -j ACCEPT",
                "-i pbabcd-lan -j DROP",
            ]
        );
    }

    #[test]
    fn allow_takes_an_address_or_a_network_and_a_tcp_port() {
        let allow = Allow::parse("10.7.50.9/24:9080").unwrap();
        assert_eq!(allow.to_string(), "10.7.50.0/24:9080");
        assert!(allow.admits("10.7.50.200".parse().unwrap(), 9080));
        assert!(!allow.admits("10.7.50.200".parse().unwrap(), 9081));
        assert!(!allow.admits("10.7.51.1".parse().unwrap(), 9080));
        assert_eq!(
            Allow::parse("10.7.50.243:9080").unwrap().to_string(),
            "10.7.50.243:9080"
        );
        for bad in [
            "10.7.50.243",
            "10.7.50.243:0",
            "10.7.50.243:70000",
            "host:80",
            "10.0.0.0/33:80",
            ":80",
        ] {
            assert_eq!(Allow::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn an_allow_entry_names_a_host_the_host_resolves() {
        let entry = AllowEntry::parse("Hyper0.corp.dc1.example.:9080").unwrap();
        assert_eq!(
            entry.host,
            AllowHost::Name("hyper0.corp.dc1.example.".to_owned())
        );
        assert_eq!(
            AllowEntry::parse("10.7.50.9/24:9080").unwrap().host,
            AllowHost::Net(cidr("10.7.50.0/24"))
        );
        for bad in [
            "hyper0:0",
            "hyper0",
            "-hyper0:80",
            "hyper_0:80",
            "a..b:80",
            "999.1.1.1:80",
            "10.0.0.0/33:80",
            ":80",
        ] {
            assert_eq!(AllowEntry::parse(bad), None, "{bad}");
        }
        // From /etc/hosts, which every host has for localhost.
        let Resolved { opened, names } = resolve_all(&[
            AllowEntry::parse("localhost:9080").unwrap(),
            AllowEntry::parse("10.7.50.243:9080").unwrap(),
        ])
        .unwrap();
        assert!(
            opened.contains(&Allow::parse("127.0.0.1:9080").unwrap()),
            "{opened:?}"
        );
        assert!(opened.contains(&Allow::parse("10.7.50.243:9080").unwrap()));
        assert_eq!(names.len(), 1);
        assert_eq!(names[0].0, "localhost");
        assert!(
            AllowEntry::parse("no-such-name.invalid:80")
                .unwrap()
                .resolve()
                .is_err()
        );
    }

    #[test]
    fn input_rules_admit_only_replies_from_the_bridge() {
        let rules: Vec<String> = rules(Hook::Input, &lan(), &eth0(), &[])
            .iter()
            .map(|rule| rule.join(" "))
            .collect();
        assert_eq!(
            rules,
            [
                "-i pbabcd-lan -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN",
                "-i pbabcd-lan -j DROP",
            ]
        );
    }

    #[test]
    fn nat_masquerades_the_subnet_out_of_each_uplink() {
        let mut nets = lan();
        nets[0].subnet = cidr("10.9.8.77/24");
        let uplinks = vec!["eth0".to_owned(), "wlan0".to_owned()];
        let rules: Vec<String> = rules(Hook::Nat, &nets, &uplinks, &[])
            .iter()
            .map(|rule| rule.join(" "))
            .collect();
        assert_eq!(
            rules,
            [
                "-s 10.9.8.0/24 -o eth0 -j MASQUERADE",
                "-s 10.9.8.0/24 -o wlan0 -j MASQUERADE",
            ]
        );
    }

    #[test]
    fn with_no_uplink_nothing_is_accepted_or_masqueraded() {
        assert_eq!(rules(Hook::Nat, &lan(), &[], &[]), [] as [Vec<String>; 0]);
        assert!(
            rules(Hook::Forward, &lan(), &[], &[])
                .iter()
                .all(|rule| rule.join(" ").contains("RELATED")
                    || !rule.contains(&"ACCEPT".to_owned()))
        );
    }

    #[test]
    fn denied_covers_private_ranges_and_the_host_s_networks_once() {
        let host = vec![
            ("eth0".to_owned(), cidr("203.0.113.7/24")),
            ("eth1".to_owned(), cidr("203.0.113.9/24")),
            ("lo".to_owned(), cidr("127.0.0.1/8")),
        ];
        let deny: Vec<String> = denied(&host).iter().map(ToString::to_string).collect();
        assert_eq!(deny.len(), PRIVATE.len() + 1, "{deny:?}");
        assert!(deny.contains(&"203.0.113.0/24".to_owned()));
        for private in PRIVATE {
            assert!(deny.contains(&private.to_owned()), "{private}");
        }
    }

    #[test]
    fn uplinks_are_the_default_routes_not_pontoon_s() {
        let routes = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
eth0\t00000000\t0132070A\t0003\t0\t0\t100\t00000000\t0\t0\t0
eth0\t0032070A\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0
wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0
eth0\t00000000\t0132070A\t0003\t0\t0\t200\t00000000\t0\t0\t0
pb6034-wan\t00000000\t00000000\t0001\t0\t0\t0\t00000000\t0\t0\t0
";
        assert_eq!(
            uplinks(routes, &|iface| iface.starts_with("pb")),
            ["eth0", "wlan0"]
        );
        assert_eq!(uplinks("Iface\n", &|_| false), [] as [String; 0]);
    }

    #[test]
    fn up_builds_the_chains_before_hooking_them_in_and_leaves_docker_alone() {
        let mut ipt = Fake::new();
        up(&mut ipt, PROJECT, &lan(), &eth0(), &[]).unwrap();
        let fwd = Hook::Forward.chain(PROJECT);
        let filled = ipt
            .calls
            .iter()
            .position(|call| call.starts_with(&format!("-t filter -A {fwd}")))
            .unwrap();
        let hooked = ipt
            .calls
            .iter()
            .position(|call| call == &format!("-t filter -I FORWARD 1 -j {fwd}"))
            .unwrap();
        assert!(filled < hooked, "{:#?}", ipt.calls);
        assert_eq!(
            ipt.rules("filter", "FORWARD"),
            &[format!("-j {fwd}"), "-j DOCKER-USER".to_owned()]
        );
        assert_eq!(ipt.rules("filter", "DOCKER-USER"), &["-j RETURN"]);
        assert_eq!(
            ipt.rules("filter", "INPUT"),
            &[format!("-j {}", Hook::Input.chain(PROJECT))]
        );
        assert_eq!(
            ipt.rules("nat", &Hook::Nat.chain(PROJECT)),
            &["-s 10.9.8.0/24 -o eth0 -j MASQUERADE"]
        );
    }

    #[test]
    fn up_again_replaces_the_rules_without_a_second_jump() {
        let mut ipt = Fake::new();
        up(&mut ipt, PROJECT, &lan(), &eth0(), &[]).unwrap();
        let wlan = vec!["wlan0".to_owned()];
        up(&mut ipt, PROJECT, &lan(), &wlan, &[]).unwrap();
        assert_eq!(ipt.rules("filter", "FORWARD").len(), 2);
        assert_eq!(
            ipt.rules("nat", &Hook::Nat.chain(PROJECT)),
            &["-s 10.9.8.0/24 -o wlan0 -j MASQUERADE"]
        );
    }

    #[test]
    fn down_removes_only_the_project_s_chains_and_jumps_and_is_idempotent() {
        let mut ipt = Fake::new();
        up(&mut ipt, "other", &lan(), &eth0(), &[]).unwrap();
        up(&mut ipt, PROJECT, &lan(), &eth0(), &[]).unwrap();
        // A second jump, as a racing `up` would leave.
        let fwd = Hook::Forward.chain(PROJECT);
        ipt.rules("filter", "FORWARD").push(format!("-j {fwd}"));
        let before = Fake::new().chains.len();

        let removed = down(&mut ipt, PROJECT).unwrap();
        assert_eq!(removed.len(), 3, "{removed:?}");
        assert!(
            !ipt.rules("filter", "FORWARD")
                .contains(&format!("-j {fwd}"))
        );
        assert_eq!(
            ipt.chains.len(),
            before + 3,
            "the other project's chains stay"
        );
        assert_eq!(
            ipt.rules("filter", "FORWARD"),
            &[
                format!("-j {}", Hook::Forward.chain("other")),
                "-j DOCKER-USER".to_owned()
            ]
        );
        assert_eq!(down(&mut ipt, PROJECT).unwrap(), Vec::<String>::new());
    }

    #[test]
    fn up_with_no_egress_networks_removes_earlier_chains() {
        let mut ipt = Fake::new();
        up(&mut ipt, PROJECT, &lan(), &eth0(), &[]).unwrap();
        up(&mut ipt, PROJECT, &[], &eth0(), &[]).unwrap();
        assert_eq!(ipt.chains.len(), Fake::new().chains.len());
    }

    #[test]
    fn down_without_iptables_has_nothing_to_remove_but_up_says_how_to_go_without() {
        let mut ipt = Fake::new();
        ipt.missing = true;
        assert_eq!(down(&mut ipt, PROJECT).unwrap(), Vec::<String>::new());
        let error = up(&mut ipt, PROJECT, &lan(), &eth0(), &[]).unwrap_err();
        assert!(
            error.to_string().contains("PONTOON_IPTABLES=false"),
            "{error}"
        );
    }

    #[test]
    fn a_refusal_names_the_command_and_the_fix() {
        struct Denied;
        impl Iptables for Denied {
            fn run(&mut self, _: &[String]) -> io::Result<Exit> {
                Ok(Exit {
                    code: 4,
                    stderr: "Could not fetch rule set generation id: Permission denied (you must be root)"
                        .to_owned(),
                })
            }
        }
        let error = up(&mut Denied, PROJECT, &lan(), &eth0(), &[]).unwrap_err();
        let message = error.to_string();
        assert!(
            message.contains("iptables -t filter -S PONTOON-FWD-"),
            "{message}"
        );
        assert!(message.contains("run with sudo"), "{message}");
    }

    #[test]
    fn the_switch_reads_true_or_false() {
        assert!(enabled(None).unwrap());
        assert!(enabled(Some("")).unwrap());
        assert!(enabled(Some("1")).unwrap());
        assert!(!enabled(Some("false")).unwrap());
        assert!(!enabled(Some("0")).unwrap());
        assert!(enabled(Some("off")).is_err());
    }

    fn executable(path: &Path, text: &str, mode: u32) {
        std::fs::write(path, text).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn iptables_is_found_only_in_the_dirs_given_and_only_when_no_one_else_can_write_it() {
        let root = tempfile::tempdir().unwrap();
        let dir = |name: &str| {
            let dir = root.path().join(name);
            std::fs::create_dir(&dir).unwrap();
            dir
        };
        let (writable, plain, good) = (dir("writable"), dir("plain"), dir("good"));
        executable(&writable.join("iptables"), "#!/bin/sh\n", 0o777);
        executable(&plain.join("iptables"), "", 0o644);
        executable(&good.join("iptables"), "#!/bin/sh\n", 0o755);
        let dirs: Vec<String> = [&writable, &plain, &good]
            .iter()
            .map(|dir| dir.display().to_string())
            .collect();
        let dirs: Vec<&str> = dirs.iter().map(String::as_str).collect();
        assert_eq!(find_iptables(&dirs), Some(good.join("iptables")));
        assert_eq!(find_iptables(&dirs[..2]), None);
        if let Some(found) = HostIptables::new().program {
            assert!(
                TRUSTED_DIRS.iter().any(|dir| found.starts_with(dir)),
                "{}",
                found.display()
            );
        }
    }

    fn ambient() -> String {
        std::fs::read_to_string("/proc/self/status")
            .unwrap()
            .lines()
            .find(|line| line.starts_with("CapAmb:"))
            .unwrap()
            .to_owned()
    }

    #[test]
    fn iptables_runs_with_only_the_fixed_environment_and_pontoon_keeps_its_ambient_set() {
        let dir = tempfile::tempdir().unwrap();
        let seen = dir.path().join("environ");
        let program = dir.path().join("iptables");
        executable(
            &program,
            &format!(
                "#!/bin/sh\ntr '\\0' '\\n' < /proc/$$/environ > {}\necho \"$*\" >&2\nexit 3\n",
                seen.display()
            ),
            0o755,
        );
        let before = ambient();
        let exit = HostIptables::at(Some(program))
            .run(&["-S".to_owned()])
            .unwrap();
        assert_eq!(exit.code, 3, "{exit:?}");
        assert_eq!(exit.stderr, "-w -S");
        let mut env: Vec<String> = std::fs::read_to_string(&seen)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        env.sort();
        let mut want: Vec<String> = CHILD_ENV.iter().map(|(k, v)| format!("{k}={v}")).collect();
        want.sort();
        assert_eq!(env, want);
        assert_eq!(ambient(), before);
    }

    #[test]
    fn with_no_trusted_iptables_there_is_nothing_to_run() {
        let error = HostIptables::at(None).run(&[]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert!(error.to_string().contains("/usr/sbin"), "{error}");
    }

    #[test]
    fn forwarding_is_turned_on_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ip_forward");
        std::fs::write(&path, "0\n").unwrap();
        assert!(enable_forwarding(&path).unwrap());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "1");
        assert!(!enable_forwarding(&path).unwrap());
    }
}
