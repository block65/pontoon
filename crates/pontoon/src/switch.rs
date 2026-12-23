//! The Ethernet switch of a socket network that is not wired VM to VM:
//! `pontoon __switch`, one process per network, started by the launch that
//! first needs it and stopped when the network's last VM stops.
//!
//! Every VM interface on the network is a Unix datagram socket its QEMU binds
//! and sends its frames from, to the switch's own socket. A port is one of
//! those configured paths; a datagram from any other path is dropped. The
//! switch learns each source MAC's port, as a bridge does, and sends a frame
//! to the port its destination was learned on, else to every other port.
//!
//! An egress network has one port more, its gateway, which answers as the
//! subnet's `.254` and carries the VMs' connections out through ordinary
//! sockets of the user pontoon runs as, so no host privilege is involved. The
//! gateway is built in ([`gateway`]): frames for its MAC, and ARP requests
//! for `.254`, go to the relay of the port they came from, which decides what
//! each new flow may reach ([`Policy`]) and answers the ones it may not.
//!
//! An export's segment ([`crate::export`]) is switched otherwise: its first
//! port is the proxy VM's, and the rest are consumers' ports, read from the
//! provider's registry of attachments when the switch starts, on `SIGHUP`
//! and whenever the registry changes. Nothing is learned and nothing is
//! flooded: a consumer's port passes only frames from its own MAC and
//! address that are ARP for the proxy, or IPv4 TCP to the proxy's port; the
//! proxy's frames go only to the port whose MAC or address they are for. No
//! consumer reaches another, or anything but the proxy, whatever its guest
//! sends.
//!
//! The switch exits when its socket is removed or replaced (`pontoon down`,
//! or the runtime directory going with the user's session), and its gateway
//! with it.

use std::collections::HashMap;
use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::{self, Write as _};
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context as _, Result, anyhow, bail};

use crate::egress::{self, Allow};

pub mod gateway;
mod port;
pub mod sandbox;
pub mod seccomp;
use crate::hostnet::{self, Cidr};
use crate::netlink::Netlink;
use gateway::Gateway;
use port::Port;

/// The hidden command a switch runs as:
/// `pontoon __switch PROJECT NETWORK DIR [--egress SUBNET] [--mtu MTU] [--segment REGISTRY EXPORT PROXY:PORT MAC] -- PORT...`.
pub const COMMAND: &str = "__switch";

/// The gateway's MAC, which it answers ARP and sends from.
pub const GATEWAY_MAC: [u8; 6] = [0x9a, 0x55, 0x9a, 0x55, 0x9a, 0x55];

/// The largest frame a port may send: QEMU's own limit on a datagram backend.
const FRAME_MAX: usize = 69632;
/// How long a learned MAC is trusted without a frame from it.
const AGEING: Duration = Duration::from_mins(5);
/// Most MACs remembered; past it, new ones are flooded to until old ones age out.
const TABLE_MAX: usize = 4096;
/// How often the switch checks its socket, its gateway and the host's addresses when idle.
const TICK: Duration = Duration::from_secs(1);
/// How often an egress switch rereads the host's addresses, which it denies.
const REFRESH: Duration = Duration::from_secs(10);

/// `sun_path`'s size, terminating NUL included.
const SUN_PATH: usize = crate::project::UNIX_PATH_MAX + 1;
/// Most frames forwarded before the switch looks at its socket and gateway again.
const BATCH: usize = 1024;
/// How often the switch logs its drop counts, when they changed.
const REPORT: Duration = Duration::from_secs(10);

/// A network's switch files in `dir`, the project's [`crate::socknet::NET_DIR`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Files {
    /// The socket the switch binds; every port sends to it.
    pub socket: PathBuf,
    /// The pidfile the switch holds a lock on from the moment it forwards
    /// (its gateway, if any, running) for as long as it runs.
    pub pid: PathBuf,
    /// The file launches lock while they check for and start the switch, so two never start one each.
    pub start_lock: PathBuf,
}

impl Files {
    /// The files of `network`'s switch in `dir`.
    #[must_use]
    pub fn new(dir: &Path, network: &str) -> Self {
        Self {
            socket: dir.join(format!("{network}.sock")),
            pid: dir.join(format!("{network}.pid")),
            start_lock: dir.join(format!("{network}.lock")),
        }
    }
}

/// What a switch is started with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// The project it serves.
    pub project: String,
    /// The network it is.
    pub network: String,
    /// The directory its files are in.
    pub dir: PathBuf,
    /// A routed network's subnet: the switch then runs its gateway.
    pub egress: Option<Cidr>,
    /// What its gateway opens besides public destinations.
    pub allow: Vec<Allow>,
    /// Whether its gateway reaches public destinations (`egress: true`).
    pub internet: bool,
    /// The network's `mtu`, when it sets one: the largest IP packet its
    /// gateway sends and takes, and what its ports' sockets are sized for.
    pub mtu: Option<u16>,
    /// An export's segment: the switch then isolates its consumers' ports.
    pub segment: Option<Segment>,
    /// The VM interface sockets it forwards between.
    pub ports: Vec<PathBuf>,
}

/// What an export's switch needs to know of the export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    /// The provider's registry of attachments.
    pub registry: PathBuf,
    /// The export whose attachments are this segment's ports.
    pub export: String,
    /// The proxy's address.
    pub proxy: Ipv4Addr,
    /// The provider's ports: all a consumer may reach.
    pub ports: Vec<u16>,
    /// The proxy interface's MAC.
    pub proxy_mac: [u8; 6],
}

impl Options {
    /// The switch's files.
    #[must_use]
    pub fn files(&self) -> Files {
        Files::new(&self.dir, &self.network)
    }

    /// The arguments after the program: what [`Options::parse`] reads back.
    #[must_use]
    pub fn args(&self) -> Vec<String> {
        let mut args = vec![
            COMMAND.to_owned(),
            self.project.clone(),
            self.network.clone(),
            self.dir.display().to_string(),
        ];
        if let Some(subnet) = self.egress {
            args.extend(["--egress".to_owned(), subnet.to_string()]);
            for allow in &self.allow {
                args.extend(["--allow".to_owned(), allow.to_string()]);
            }
            if !self.internet {
                args.push("--no-internet".to_owned());
            }
        }
        if let Some(mtu) = self.mtu {
            args.extend(["--mtu".to_owned(), mtu.to_string()]);
        }
        if let Some(segment) = &self.segment {
            args.extend([
                "--segment".to_owned(),
                segment.registry.display().to_string(),
                segment.export.clone(),
                format!(
                    "{}:{}",
                    segment.proxy,
                    segment
                        .ports
                        .iter()
                        .map(u16::to_string)
                        .collect::<Vec<_>>()
                        .join(",")
                ),
                format_mac(segment.proxy_mac),
            ]);
        }
        args.push("--".to_owned());
        args.extend(self.ports.iter().map(|port| port.display().to_string()));
        args
    }

    /// The options in `args`, those after [`COMMAND`].
    ///
    /// # Errors
    /// Arguments that are not as [`Options::args`] writes them.
    pub fn parse(args: &[OsString]) -> Result<Self> {
        let text: Vec<String> = args
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        let (head, ports) = match text.iter().position(|arg| arg == "--") {
            Some(at) => (&text[..at], &text[at + 1..]),
            None => bail!("{COMMAND}: the ports follow --"),
        };
        let usage = || {
            anyhow!(
                "{COMMAND}: usage: PROJECT NETWORK DIR [--egress SUBNET [--allow DEST:PORT]... \
                 [--no-internet]] [--mtu MTU] [--segment REGISTRY EXPORT PROXY:PORT[,PORT]... MAC] -- PORT..."
            )
        };
        let [project, network, dir, flags @ ..] = head else {
            return Err(usage());
        };
        let mut egress = None;
        let mut allow = Vec::new();
        let mut internet = true;
        let mut mtu = None;
        let mut segment = None;
        let mut rest = flags;
        loop {
            match rest {
                [] => break,
                [flag, subnet, tail @ ..] if flag == "--egress" => {
                    egress =
                        Some(Cidr::parse(subnet).ok_or_else(|| {
                            anyhow!("{COMMAND}: --egress {subnet} is not a subnet")
                        })?);
                    rest = tail;
                }
                [flag, entry, tail @ ..] if flag == "--allow" && egress.is_some() => {
                    allow.push(Allow::parse(entry).ok_or_else(|| {
                        anyhow!("{COMMAND}: --allow {entry} is not ADDRESS[/PREFIX]:PORT")
                    })?);
                    rest = tail;
                }
                [flag, tail @ ..] if flag == "--no-internet" && egress.is_some() => {
                    internet = false;
                    rest = tail;
                }
                [flag, value, tail @ ..] if flag == "--mtu" => {
                    mtu = Some(
                        value
                            .parse()
                            .ok()
                            .filter(|mtu| crate::validate::MTU_RANGE.contains(mtu))
                            .ok_or_else(|| anyhow!("{COMMAND}: --mtu {value} is not an MTU"))?,
                    );
                    rest = tail;
                }
                [flag, registry, export, proxy, mac, tail @ ..] if flag == "--segment" => {
                    let (address, ports) = proxy
                        .rsplit_once(':')
                        .and_then(|(address, ports)| {
                            let ports: Option<Vec<u16>> =
                                ports.split(',').map(|port| port.parse().ok()).collect();
                            Some((
                                address.parse().ok()?,
                                ports.filter(|ports| !ports.is_empty())?,
                            ))
                        })
                        .ok_or_else(|| {
                            anyhow!("{COMMAND}: --segment {proxy} is not ADDRESS:PORT[,PORT]...")
                        })?;
                    segment = Some(Segment {
                        registry: PathBuf::from(registry),
                        export: export.clone(),
                        proxy: address,
                        ports,
                        proxy_mac: parse_mac(mac)
                            .ok_or_else(|| anyhow!("{COMMAND}: --segment {mac} is not a MAC"))?,
                    });
                    rest = tail;
                }
                _ => return Err(usage()),
            }
        }
        Ok(Self {
            project: project.clone(),
            network: network.clone(),
            dir: PathBuf::from(dir),
            egress,
            allow,
            internet,
            mtu,
            segment,
            ports: ports.iter().map(PathBuf::from).collect(),
        })
    }

    /// Why the switch running with `argv` must be replaced by this one, if
    /// it must: `None` when it forwards between the same ports under the
    /// same policy, in whatever order its `--allow` destinations stand.
    #[must_use]
    pub fn difference(&self, argv: &[String]) -> Option<Difference> {
        let running = argv
            .get(2..)
            .map(|args| args.iter().map(OsString::from).collect::<Vec<_>>())
            .and_then(|args| Self::parse(&args).ok());
        let Some(running) = running else {
            return Some(Difference::Configuration);
        };
        if running.ports != self.ports {
            return Some(Difference::Ports);
        }
        let same_allow = running.allow.len() == self.allow.len()
            && running.allow.iter().all(|allow| self.allow.contains(allow));
        let rest = Self {
            allow: self.allow.clone(),
            ..running
        };
        match (rest == *self, same_allow) {
            (true, true) => None,
            (true, false) => Some(Difference::Allow),
            (false, _) => Some(Difference::Configuration),
        }
    }
}

/// How a running switch differs from the one the configuration gives its network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Difference {
    /// Other VM ports.
    Ports,
    /// The same ports, and other `allow` destinations: an entry was edited,
    /// or a name resolves to other addresses than when the switch started.
    Allow,
    /// Anything else it was started with.
    Configuration,
}

impl std::fmt::Display for Difference {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Ports => "VMs changed",
            Self::Allow => "allowed destinations changed",
            Self::Configuration => "configuration changed",
        })
    }
}

/// Whether the process with `argv` is a switch of `project`'s `network`,
/// whatever it was started with.
#[must_use]
pub fn is_switch_of(argv: &[String], project: &str, network: &str) -> bool {
    argv.get(1..4)
        .is_some_and(|head| head == [COMMAND, project, network])
}

/// `subnet`'s gateway address, `.254` (validation requires a subnet that has one).
#[must_use]
pub fn gateway_address(subnet: Cidr) -> Ipv4Addr {
    subnet
        .host_address()
        .map_or(subnet.network().address, |host| host.address)
}

const ARP: [u8; 2] = [0x08, 0x06];
const IPV4: [u8; 2] = [0x08, 0x00];
const BROADCAST: [u8; 6] = [0xff; 6];
const TCP: u8 = 6;
const UDP: u8 = 17;

/// What an egress network's VMs may reach through its gateway.
#[derive(Debug, Clone, PartialEq)]
pub struct Policy {
    deny: Vec<Cidr>,
    gateway: Ipv4Addr,
    /// Public destinations are reached: the network has `egress`.
    internet: bool,
    /// TCP destinations reached though they are denied.
    allow: Vec<Allow>,
    /// The host's own addresses, which `allow` never opens: on a host
    /// network they are the host's INPUT, which egress keeps shut.
    host: Vec<Ipv4Addr>,
}

impl Policy {
    /// The policy for `subnet` on a host with `host_addresses`.
    #[must_use]
    pub fn new(subnet: Cidr, host_addresses: &[(String, Cidr)]) -> Self {
        let mut deny = egress::denied(host_addresses);
        deny.push(subnet.network());
        Self {
            deny,
            gateway: gateway_address(subnet),
            internet: true,
            allow: Vec::new(),
            host: host_addresses
                .iter()
                .map(|(_, cidr)| cidr.address)
                .collect(),
        }
    }

    /// This policy with `allow` opened, and public destinations reached only if `internet`.
    #[must_use]
    pub fn opening(self, allow: Vec<Allow>, internet: bool) -> Self {
        Self {
            internet,
            allow,
            ..self
        }
    }

    /// Whether `allow` opens TCP to `address`:`port`, whatever else denies
    /// it but the host itself.
    #[must_use]
    pub fn opens(&self, address: Ipv4Addr, port: u16) -> bool {
        !address.is_loopback()
            && !self.host.contains(&address)
            && self.allow.iter().any(|allow| allow.admits(address, port))
    }

    /// Whether `address` is a destination the gateway carries nothing to
    /// that `allow` does not open: [`egress::denied`]'s and the network's
    /// own subnet, or with no `egress` every destination.
    #[must_use]
    pub fn denies(&self, address: Ipv4Addr) -> bool {
        !self.internet || self.deny.iter().any(|net| net.contains(address))
    }
}

/// `aa:bb:cc:dd:ee:ff`.
#[must_use]
pub fn parse_mac(text: &str) -> Option<[u8; 6]> {
    let mut mac = [0_u8; 6];
    let mut parts = text.split(':');
    for byte in &mut mac {
        let part = parts.next()?;
        if part.len() != 2 {
            return None;
        }
        *byte = u8::from_str_radix(part, 16).ok()?;
    }
    parts.next().is_none().then_some(mac)
}

fn format_mac(mac: [u8; 6]) -> String {
    mac.map(|byte| format!("{byte:02x}")).join(":")
}

/// Where an export segment's frames may go: port 0 is the proxy, port
/// `i + 1` the consumer `consumers[i]`, each with its MAC and address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Isolation {
    proxy: Ipv4Addr,
    ports: Vec<u16>,
    proxy_mac: [u8; 6],
    consumers: Vec<([u8; 6], Ipv4Addr)>,
}

impl Isolation {
    /// The segment of the proxy at `proxy:port` with MAC `proxy_mac`, and `consumers`.
    #[must_use]
    pub fn new(segment: &Segment, consumers: Vec<([u8; 6], Ipv4Addr)>) -> Self {
        Self {
            proxy: segment.proxy,
            ports: segment.ports.clone(),
            proxy_mac: segment.proxy_mac,
            consumers,
        }
    }

    /// The one port `frame`, arriving on port `from`, goes out of, if any.
    #[must_use]
    pub fn route(&self, from: usize, frame: &[u8]) -> Option<usize> {
        let destination: [u8; 6] = frame.get(0..6)?.try_into().ok()?;
        let source: [u8; 6] = frame.get(6..12)?.try_into().ok()?;
        let kind: [u8; 2] = frame.get(12..14)?.try_into().ok()?;
        if from == 0 {
            if source != self.proxy_mac {
                return None;
            }
            if destination == [0xff; 6] {
                // Only the proxy's ARP requests, to the one consumer asked for.
                let target = arp_addresses(frame)
                    .filter(|(_, sender, _)| *sender == self.proxy)?
                    .2;
                return (kind == ARP)
                    .then(|| self.consumers.iter().position(|(_, ip)| *ip == target))
                    .flatten()
                    .map(|index| index + 1);
            }
            let index = self
                .consumers
                .iter()
                .position(|(mac, _)| *mac == destination)?;
            let address = self.consumers[index].1;
            // Only ARP and the proxy port's own replies: a connection the proxy
            // opens to a consumer, as a proxied request for its address would,
            // goes nowhere.
            let allowed = match kind {
                ARP => arp_addresses(frame).is_some_and(|(sha, spa, tpa)| {
                    sha == self.proxy_mac && spa == self.proxy && tpa == address
                }),
                // A segment with ACK set: a SYN alone, opening a connection
                // from a served port, goes nowhere either.
                IPV4 => {
                    tcp_ports(frame).is_some_and(|(from, to, source_port, _)| {
                        from == self.proxy && to == address && self.ports.contains(&source_port)
                    }) && tcp_flags(frame).is_some_and(|flags| flags & TCP_ACK != 0)
                }
                _ => false,
            };
            return allowed.then_some(index + 1);
        }
        let (mac, address) = *self.consumers.get(from - 1)?;
        if source != mac {
            return None;
        }
        let to_proxy = destination == self.proxy_mac;
        let allowed = match kind {
            ARP => {
                arp_addresses(frame).is_some_and(|(sha, spa, tpa)| {
                    sha == mac && spa == address && tpa == self.proxy
                }) && (to_proxy || destination == [0xff; 6])
            }
            IPV4 => {
                to_proxy
                    && tcp_ports(frame).is_some_and(|(from, to, _, port)| {
                        from == address && to == self.proxy && self.ports.contains(&port)
                    })
            }
            _ => false,
        };
        allowed.then_some(0)
    }
}

/// An unfragmented IPv4 TCP segment's source and destination addresses and ports.
fn tcp_ports(frame: &[u8]) -> Option<(Ipv4Addr, Ipv4Addr, u16, u16)> {
    let (protocol, source, destination, source_port, port) = transport(frame)?;
    (protocol == TCP).then_some((source, destination, source_port, port))
}

/// An unfragmented IPv4 TCP segment's flags byte.
fn tcp_flags(frame: &[u8]) -> Option<u8> {
    tcp_ports(frame)?;
    let header = usize::from(*frame.get(14)? & 0x0f) * 4;
    frame.get(14 + header + 13).copied()
}

/// The TCP header's ACK flag.
const TCP_ACK: u8 = 0x10;

/// An unfragmented IPv4 TCP or UDP datagram's protocol, source and
/// destination addresses, and source and destination ports.
fn transport(frame: &[u8]) -> Option<(u8, Ipv4Addr, Ipv4Addr, u16, u16)> {
    let version_ihl = *frame.get(14)?;
    let header = usize::from(version_ihl & 0x0f) * 4;
    let protocol = *frame.get(23)?;
    if version_ihl >> 4 != 4 || header < 20 || (protocol != TCP && protocol != UDP) {
        return None;
    }
    let fragment = u16::from_be_bytes(frame.get(20..22)?.try_into().ok()?);
    // Its low 14 bits, "more fragments" and the offset, clear: a whole datagram.
    if fragment.trailing_zeros() < 14 {
        return None;
    }
    let address = |at: usize| -> Option<Ipv4Addr> {
        let bytes: [u8; 4] = frame.get(at..at + 4)?.try_into().ok()?;
        Some(Ipv4Addr::from(bytes))
    };
    let port = |at: usize| -> Option<u16> {
        Some(u16::from_be_bytes(frame.get(at..at + 2)?.try_into().ok()?))
    };
    Some((
        protocol,
        address(26)?,
        address(30)?,
        port(14 + header)?,
        port(14 + header + 2)?,
    ))
}

/// An IPv4-over-Ethernet ARP frame's operation: 1 a request, 2 a reply.
fn arp_operation(frame: &[u8]) -> Option<u16> {
    arp_addresses(frame)?;
    Some(u16::from_be_bytes(frame.get(20..22)?.try_into().ok()?))
}

/// The address an ARP request asks for; `None` for anything else.
fn arp_request_target(frame: &[u8]) -> Option<Ipv4Addr> {
    if arp_operation(frame)? != 1 {
        return None;
    }
    arp_addresses(frame).map(|(_, _, target)| target)
}

/// An IPv4-over-Ethernet ARP frame's sender MAC, sender address and target address.
fn arp_addresses(frame: &[u8]) -> Option<([u8; 6], Ipv4Addr, Ipv4Addr)> {
    let arp = frame.get(14..42)?;
    if arp[0..6] != [0, 1, 8, 0, 6, 4] {
        return None;
    }
    let sha: [u8; 6] = arp[8..14].try_into().ok()?;
    let spa = Ipv4Addr::new(arp[14], arp[15], arp[16], arp[17]);
    let tpa = Ipv4Addr::new(arp[24], arp[25], arp[26], arp[27]);
    Some((sha, spa, tpa))
}

/// Set by `SIGHUP`: the registry changed, so an export's switch rereads its ports.
static RELOAD: AtomicBool = AtomicBool::new(false);

extern "C" fn reload(_: libc::c_int) {
    RELOAD.store(true, Ordering::SeqCst);
}

/// Have `SIGHUP` set [`RELOAD`], interrupting the switch's wait for a frame.
fn on_hangup() -> Result<()> {
    // SAFETY: sigaction is plain data, for which all zeroes is a valid value.
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = reload as extern "C" fn(libc::c_int) as libc::sighandler_t;
    // SAFETY: the handler only stores to an atomic, which is async-signal-safe.
    if unsafe { libc::sigaction(libc::SIGHUP, &raw const action, std::ptr::null_mut()) } != 0 {
        bail!("cannot handle SIGHUP: {}", io::Error::last_os_error());
    }
    Ok(())
}

/// The registry's last change, by which an export's switch tells it changed.
fn registry_modified(segment: &Segment) -> Option<SystemTime> {
    std::fs::metadata(&segment.registry)
        .and_then(|meta| meta.modified())
        .ok()
}

/// Read an export segment's consumers from its registry: replace the ports
/// after the first `fixed` with theirs, on a network of `mtu`, and return
/// how frames may pass.
fn load_segment(
    segment: &Segment,
    mtu: Option<u16>,
    ports: &mut Vec<Port>,
    fixed: usize,
) -> Isolation {
    let mut consumers = Vec::new();
    ports.truncate(fixed);
    for (_, record) in crate::attach::read_registry(&segment.registry) {
        if record.export != segment.export {
            continue;
        }
        let (Ok(address), Some(mac)) = (Address::new(&record.socket), parse_mac(&record.mac))
        else {
            continue;
        };
        ports.push(Port::new(address, mtu));
        consumers.push((mac, record.address));
    }
    Isolation::new(segment, consumers)
}

/// The forwarding table and the decision where each frame goes.
#[derive(Debug, Clone)]
pub struct Switch {
    ports: usize,
    /// An egress network's gateway: its port, and its address, for which
    /// ARP requests go to it.
    egress: Option<(usize, Ipv4Addr)>,
    table: HashMap<[u8; 6], (usize, Instant)>,
}

impl Switch {
    /// A switch of `ports` ports, the last of them the gateway at `gateway`
    /// when one is given. The gateway is given every frame for its MAC and
    /// every ARP request for its address; it decides per flow what a VM may
    /// reach, and answers what it may not.
    #[must_use]
    pub fn new(ports: usize, gateway: Option<Ipv4Addr>) -> Self {
        Self {
            ports,
            egress: gateway.map(|address| (ports.saturating_sub(1), address)),
            table: HashMap::new(),
        }
    }

    /// The gateway's port, on an egress network.
    #[must_use]
    pub fn gateway(&self) -> Option<usize> {
        self.egress.map(|(port, _)| port)
    }

    /// The ports `frame`, arriving on VM port `from` at `now`, goes out of;
    /// its source is learned. The gateway delivers its own frames.
    pub fn route(&mut self, from: usize, frame: &[u8], now: Instant) -> Vec<usize> {
        let (Some(destination), Some(source)) = (frame.get(0..6), frame.get(6..12)) else {
            return Vec::new();
        };
        if frame.len() < 14 || from >= self.ports || Some(from) == self.gateway() {
            return Vec::new();
        }
        if source[0] & 1 == 0 {
            self.learn(source, from, now);
        }
        let to_gateway = destination == GATEWAY_MAC;
        let known = (destination[0] & 1 == 0)
            .then(|| self.table.get(destination))
            .flatten()
            .filter(|(_, seen)| now.duration_since(*seen) < AGEING)
            .map(|(port, _)| *port);
        let gateway = self.gateway();
        let mut out: Vec<usize> = match known {
            _ if to_gateway => Vec::new(),
            Some(port) if port == from => Vec::new(),
            Some(port) => vec![port],
            None => (0..self.ports)
                .filter(|&port| port != from && Some(port) != gateway)
                .collect(),
        };
        // Only frames for the gateway's MAC, and ARP requests for its address, reach it.
        if let Some((port, address)) = self.egress
            && (to_gateway
                || (destination == BROADCAST
                    && frame.get(12..14) == Some(&ARP)
                    && arp_request_target(frame) == Some(address)))
        {
            out.push(port);
        }
        out
    }

    fn learn(&mut self, source: &[u8], port: usize, now: Instant) {
        let Ok(mac) = <[u8; 6]>::try_from(source) else {
            return;
        };
        if self.table.len() >= TABLE_MAX && !self.table.contains_key(&mac) {
            self.table
                .retain(|_, (_, seen)| now.duration_since(*seen) < AGEING);
            if self.table.len() >= TABLE_MAX {
                return;
            }
        }
        self.table.insert(mac, (port, now));
    }
}

/// `pontoon __switch`: run a switch until its socket goes.
pub fn main(args: &[OsString]) -> ExitCode {
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("switch: {error:#}");
            ExitCode::FAILURE
        }
    }
}

/// The gateway's policy for `subnet` as the host's addresses stand now.
///
/// # Errors
/// The host's addresses cannot be listed: a policy made without them
/// would let `allow` open the host itself.
fn policy(options: &Options, subnet: Cidr) -> Result<Policy> {
    Ok(Policy::new(subnet, &host_addresses()?).opening(options.allow.clone(), options.internet))
}

/// An egress switch's rereading of the host's addresses, which it denies.
struct Refresh {
    /// When it last reread them.
    at: Instant,
    /// Whether it could not, that time.
    failing: bool,
}

impl Refresh {
    /// As a switch starts, its policy just made.
    fn starting() -> Self {
        Self {
            at: Instant::now(),
            failing: false,
        }
    }

    /// Once [`REFRESH`] has passed, give `gateway` the policy for the
    /// host's addresses as they stand now.
    fn when_due(&mut self, options: &Options, subnet: Cidr, gateway: &mut Gateway) {
        if self.at.elapsed() < REFRESH {
            return;
        }
        if let Some(policy) = self.accept(policy(options, subnet), &mut io::stderr()) {
            // Flows open to a destination that is now the host's are ended.
            gateway.set_policy(policy);
        }
        self.at = Instant::now();
    }

    /// The policy a refresh gives the gateway: `fresh`, or none when it
    /// could not be made, and the gateway keeps the one it has. A run of
    /// failures is said in `log` once.
    fn accept(&mut self, fresh: Result<Policy>, log: &mut impl io::Write) -> Option<Policy> {
        match fresh {
            Ok(policy) => {
                if std::mem::replace(&mut self.failing, false) {
                    let _ = writeln!(log, "switch: the host's addresses are read again");
                }
                Some(policy)
            }
            Err(error) => {
                if !std::mem::replace(&mut self.failing, true) {
                    let _ = writeln!(
                        log,
                        "switch: warning: the gateway keeps the policy it has: {error:#}"
                    );
                }
                None
            }
        }
    }
}

fn run(args: &[OsString]) -> Result<()> {
    let options = Options::parse(args)?;
    if options.egress.is_some() {
        gateway::with_allocator_set();
    }
    // An installed pontoon may carry CAP_NET_ADMIN in its file; a switch needs none.
    drop_capabilities();
    let files = options.files();
    if let Some(pid) = crate::vmstate::lock_holder(&files.pid) {
        bail!("another switch (pid={pid}) holds {}", files.pid.display());
    }
    let socket = bind(&files.socket)?;
    let inode = std::fs::symlink_metadata(&files.socket)
        .with_context(|| format!("cannot stat {}", files.socket.display()))?
        .ino();
    options.mtu.inspect(|&mtu| port::size_for(mtu));
    let mut ports: Vec<Port> = options
        .ports
        .iter()
        .map(|port| Address::new(port).map(|address| Port::new(address, options.mtu)))
        .collect::<Result<_>>()?;
    let mut gateway = options
        .egress
        .map(|subnet| {
            let policy = policy(&options, subnet)?;
            Gateway::start(subnet, ports.len(), policy, options.mtu).map(Box::new)
        })
        .transpose()?;
    if options.segment.is_some() {
        // Before the lock, by which an attach finds the switch to signal.
        on_hangup()?;
    }
    // Locked only now, so a launch waiting on the lock fails when the gateway does.
    let Some(_lock) = lock(&files.pid)? else {
        bail!("another switch holds {}", files.pid.display());
    };
    // The gateway, when there is one, is the port after the VMs'.
    let mut switch = Switch::new(
        ports.len() + usize::from(gateway.is_some()),
        options.egress.map(gateway_address),
    );
    // An export's segment: the proxy's port, then one per attachment.
    let fixed = ports.len();
    let mut isolation = None;
    let mut modified = None;
    if let Some(segment) = &options.segment {
        modified = registry_modified(segment);
        isolation = Some(load_segment(segment, options.mtu, &mut ports, fixed));
    }
    eprintln!(
        "switch: network {} of project {} up with {} ports",
        options.network,
        options.project,
        ports.len()
    );
    confine(&options, gateway.as_deref());
    // The gateway is serviced after every batch, and a batch's answers must
    // fit its relays' queues.
    let batch = if gateway.is_some() {
        gateway::BATCH
    } else {
        BATCH
    };
    let mut refresh = Refresh::starting();
    let mut buffer = vec![0_u8; FRAME_MAX];
    let mut drops = Drops::default();
    let mut reports = Reports::default();
    loop {
        let (polled, limit) = gateway.as_deref_mut().map_or((None, None), |gateway| {
            (Some(gateway.poll_fd()), gateway.wait_limit(&ports))
        });
        let ready = wait(&socket, polled, &ports, limit)?;
        if ready.socket {
            switch_batch(
                &socket,
                &mut buffer,
                &mut ports,
                isolation.as_ref(),
                &mut switch,
                gateway.as_deref_mut(),
                &mut drops,
                batch,
            )?;
        }
        exchange(gateway.as_deref_mut(), &ready, &mut ports, &mut drops)?;
        if reports.at.elapsed() >= REPORT {
            reports.write(&drops, gateway.as_deref());
        }
        if let Some(segment) = &options.segment
            && (RELOAD.swap(false, Ordering::SeqCst) || registry_modified(segment) != modified)
        {
            modified = registry_modified(segment);
            isolation = Some(load_segment(segment, options.mtu, &mut ports, fixed));
            eprintln!("switch: {} attachments", ports.len() - fixed);
        }
        match std::fs::symlink_metadata(&files.socket) {
            Ok(meta) if meta.ino() == inode => {}
            _ => {
                reports.write(&drops, gateway.as_deref());
                eprintln!("switch: {} is gone; exiting", files.socket.display());
                return Ok(());
            }
        }
        if let (Some(subnet), Some(gateway)) = (options.egress, gateway.as_deref_mut()) {
            refresh.when_due(&options, subnet, gateway);
        }
    }
}

/// The directories the ports' sockets are in: for an egress network its
/// ports directory, which holds nothing else.
fn port_directories(options: &Options) -> Vec<PathBuf> {
    let mut directories: Vec<PathBuf> = Vec::new();
    for directory in options.ports.iter().filter_map(|port| port.parent()) {
        if !directories.iter().any(|known| known == directory) {
            directories.push(directory.to_owned());
        }
    }
    directories
}

/// Confine the switch of an egress network, its sockets open, to what it
/// still needs ([`sandbox`]), and say in the log what that came to. An
/// export's switch reads other projects' sockets, and a plain one has
/// nothing to fear from its VMs that a gateway would bring: neither is confined.
fn confine(options: &Options, gateway: Option<&Gateway>) {
    let Some(gateway) = gateway else {
        return;
    };
    if options.segment.is_some() {
        return;
    }
    let allowed = sandbox::Allowed {
        connect: port_directories(options),
        read: sandbox::resolver_directories(gateway.resolver_file()),
    };
    let confined = sandbox::confine(&allowed);
    match confined.landlock {
        Some(abi) => eprintln!(
            "switch: confined (Landlock ABI {abi}): {}",
            sandbox::describe(abi)
        ),
        None if confined.no_new_privs && sandbox::landlock_abi().is_none() => {
            eprintln!("switch: not confined by Landlock, which this kernel does not offer");
        }
        None if confined.no_new_privs => {
            eprintln!("switch: not confined by Landlock: the kernel refused its rules");
        }
        None => eprintln!("switch: not confined: the kernel refused no_new_privs"),
    }
    if !confined.no_new_privs {
        return;
    }
    let mode = seccomp::Mode::from_environment();
    // Said before the filter is in force: it is the last thing a switch
    // whose list lacks a call it makes would say.
    match mode {
        seccomp::Mode::Enforce => eprintln!(
            "switch: seccomp: any system call but the {} it makes ends it from here on",
            seccomp::allowed()
        ),
        seccomp::Mode::Trap => eprintln!(
            "switch: warning: {}=trap: system calls outside its list are logged and made (a diagnostic)",
            seccomp::ENV
        ),
        seccomp::Mode::Off => eprintln!("switch: warning: {}=off: no seccomp filter", seccomp::ENV),
    }
    if let Err(error) = seccomp::confine(mode) {
        eprintln!("switch: no seccomp filter: {error}");
    }
}

/// The rest of a turn, after the VMs' frames were taken: the ports send
/// what they have queued, and the gateway has its turn.
fn exchange(
    gateway: Option<&mut Gateway>,
    ready: &Ready,
    ports: &mut [Port],
    drops: &mut Drops,
) -> Result<()> {
    // Before the gateway's turn: a port that drained now is
    // offered new data now, not at the next wake.
    let now = Instant::now();
    for (index, port) in ports.iter_mut().enumerate() {
        port.flush(ready.writable.contains(&index), now, drops);
    }
    if let Some(gateway) = gateway {
        gateway
            .service(ports, drops)
            .context("the gateway's sockets cannot be polled")?;
    }
    Ok(())
}

/// What the switch last logged of its drops and its gateway's, and when.
struct Reports {
    drops: Drops,
    tally: gateway::Tally,
    at: Instant,
}

impl Default for Reports {
    fn default() -> Self {
        Self {
            drops: Drops::default(),
            tally: gateway::Tally::default(),
            at: Instant::now(),
        }
    }
}

impl Reports {
    /// Log `drops`, and what the gateway did not carry, where they changed.
    fn write(&mut self, drops: &Drops, gateway: Option<&Gateway>) {
        drops.report(&mut self.drops);
        if let Some(gateway) = gateway {
            let (tally, holding) = gateway.tally();
            tally.report(&mut self.tally, &holding);
        }
        self.at = Instant::now();
    }
}

/// Take up to `batch` frames from the VMs' `socket` and send each where
/// `isolation`, or else `switch`, routes it.
// REASON: the loop's own state, each a different thing; a struct of them would be built once to be taken apart here.
#[allow(clippy::too_many_arguments)]
fn switch_batch(
    socket: &OwnedFd,
    buffer: &mut [u8],
    ports: &mut [Port],
    isolation: Option<&Isolation>,
    switch: &mut Switch,
    mut gateway: Option<&mut Gateway>,
    drops: &mut Drops,
    batch: usize,
) -> Result<()> {
    for _ in 0..batch {
        let Some((length, from)) = receive(socket, buffer)? else {
            break;
        };
        let Some(port) = ports.iter().position(|port| port.address.matches(&from)) else {
            continue;
        };
        let frame = &buffer[..length];
        match isolation {
            Some(isolation) => {
                if let Some(out) = isolation.route(port, frame) {
                    ports[out].push(frame, Instant::now(), drops);
                }
            }
            None => forward(switch, port, frame, ports, gateway.as_deref_mut(), drops),
        }
    }
    Ok(())
}

/// Send `frame`, from VM port `from`, wherever `switch` routes it: to VM
/// `ports`, or to the gateway.
fn forward(
    switch: &mut Switch,
    from: usize,
    frame: &[u8],
    ports: &mut [Port],
    mut gateway: Option<&mut Gateway>,
    drops: &mut Drops,
) {
    let now = Instant::now();
    for out in switch.route(from, frame, now) {
        match ports.get_mut(out) {
            Some(port) => port.push(frame, now, drops),
            None => {
                if let Some(gateway) = gateway.as_deref_mut() {
                    gateway.ingest(from, frame);
                }
            }
        }
    }
}

/// The host's IPv4 addresses, denied to egress.
fn host_addresses() -> Result<Vec<(String, Cidr)>> {
    let mut netlink = Netlink::open().context("cannot open a netlink socket")?;
    hostnet::host_addresses(&mut netlink)
}

/// Frames the switch could not deliver, by why, reported as they change.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Drops {
    /// Toward a VM whose queue was over [`port::QUEUE_MAX`], from its longest flow.
    overflow: u64,
    /// Toward a VM that took nothing for [`port::STALL`].
    stalled: u64,
    /// Toward a VM that is not running.
    gone: u64,
    /// Toward a VM, for another reason.
    other: u64,
}

impl Drops {
    /// Log the counts if they changed since `reported`, which then holds them.
    fn report(&self, reported: &mut Self) {
        if self != reported {
            eprintln!(
                "switch: dropped toward VMs {} (queue over its bound), {} (stalled), \
                 {} (not running), {} (other)",
                self.overflow, self.stalled, self.gone, self.other,
            );
            *reported = *self;
        }
    }
}

/// A port's socket address.
struct Address {
    raw: libc::sockaddr_un,
    length: libc::socklen_t,
    path: Vec<u8>,
}

impl Address {
    fn new(path: &Path) -> Result<Self> {
        let bytes = path.as_os_str().as_bytes();
        if bytes.len() >= SUN_PATH {
            bail!(
                "socket path {} exceeds {} bytes",
                path.display(),
                SUN_PATH - 1
            );
        }
        // SAFETY: sockaddr_un is plain data, for which all zeroes is a valid value.
        let mut raw: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        raw.sun_family = libc::sa_family_t::try_from(libc::AF_UNIX).unwrap_or_default();
        for (slot, byte) in raw.sun_path.iter_mut().zip(bytes) {
            *slot = libc::c_char::from_ne_bytes([*byte]);
        }
        let length =
            libc::socklen_t::try_from(std::mem::size_of::<libc::sa_family_t>() + bytes.len() + 1)
                .context("socket address length")?;
        Ok(Self {
            raw,
            length,
            path: bytes.to_vec(),
        })
    }

    fn matches(&self, path: &[u8]) -> bool {
        self.path == path
    }
}

/// Take the lock on `path` and write this process's pid there; `None` when another process holds it.
fn lock(path: &Path) -> Result<Option<std::fs::File>> {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .with_context(|| format!("cannot open {}", path.display()))?;
    // SAFETY: flock is plain data, for which all zeroes is a valid value.
    let mut request: libc::flock = unsafe { std::mem::zeroed() };
    // REASON: the F_* and SEEK_* constants are small and fit l_type's and l_whence's c_short.
    #[allow(clippy::cast_possible_truncation)]
    {
        request.l_type = libc::F_WRLCK as libc::c_short;
        request.l_whence = libc::SEEK_SET as libc::c_short;
    }
    // SAFETY: the file is open and request is a valid flock.
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETLK, &raw const request) } != 0 {
        let error = io::Error::last_os_error();
        if matches!(error.raw_os_error(), Some(libc::EAGAIN | libc::EACCES)) {
            return Ok(None);
        }
        return Err(anyhow!("cannot lock {}: {error}", path.display()));
    }
    file.set_len(0)?;
    writeln!(file, "{}", std::process::id())?;
    Ok(Some(file))
}

/// A non-blocking datagram socket bound at `path`, replacing a socket left there.
fn bind(path: &Path) -> Result<OwnedFd> {
    let address = Address::new(path)?;
    if std::fs::symlink_metadata(path).is_ok() {
        std::fs::remove_file(path).with_context(|| format!("cannot remove {}", path.display()))?;
    }
    // SAFETY: socket has no memory preconditions.
    let fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        )
    };
    if fd < 0 {
        bail!("cannot create a socket: {}", io::Error::last_os_error());
    }
    // SAFETY: socket returned a new descriptor owned here alone.
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: raw is a valid sockaddr_un of the length given.
    let rc = unsafe {
        libc::bind(
            socket.as_raw_fd(),
            (&raw const address.raw).cast(),
            address.length,
        )
    };
    if rc != 0 {
        bail!(
            "cannot bind {}: {}",
            path.display(),
            io::Error::last_os_error()
        );
    }
    Ok(socket)
}

/// What [`wait`] found ready.
#[derive(Debug, Default)]
struct Ready {
    /// A datagram is waiting on the switch socket.
    socket: bool,
    /// The ports, by index, whose sockets have room for what they queue.
    writable: Vec<usize>,
}

/// How often the switch looks at ports with frames queued, so a stuck one
/// is found within [`port::STALL`] of it.
const QUEUED_TICK: Duration = Duration::from_millis(100);

/// Wait for a datagram on `socket`, for the gateway's poll set `gateway`
/// to be readable, or for room in a port's socket that has frames queued; up to [`TICK`], or
/// [`QUEUED_TICK`] while any port has, or `limit` when that is sooner.
fn wait(
    socket: &OwnedFd,
    gateway: Option<libc::c_int>,
    ports: &[Port],
    limit: Option<Duration>,
) -> Result<Ready> {
    let mut polls = vec![libc::pollfd {
        fd: socket.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    }];
    if let Some(fd) = gateway {
        polls.push(libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        });
    }
    let fixed = polls.len();
    let mut waiting = Vec::new();
    for (index, port) in ports.iter().enumerate() {
        if let Some(fd) = port.socket().filter(|_| port.wants_to_write()) {
            waiting.push(index);
            polls.push(libc::pollfd {
                fd: fd.as_raw_fd(),
                events: libc::POLLOUT,
                revents: 0,
            });
        }
    }
    let timeout = if waiting.is_empty() {
        TICK
    } else {
        QUEUED_TICK
    };
    let timeout = limit.map_or(timeout, |limit| limit.min(timeout));
    // Rounded up: a wait that ends a fraction of a millisecond early would
    // be made again, and again, until its time had come.
    let millis =
        libc::c_int::try_from(timeout.as_micros().div_ceil(1000)).unwrap_or(libc::c_int::MAX);
    let count = libc::nfds_t::try_from(polls.len()).unwrap_or(1);
    // SAFETY: poll is given polls.len() valid pollfds.
    let rc = unsafe { libc::poll(polls.as_mut_ptr(), count, millis) };
    if rc < 0 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            return Ok(Ready::default());
        }
        bail!("cannot poll the switch socket: {error}");
    }
    let writable = waiting
        .into_iter()
        .zip(&polls[fixed..])
        .filter(|(_, poll)| poll.revents & (libc::POLLOUT | libc::POLLERR | libc::POLLHUP) != 0)
        .map(|(index, _)| index)
        .collect();
    Ok(Ready {
        socket: polls[0].revents & libc::POLLIN != 0,
        writable,
    })
}

/// The next datagram on `socket` and the path it came from; `None` when there is none waiting.
fn receive(socket: &OwnedFd, buffer: &mut [u8]) -> Result<Option<(usize, Vec<u8>)>> {
    // SAFETY: sockaddr_un is plain data, for which all zeroes is a valid value.
    let mut from: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    let mut length = libc::socklen_t::try_from(std::mem::size_of::<libc::sockaddr_un>())
        .context("socket address length")?;
    // SAFETY: buffer and from are valid for the lengths given.
    let received = unsafe {
        libc::recvfrom(
            socket.as_raw_fd(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            libc::MSG_DONTWAIT,
            (&raw mut from).cast(),
            &raw mut length,
        )
    };
    if received < 0 {
        let error = io::Error::last_os_error();
        return match error.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => Ok(None),
            _ => Err(anyhow!("cannot receive on the switch socket: {error}")),
        };
    }
    let path_length = usize::try_from(length)
        .unwrap_or_default()
        .saturating_sub(std::mem::size_of::<libc::sa_family_t>());
    let path: Vec<u8> = from.sun_path[..path_length.min(SUN_PATH)]
        .iter()
        .map(|byte| byte.to_ne_bytes()[0])
        .take_while(|byte| *byte != 0)
        .collect();
    Ok(Some((usize::try_from(received).unwrap_or_default(), path)))
}

/// Clear every capability this process holds; best effort, as an unprivileged one holds none.
pub(crate) fn drop_capabilities() {
    #[repr(C)]
    struct Header {
        version: u32,
        pid: i32,
    }
    const VERSION_3: u32 = 0x2008_0522;
    let mut header = Header {
        version: VERSION_3,
        pid: 0,
    };
    let data = [0_u32; 6];
    // SAFETY: header and data are the version-3 layouts capset takes.
    unsafe {
        libc::syscall(libc::SYS_capset, &raw mut header, data.as_ptr());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: [u8; 6] = [0x52, 0x54, 0, 0, 0, 0];
    const B: [u8; 6] = [0x52, 0x54, 0, 0, 1, 0];

    fn frame(destination: [u8; 6], source: [u8; 6], kind: [u8; 2], payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend(destination);
        out.extend(source);
        out.extend(kind);
        out.extend(payload);
        out
    }

    fn cidr(text: &str) -> Cidr {
        Cidr::parse(text).unwrap()
    }

    #[test]
    fn a_frame_for_its_own_port_is_dropped_and_a_moved_mac_follows() {
        let now = Instant::now();
        let mut switch = Switch::new(3, None);
        switch.route(0, &frame(BROADCAST, A, [8, 6], &[]), now);
        assert_eq!(
            switch.route(0, &frame(A, B, [8, 6], &[]), now),
            Vec::<usize>::new()
        );
        switch.route(2, &frame(BROADCAST, A, [8, 6], &[]), now);
        assert_eq!(switch.route(1, &frame(A, B, [8, 6], &[]), now), [2]);
    }

    #[test]
    fn a_learned_mac_ages_out_and_a_multicast_source_is_not_learned() {
        let now = Instant::now();
        let mut switch = Switch::new(3, None);
        switch.route(0, &frame(BROADCAST, A, [8, 6], &[]), now);
        assert_eq!(
            switch.route(1, &frame(A, B, [8, 6], &[]), now + AGEING),
            [0, 2]
        );
        switch.route(0, &frame(BROADCAST, BROADCAST, [8, 6], &[]), now);
        assert_eq!(
            switch.route(1, &frame(BROADCAST, B, [8, 6], &[]), now),
            [0, 2]
        );
    }

    #[test]
    fn runts_and_unknown_ports_go_nowhere() {
        let now = Instant::now();
        let mut switch = Switch::new(2, None);
        assert_eq!(switch.route(0, &[0xff; 13], now), [] as [usize; 0]);
        assert_eq!(
            switch.route(5, &frame(B, A, [8, 6], &[]), now),
            [] as [usize; 0]
        );
    }

    const GW_IP: [u8; 4] = [10, 30, 0, 254];
    const VM_A: [u8; 4] = [10, 30, 0, 2];
    const VM_B: [u8; 4] = [10, 30, 0, 3];

    /// An IPv4 datagram of `protocol` to `port`, `fragment` its flags/offset field.
    fn datagram(
        macs: ([u8; 6], [u8; 6]),
        addresses: ([u8; 4], [u8; 4]),
        protocol: u8,
        port: u16,
        fragment: u16,
    ) -> Vec<u8> {
        let mut header = vec![0x45, 0, 0, 28, 0, 0];
        header.extend(fragment.to_be_bytes());
        header.extend([64, protocol, 0, 0]);
        header.extend(addresses.0);
        header.extend(addresses.1);
        header.extend(40000_u16.to_be_bytes());
        header.extend(port.to_be_bytes());
        header.extend([0; 4]);
        frame(macs.1, macs.0, IPV4, &header)
    }

    /// An ARP frame of `operation` (1 request, 2 reply).
    fn arp_op(
        destination: [u8; 6],
        operation: u16,
        sender: ([u8; 6], [u8; 4]),
        target: ([u8; 6], [u8; 4]),
    ) -> Vec<u8> {
        let mut payload = vec![0, 1, 8, 0, 6, 4];
        payload.extend(operation.to_be_bytes());
        payload.extend(sender.0);
        payload.extend(sender.1);
        payload.extend(target.0);
        payload.extend(target.1);
        frame(destination, sender.0, ARP, &payload)
    }

    fn egress_policy() -> Policy {
        Policy::new(
            cidr("10.30.0.0/24"),
            &[
                ("eth0".to_owned(), cidr("203.0.113.7/24")),
                ("lo".to_owned(), cidr("127.0.0.1/8")),
            ],
        )
    }

    #[test]
    fn the_policy_denies_the_host_private_and_reserved_ranges_and_the_subnet() {
        let policy = egress_policy();
        assert!(!policy.denies(Ipv4Addr::new(1, 1, 1, 1)));
        for denied in [
            [127, 0, 0, 1],
            [10, 30, 0, 254],
            [10, 1, 2, 3],
            [192, 168, 1, 1],
            [172, 17, 0, 1],
            [100, 64, 0, 1],
            [169, 254, 1, 1],
            [224, 0, 0, 1],
            [255, 255, 255, 255],
            [0, 0, 0, 0],
            [203, 0, 113, 7],
            [203, 0, 113, 1],
        ] {
            assert!(policy.denies(Ipv4Addr::from(denied)), "{denied:?}");
        }
    }

    /// Two VM ports, 0 and 1, and the gateway on 2.
    fn egress_switch() -> Switch {
        Switch::new(3, Some(Ipv4Addr::from(GW_IP)))
    }

    #[test]
    fn only_frames_for_the_gateway_reach_it_and_none_flood_to_it() {
        let now = Instant::now();
        let mut switch = egress_switch();
        assert_eq!(switch.gateway(), Some(2));
        let public = datagram((A, GATEWAY_MAC), (VM_A, [1, 1, 1, 1]), TCP, 443, 0);
        assert_eq!(switch.route(0, &public, now), [2], "not flooded to the VMs");
        let unknown = datagram((A, B), (VM_A, [1, 1, 1, 1]), TCP, 443, 0);
        assert_eq!(
            switch.route(0, &unknown, now),
            [1],
            "flooded to the VMs, not to the gateway"
        );
        let broadcast = datagram((A, BROADCAST), (VM_A, [1, 1, 1, 1]), UDP, 53, 0);
        assert_eq!(switch.route(0, &broadcast, now), [1]);
        let asked = arp_op(BROADCAST, 1, (A, VM_A), ([0; 6], GW_IP));
        assert_eq!(switch.route(0, &asked, now), [1, 2]);
        let other = arp_op(BROADCAST, 1, (A, VM_A), ([0; 6], VM_B));
        assert_eq!(switch.route(0, &other, now), [1]);
        assert_eq!(
            switch.route(2, &public, now),
            [] as [usize; 0],
            "the gateway delivers its own frames"
        );
    }

    #[test]
    fn options_round_trip_and_name_their_process() {
        let options = Options {
            project: "demo".to_owned(),
            network: "lan".to_owned(),
            dir: PathBuf::from("/run/user/1000/pontoon/demo/.net"),
            egress: Some(cidr("10.30.0.0/24")),
            allow: vec![
                Allow::parse("10.7.50.243:9080").unwrap(),
                Allow::parse("192.168.0.0/16:443").unwrap(),
            ],
            internet: false,
            mtu: Some(65520),
            segment: None,
            ports: vec![PathBuf::from("/a.sock"), PathBuf::from("/b.sock")],
        };
        let after: Vec<OsString> = options.args()[1..].iter().map(OsString::from).collect();
        assert_eq!(Options::parse(&after).unwrap(), options);
        let mut argv = vec!["/proc/self/exe".to_owned()];
        argv.extend(options.args());
        assert_eq!(options.difference(&argv), None);
        assert!(is_switch_of(&argv, "demo", "lan"));
        assert!(!is_switch_of(&argv, "demo", "wan"));
        assert!(!is_switch_of(&argv, "other", "lan"));
        let other = Options {
            ports: vec![PathBuf::from("/a.sock")],
            ..options.clone()
        };
        assert_eq!(other.difference(&argv), Some(Difference::Ports));
        let opened = Options {
            internet: true,
            ..options.clone()
        };
        assert_eq!(
            opened.difference(&argv),
            Some(Difference::Configuration),
            "a changed policy is another switch"
        );
    }

    #[test]
    fn a_refresh_that_cannot_read_the_host_s_addresses_keeps_the_policy_and_says_so_once() {
        let policy = Policy::new(cidr("10.30.0.0/24"), &[]);
        let mut refresh = Refresh::starting();
        let mut log = Vec::new();

        for _ in 0..3 {
            let kept = refresh.accept(Err(anyhow!("no netlink")), &mut log);
            assert_eq!(kept, None, "the gateway is given no other policy");
        }
        let log_of_failures = String::from_utf8(std::mem::take(&mut log)).unwrap();
        let read_again = refresh.accept(Ok(policy.clone()), &mut log);
        refresh.accept(Err(anyhow!("no netlink")), &mut log);

        assert_eq!(
            log_of_failures,
            "switch: warning: the gateway keeps the policy it has: no netlink\n"
        );
        assert_eq!(read_again, Some(policy));
        assert_eq!(
            String::from_utf8(log).unwrap(),
            "switch: the host's addresses are read again\n\
             switch: warning: the gateway keeps the policy it has: no netlink\n"
        );
    }

    #[test]
    fn a_switch_is_replaced_for_other_allowed_destinations_but_not_for_their_order() {
        let allow = |entries: &[&str]| Options {
            project: "demo".to_owned(),
            network: "wan".to_owned(),
            dir: PathBuf::from("/run/user/1000/pontoon/demo/.net"),
            egress: Some(cidr("10.30.0.0/24")),
            allow: entries
                .iter()
                .map(|entry| Allow::parse(entry).unwrap())
                .collect(),
            internet: true,
            mtu: None,
            segment: None,
            ports: vec![PathBuf::from("/a.sock")],
        };
        let mut argv = vec!["/proc/self/exe".to_owned()];
        argv.extend(allow(&["10.7.0.1:443", "10.7.0.2:443"]).args());

        assert_eq!(
            allow(&["10.7.0.2:443", "10.7.0.1:443"]).difference(&argv),
            None
        );
        assert_eq!(
            allow(&["10.7.0.1:443", "10.7.0.3:443"]).difference(&argv),
            Some(Difference::Allow)
        );
        assert_eq!(
            allow(&["10.7.0.1:443"]).difference(&argv),
            Some(Difference::Allow)
        );
        assert_eq!(
            allow(&[]).difference(&["/proc/self/exe".to_owned(), "sleep".to_owned()]),
            Some(Difference::Configuration)
        );
    }

    #[test]
    fn allow_opens_tcp_to_its_destinations_through_the_denials() {
        let policy = egress_policy().opening(vec![Allow::parse("10.7.50.243:9080").unwrap()], true);
        assert!(policy.opens(Ipv4Addr::new(10, 7, 50, 243), 9080));
        assert!(!policy.opens(Ipv4Addr::new(10, 7, 50, 243), 22));
        assert!(!policy.opens(Ipv4Addr::new(10, 7, 50, 244), 9080));
        assert!(policy.denies(Ipv4Addr::new(10, 7, 50, 243)));
        assert!(!policy.denies(Ipv4Addr::new(1, 1, 1, 1)));
        let only = egress_policy().opening(vec![Allow::parse("10.7.50.243:9080").unwrap()], false);
        assert!(
            only.denies(Ipv4Addr::new(1, 1, 1, 1)),
            "no egress: no public destinations"
        );
        assert!(only.opens(Ipv4Addr::new(10, 7, 50, 243), 9080));
        let host = egress_policy().opening(
            vec![
                Allow::parse("203.0.113.0/24:22").unwrap(),
                Allow::parse("127.0.0.0/8:22").unwrap(),
            ],
            true,
        );
        assert!(host.opens(Ipv4Addr::new(203, 0, 113, 9), 22));
        assert!(
            !host.opens(Ipv4Addr::new(203, 0, 113, 7), 22),
            "the host itself"
        );
        assert!(!host.opens(Ipv4Addr::LOCALHOST, 22), "the host itself");
    }

    const PROXY_MAC: [u8; 6] = [0x52, 0x54, 0, 0, 0, 1];
    const MAC_A: [u8; 6] = [0x52, 0x54, 1, 0, 0, 1];
    const MAC_B: [u8; 6] = [0x52, 0x54, 1, 0, 0, 2];
    const PROXY_IP: [u8; 4] = [10, 254, 0, 1];
    const IP_A: [u8; 4] = [10, 254, 0, 2];
    const IP_B: [u8; 4] = [10, 254, 0, 3];

    fn segment() -> Isolation {
        Isolation::new(
            &Segment {
                registry: PathBuf::from("/r"),
                export: "http".to_owned(),
                proxy: Ipv4Addr::from(PROXY_IP),
                ports: vec![3128],
                proxy_mac: PROXY_MAC,
            },
            vec![(MAC_A, Ipv4Addr::from(IP_A)), (MAC_B, Ipv4Addr::from(IP_B))],
        )
    }

    fn arp(destination: [u8; 6], sha: [u8; 6], spa: [u8; 4], tpa: [u8; 4]) -> Vec<u8> {
        let mut payload = vec![0, 1, 8, 0, 6, 4, 0, 1];
        payload.extend(sha);
        payload.extend(spa);
        payload.extend([0; 6]);
        payload.extend(tpa);
        frame(destination, sha, [0x08, 0x06], &payload)
    }

    fn tcp(
        macs: ([u8; 6], [u8; 6]),
        source: [u8; 4],
        destination: [u8; 4],
        port: u16,
        fragment: u16,
    ) -> Vec<u8> {
        let mut header = vec![0x45, 0, 0, 40, 0, 0];
        header.extend(fragment.to_be_bytes());
        header.extend([64, 6, 0, 0]);
        header.extend(source);
        header.extend(destination);
        let source_port = if source == PROXY_IP { 3128 } else { 40000_u16 };
        header.extend(source_port.to_be_bytes());
        header.extend(port.to_be_bytes());
        // Sequence and acknowledgment numbers, a 20-byte header with ACK set,
        // and window, checksum and urgent pointer.
        header.extend([0; 8]);
        header.extend([0x50, TCP_ACK]);
        header.extend([0; 6]);
        frame(macs.1, macs.0, [0x08, 0x00], &header)
    }

    #[test]
    fn a_consumer_reaches_each_of_the_provider_s_ports_and_no_other() {
        let segment = Isolation::new(
            &Segment {
                registry: PathBuf::from("/r"),
                export: "cache".to_owned(),
                proxy: Ipv4Addr::from(PROXY_IP),
                ports: vec![3000, 9092],
                proxy_mac: PROXY_MAC,
            },
            vec![(MAC_A, Ipv4Addr::from(IP_A))],
        );
        let to_provider = |port: u16| tcp((MAC_A, PROXY_MAC), IP_A, PROXY_IP, port, 0);
        assert_eq!(segment.route(1, &to_provider(3000)), Some(0));
        assert_eq!(segment.route(1, &to_provider(9092)), Some(0));
        assert_eq!(segment.route(1, &to_provider(3128)), None, "another port");
    }

    #[test]
    fn a_consumer_reaches_the_proxy_port_and_nothing_else() {
        let segment = segment();
        let to_proxy =
            |source: [u8; 4], port: u16| tcp((MAC_A, PROXY_MAC), source, PROXY_IP, port, 0);
        assert_eq!(segment.route(1, &to_proxy(IP_A, 3128)), Some(0));
        assert_eq!(segment.route(1, &to_proxy(IP_A, 22)), None, "another port");
        assert_eq!(segment.route(1, &to_proxy(IP_B, 3128)), None, "B's address");
        assert_eq!(
            segment.route(1, &tcp((MAC_B, PROXY_MAC), IP_B, PROXY_IP, 3128, 0)),
            None,
            "B's MAC from A's port"
        );
        assert_eq!(
            segment.route(1, &tcp((MAC_A, MAC_B), IP_A, IP_B, 3128, 0)),
            None,
            "straight to B"
        );
        assert_eq!(
            segment.route(1, &tcp((MAC_A, PROXY_MAC), IP_A, [1, 1, 1, 1], 3128, 0)),
            None,
            "through the proxy to elsewhere"
        );
        assert_eq!(
            segment.route(1, &tcp((MAC_A, PROXY_MAC), IP_A, PROXY_IP, 3128, 0x2000)),
            None,
            "a fragment"
        );
        let mut udp = to_proxy(IP_A, 3128);
        udp[23] = 17;
        assert_eq!(segment.route(1, &udp), None, "UDP");
        assert_eq!(
            segment.route(1, &frame(PROXY_MAC, MAC_A, [0x86, 0xdd], &[0; 60])),
            None,
            "IPv6"
        );
        assert_eq!(
            segment.route(1, &arp([0xff; 6], MAC_A, IP_A, PROXY_IP)),
            Some(0)
        );
        assert_eq!(
            segment.route(1, &arp([0xff; 6], MAC_A, IP_A, IP_B)),
            None,
            "ARP for B"
        );
        assert_eq!(
            segment.route(1, &arp([0xff; 6], MAC_A, IP_B, PROXY_IP)),
            None,
            "ARP claiming B's address"
        );
        assert_eq!(
            segment.route(3, &to_proxy(IP_A, 3128)),
            None,
            "no such port"
        );
    }

    #[test]
    fn the_proxy_reaches_each_consumer_only_at_its_own_port() {
        let segment = segment();
        assert_eq!(
            segment.route(0, &tcp((PROXY_MAC, MAC_B), PROXY_IP, IP_B, 40000, 0)),
            Some(2)
        );
        assert_eq!(
            segment.route(0, &arp([0xff; 6], PROXY_MAC, PROXY_IP, IP_A)),
            Some(1)
        );
        assert_eq!(
            segment.route(0, &arp([0xff; 6], PROXY_MAC, PROXY_IP, [10, 254, 0, 9])),
            None
        );
        assert_eq!(
            segment.route(0, &frame([0xff; 6], PROXY_MAC, [0x86, 0xdd], &[0; 60])),
            None,
            "a broadcast that is not ARP"
        );
        assert_eq!(
            segment.route(0, &tcp((MAC_A, MAC_B), PROXY_IP, IP_B, 40000, 0)),
            None,
            "not from the proxy's MAC"
        );
        let mut connect = tcp((PROXY_MAC, MAC_B), PROXY_IP, IP_B, 8080, 0);
        connect[34..36].copy_from_slice(&41000_u16.to_be_bytes());
        assert_eq!(
            segment.route(0, &connect),
            None,
            "a connection the proxy opens to a consumer"
        );
        let mut syn = tcp((PROXY_MAC, MAC_B), PROXY_IP, IP_B, 40000, 0);
        syn[47] = 0x02;
        assert_eq!(
            segment.route(0, &syn),
            None,
            "a connection the proxy opens from its own port"
        );
        assert_eq!(
            segment.route(0, &tcp((PROXY_MAC, MAC_B), PROXY_IP, IP_A, 40000, 0)),
            None,
            "to B's MAC, for A's address"
        );
        assert_eq!(
            segment.route(0, &frame(MAC_B, PROXY_MAC, [0x86, 0xdd], &[0; 60])),
            None,
            "IPv6 to a consumer"
        );
        assert_eq!(
            segment.route(0, &arp(MAC_B, PROXY_MAC, PROXY_IP, IP_B)),
            Some(2),
            "an ARP reply"
        );
    }

    #[test]
    fn segment_options_round_trip() {
        let options = Options {
            project: "egress".to_owned(),
            network: "export-http".to_owned(),
            dir: PathBuf::from("/r/.net"),
            egress: None,
            allow: Vec::new(),
            internet: true,
            mtu: None,
            segment: Some(Segment {
                registry: PathBuf::from("/r/.attachments"),
                export: "http".to_owned(),
                proxy: Ipv4Addr::from(PROXY_IP),
                ports: vec![3128, 9092],
                proxy_mac: PROXY_MAC,
            }),
            ports: vec![PathBuf::from("/r/proxy/net1.sock")],
        };
        let after: Vec<OsString> = options.args()[1..].iter().map(OsString::from).collect();
        assert_eq!(Options::parse(&after).unwrap(), options);
    }
}
