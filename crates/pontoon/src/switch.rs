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
//! each new flow may reach ([`Policy`]) and answers the ones it may not. With
//! `PONTOON_GATEWAY=passt` the gateway is passt processes instead
//! ([`passt`]), as it was before the built-in one, for one more release.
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

use crate::egress;

pub mod gateway;
pub mod passt;
mod port;
pub mod sandbox;
pub mod seccomp;
use crate::hostnet::{self, Cidr};
use crate::netlink::Netlink;
use gateway::Gateway;
use port::Port;

/// The hidden command a switch runs as:
/// `pontoon __switch PROJECT NETWORK DIR [--egress SUBNET [--passt]] [--segment REGISTRY EXPORT PROXY:PORT MAC] -- PORT...`.
pub const COMMAND: &str = "__switch";

/// The environment variable that chooses an egress network's gateway:
/// `passt` for passt processes ([`passt`]); unset, or anything else, for the
/// built-in one ([`gateway`]).
pub const ENV_GATEWAY: &str = "PONTOON_GATEWAY";

/// Whether [`ENV_GATEWAY`] asks for passt.
#[must_use]
pub fn passt_chosen() -> bool {
    std::env::var_os(ENV_GATEWAY).is_some_and(|value| value == "passt")
}

/// The gateway's MAC, which it answers ARP and sends from (passt's own default).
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
    /// An egress network's subnet: the switch then runs its gateway.
    pub egress: Option<Cidr>,
    /// The gateway is passt, not the built-in one ([`ENV_GATEWAY`], as the
    /// launch that starts the switch has it).
    pub passt: bool,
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
    /// The proxy's port.
    pub port: u16,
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
            if self.passt {
                args.push("--passt".to_owned());
            }
        }
        if let Some(segment) = &self.segment {
            args.extend([
                "--segment".to_owned(),
                segment.registry.display().to_string(),
                segment.export.clone(),
                format!("{}:{}", segment.proxy, segment.port),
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
                "{COMMAND}: usage: PROJECT NETWORK DIR [--egress SUBNET [--passt]] \
                 [--segment REGISTRY EXPORT PROXY:PORT MAC] -- PORT..."
            )
        };
        let [project, network, dir, flags @ ..] = head else {
            return Err(usage());
        };
        let mut egress = None;
        let mut passt = false;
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
                [flag, tail @ ..] if flag == "--passt" && egress.is_some() => {
                    passt = true;
                    rest = tail;
                }
                [flag, registry, export, proxy, mac, tail @ ..] if flag == "--segment" => {
                    let (address, port) = proxy
                        .rsplit_once(':')
                        .and_then(|(address, port)| {
                            Some((address.parse().ok()?, port.parse().ok()?))
                        })
                        .ok_or_else(|| {
                            anyhow!("{COMMAND}: --segment {proxy} is not ADDRESS:PORT")
                        })?;
                    segment = Some(Segment {
                        registry: PathBuf::from(registry),
                        export: export.clone(),
                        proxy: address,
                        port,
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
            passt,
            segment,
            ports: ports.iter().map(PathBuf::from).collect(),
        })
    }

    /// Whether the process with `argv` is this switch, ports and all.
    #[must_use]
    pub fn is(&self, argv: &[String]) -> bool {
        argv.get(1..) == Some(self.args().as_slice())
    }

    /// Whether the process with `argv` is a switch of this project's network, whatever its ports.
    #[must_use]
    pub fn same_network(&self, argv: &[String]) -> bool {
        argv.get(1..4)
            == Some(
                &[
                    COMMAND.to_owned(),
                    self.project.clone(),
                    self.network.clone(),
                ][..],
            )
    }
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
const DNS: u16 = 53;

/// What an egress network's VMs may reach through its gateway.
#[derive(Debug, Clone, PartialEq)]
pub struct Policy {
    deny: Vec<Cidr>,
    subnet: Cidr,
    gateway: Ipv4Addr,
}

impl Policy {
    /// The policy for `subnet` on a host with `host_addresses`.
    #[must_use]
    pub fn new(subnet: Cidr, host_addresses: &[(String, Cidr)]) -> Self {
        let mut deny = egress::denied(host_addresses);
        deny.push(subnet.network());
        Self {
            deny,
            subnet: subnet.network(),
            gateway: gateway_address(subnet),
        }
    }

    /// Whether `address` is a destination the gateway carries nothing to:
    /// [`egress::denied`]'s and the network's own subnet.
    #[must_use]
    pub fn denies(&self, address: Ipv4Addr) -> bool {
        self.deny.iter().any(|net| net.contains(address))
    }

    /// Whether `frame` may go to a passt gateway: an ARP request for the
    /// gateway's address, DNS to the gateway, or IPv4 for a destination not
    /// denied. Everything else, IPv6 and VLAN-tagged frames included, is not.
    #[must_use]
    pub fn allows(&self, frame: &[u8]) -> bool {
        match frame.get(12..14) {
            Some(kind) if kind == ARP => arp_request_target(frame) == Some(self.gateway),
            Some(kind) if kind == IPV4 => match frame.get(30..34) {
                Some(&[a, b, c, d]) => {
                    let destination = Ipv4Addr::new(a, b, c, d);
                    if destination == self.gateway {
                        transport(frame).is_some_and(|(protocol, _, _, _, port)| {
                            (protocol == TCP || protocol == UDP) && port == DNS
                        })
                    } else {
                        !self.denies(destination)
                    }
                }
                _ => false,
            },
            _ => false,
        }
    }

    /// Whether `address` may be a VM's on the network: in the subnet, and
    /// neither its network, broadcast nor gateway address.
    fn is_vm_address(&self, address: Ipv4Addr) -> bool {
        self.subnet.contains(address)
            && address != self.subnet.address
            && address != self.subnet.broadcast()
            && address != self.gateway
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
    port: u16,
    proxy_mac: [u8; 6],
    consumers: Vec<([u8; 6], Ipv4Addr)>,
}

impl Isolation {
    /// The segment of the proxy at `proxy:port` with MAC `proxy_mac`, and `consumers`.
    #[must_use]
    pub fn new(segment: &Segment, consumers: Vec<([u8; 6], Ipv4Addr)>) -> Self {
        Self {
            proxy: segment.proxy,
            port: segment.port,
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
                IPV4 => tcp_ports(frame).is_some_and(|(from, to, source_port, _)| {
                    from == self.proxy && to == address && source_port == self.port
                }),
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
                        from == address && to == self.proxy && port == self.port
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

/// An IPv4 frame's source address.
fn ipv4_source(frame: &[u8]) -> Option<Ipv4Addr> {
    if frame.get(12..14)? != IPV4 || frame.get(14)? >> 4 != 4 {
        return None;
    }
    let bytes: [u8; 4] = frame.get(26..30)?.try_into().ok()?;
    Some(Ipv4Addr::from(bytes))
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
/// after the first `fixed` with theirs, and return how frames may pass.
fn load_segment(segment: &Segment, ports: &mut Vec<Port>, fixed: usize) -> Isolation {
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
        ports.push(Port::new(address));
        consumers.push((mac, record.address));
    }
    Isolation::new(segment, consumers)
}

/// The forwarding table and the decision where each frame goes.
#[derive(Debug, Clone)]
pub struct Switch {
    ports: usize,
    egress: Option<Egress>,
    table: HashMap<[u8; 6], (usize, Instant)>,
    /// Frames for the gateway the egress policy refused.
    pub denied: u64,
}

/// Which frames an egress network's gateway is given.
#[derive(Debug, Clone, PartialEq)]
pub enum ToGateway {
    /// The built-in gateway at this address: every frame for its MAC and
    /// every ARP request for its address. It decides per flow what a VM
    /// may reach, and answers what it may not.
    Flows(Ipv4Addr),
    /// passt, which proxies whatever it is sent: only the frames this
    /// policy allows.
    Frames(Policy),
}

/// An egress network's gateway port: what may reach it and, for passt,
/// where each VM address was last seen, to deliver its frames by.
#[derive(Debug, Clone)]
struct Egress {
    port: usize,
    to: ToGateway,
    addresses: HashMap<Ipv4Addr, ([u8; 6], usize, Instant)>,
}

impl Switch {
    /// A switch of `ports` ports, the last of them the gateway when `to_gateway` is given.
    #[must_use]
    pub fn new(ports: usize, to_gateway: Option<ToGateway>) -> Self {
        Self {
            ports,
            egress: to_gateway.map(|to| Egress {
                port: ports.saturating_sub(1),
                to,
                addresses: HashMap::new(),
            }),
            table: HashMap::new(),
            denied: 0,
        }
    }

    /// Replace a passt gateway's policy, as the host's addresses change.
    pub fn set_policy(&mut self, policy: Policy) {
        if let Some(Egress {
            to: ToGateway::Frames(current),
            ..
        }) = &mut self.egress
        {
            *current = policy;
        }
    }

    /// The gateway's port, on an egress network.
    #[must_use]
    pub fn gateway(&self) -> Option<usize> {
        self.egress.as_ref().map(|egress| egress.port)
    }

    /// The ports `frame`, arriving on VM port `from` at `now`, goes out of;
    /// its source is learned. Frames from the gateway go through
    /// [`Switch::from_gateway`] instead.
    pub fn route(&mut self, from: usize, frame: &[u8], now: Instant) -> Vec<usize> {
        let (Some(destination), Some(source)) = (frame.get(0..6), frame.get(6..12)) else {
            return Vec::new();
        };
        if frame.len() < 14 || from >= self.ports || Some(from) == self.gateway() {
            return Vec::new();
        }
        if source[0] & 1 == 0 {
            self.learn(source, from, now);
            self.learn_address(frame, from, now);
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
        // Only frames for the gateway's MAC, and ARP requests, may reach it.
        if let Some(egress) = &self.egress
            && (to_gateway || (destination == BROADCAST && frame.get(12..14) == Some(&ARP)))
        {
            let passes = match &egress.to {
                ToGateway::Flows(gateway) => {
                    to_gateway || arp_request_target(frame) == Some(*gateway)
                }
                // passt proxies whatever it is sent: only what the policy allows.
                ToGateway::Frames(policy) => {
                    let allowed = policy.allows(frame);
                    if !allowed {
                        self.denied += 1;
                    }
                    allowed
                }
            };
            if passes {
                out.push(egress.port);
            }
        }
        out
    }

    /// The port `frame`, from the gateway at `now`, goes out of, its
    /// destination MAC (and an ARP reply's target MAC) rewritten for it.
    ///
    /// passt addresses every frame to the last MAC it saw, so IPv4 goes by
    /// destination address to where that address was last seen from. Of its
    /// ARP only replies as the gateway pass: it also answers, and announces,
    /// addresses that are not its own.
    pub fn from_gateway(&mut self, frame: &mut [u8], now: Instant) -> Option<usize> {
        let egress = self.egress.as_ref()?;
        let ToGateway::Frames(policy) = &egress.to else {
            return None;
        };
        if frame.len() < 14 || frame[6..12] != GATEWAY_MAC {
            return None;
        }
        let kind: [u8; 2] = frame[12..14].try_into().ok()?;
        let target = match kind {
            IPV4 if frame.get(14)? >> 4 == 4 => {
                let bytes: [u8; 4] = frame.get(30..34)?.try_into().ok()?;
                Ipv4Addr::from(bytes)
            }
            ARP => {
                let (sha, spa, tpa) = arp_addresses(frame)?;
                if arp_operation(frame)? != 2 || sha != GATEWAY_MAC || spa != policy.gateway {
                    return None;
                }
                tpa
            }
            _ => return None,
        };
        let (mac, port, seen) = *egress.addresses.get(&target)?;
        if now.duration_since(seen) >= AGEING {
            return None;
        }
        frame[0..6].copy_from_slice(&mac);
        if kind == ARP {
            frame[32..38].copy_from_slice(&mac);
        }
        Some(port)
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

    /// Remember the port and MAC a VM address on a passt gateway's network
    /// sends from, by its IPv4 source or ARP sender address.
    fn learn_address(&mut self, frame: &[u8], port: usize, now: Instant) {
        let Some(Egress {
            to: ToGateway::Frames(policy),
            addresses,
            ..
        }) = &mut self.egress
        else {
            return;
        };
        let (Some(address), Ok(mac)) = (
            ipv4_source(frame).or_else(|| arp_addresses(frame).map(|(_, sender, _)| sender)),
            <[u8; 6]>::try_from(&frame[6..12]),
        ) else {
            return;
        };
        if !policy.is_vm_address(address) {
            return;
        }
        if addresses.len() >= TABLE_MAX && !addresses.contains_key(&address) {
            addresses.retain(|_, (_, _, seen)| now.duration_since(*seen) < AGEING);
            if addresses.len() >= TABLE_MAX {
                return;
            }
        }
        addresses.insert(address, (mac, port, now));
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

/// Descriptors for [`wait`] to poll, each with the events it is wanted
/// for; `None` holds the place of one that is not there now.
type Polled = Vec<Option<(libc::c_int, libc::c_short)>>;

/// An egress network's gateway, of either kind.
enum Uplink {
    BuiltIn(Box<Gateway>),
    Passt(passt::Gateway),
}

impl Uplink {
    /// Start `subnet`'s gateway for `ports` VM ports, passt or built in,
    /// and say which frames the switch gives it.
    fn start(subnet: Cidr, passt: bool, ports: usize) -> Result<(Self, ToGateway)> {
        let policy = Policy::new(subnet, &host_addresses());
        if passt {
            let gateway = passt::Gateway::start(subnet)?;
            Ok((Self::Passt(gateway), ToGateway::Frames(policy)))
        } else {
            let to_gateway = ToGateway::Flows(policy.gateway);
            let gateway = Gateway::start(subnet, ports, policy)?;
            Ok((Self::BuiltIn(Box::new(gateway)), to_gateway))
        }
    }

    /// Most frames taken from the VMs in one turn. The built-in gateway is
    /// serviced after every batch, and a batch's answers must fit its
    /// relays' queues.
    fn batch(&self) -> usize {
        match self {
            Self::BuiltIn(_) => gateway::BATCH,
            Self::Passt(_) => BATCH,
        }
    }

    /// What the switch waits on for the gateway this turn: the descriptor
    /// to poll with the events wanted, and the longest it may sleep. passt
    /// is first started again if it exited.
    fn waits(&mut self, ports: &[Port]) -> (Polled, Option<Duration>) {
        match self {
            Self::Passt(gateway) => {
                gateway.keep_running();
                (vec![gateway.poll()], None)
            }
            Self::BuiltIn(gateway) => (
                vec![Some((gateway.poll_fd(), libc::POLLIN))],
                gateway.wait_limit(ports),
            ),
        }
    }

    /// Give the gateway `frame`, from VM port `from`; false when a passt's queue is full.
    fn send(&mut self, from: usize, frame: &[u8]) -> bool {
        match self {
            Self::BuiltIn(gateway) => {
                gateway.ingest(from, frame);
                true
            }
            Self::Passt(gateway) => gateway.send(frame),
        }
    }
}

fn run(args: &[OsString]) -> Result<()> {
    let options = Options::parse(args)?;
    if options.egress.is_some() && !options.passt {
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
    let mut ports: Vec<Port> = options
        .ports
        .iter()
        .map(|port| Address::new(port).map(Port::new))
        .collect::<Result<_>>()?;
    let (mut uplink, to_gateway) = match options.egress {
        Some(subnet) => {
            let (uplink, to_gateway) = Uplink::start(subnet, options.passt, ports.len())?;
            (Some(uplink), Some(to_gateway))
        }
        None => (None, None),
    };
    // Locked only now, so a launch waiting on the lock fails when the gateway does.
    let Some(_lock) = lock(&files.pid)? else {
        bail!("another switch holds {}", files.pid.display());
    };
    // The gateway, when there is one, is the port after the VMs'.
    let mut switch = Switch::new(ports.len() + usize::from(to_gateway.is_some()), to_gateway);
    // An export's segment: the proxy's port, then one per attachment.
    let fixed = ports.len();
    let mut isolation = None;
    let mut modified = None;
    if let Some(segment) = &options.segment {
        on_hangup()?;
        modified = registry_modified(segment);
        isolation = Some(load_segment(segment, &mut ports, fixed));
    }
    eprintln!(
        "switch: network {} of project {} up with {} ports",
        options.network,
        options.project,
        ports.len()
    );
    confine(&options, uplink.as_ref());
    let batch = uplink.as_ref().map_or(BATCH, Uplink::batch);
    let mut refreshed = Instant::now();
    let mut buffer = vec![0_u8; FRAME_MAX];
    let mut drops = Drops::default();
    let mut reports = Reports::default();
    loop {
        let (polled, limit) = uplink
            .as_mut()
            .map_or_else(Default::default, |uplink| uplink.waits(&ports));
        let ready = wait(&socket, &polled, &ports, limit)?;
        if ready.socket {
            switch_batch(
                &socket,
                &mut buffer,
                &mut ports,
                isolation.as_ref(),
                &mut switch,
                uplink.as_mut(),
                &mut drops,
                batch,
            )?;
        }
        exchange(uplink.as_mut(), &ready, &mut switch, &mut ports, &mut drops)?;
        drops.denied = switch.denied;
        if reports.at.elapsed() >= REPORT {
            reports.write(&drops, uplink.as_ref());
        }
        if let Some(segment) = &options.segment
            && (RELOAD.swap(false, Ordering::SeqCst) || registry_modified(segment) != modified)
        {
            modified = registry_modified(segment);
            isolation = Some(load_segment(segment, &mut ports, fixed));
            eprintln!("switch: {} attachments", ports.len() - fixed);
        }
        match std::fs::symlink_metadata(&files.socket) {
            Ok(meta) if meta.ino() == inode => {}
            _ => {
                reports.write(&drops, uplink.as_ref());
                eprintln!("switch: {} is gone; exiting", files.socket.display());
                return Ok(());
            }
        }
        if let Some(subnet) = options.egress
            && refreshed.elapsed() >= REFRESH
        {
            let policy = Policy::new(subnet, &host_addresses());
            match &mut uplink {
                // Flows open to a destination that is now the host's are ended.
                Some(Uplink::BuiltIn(gateway)) => gateway.set_policy(policy),
                _ => switch.set_policy(policy),
            }
            refreshed = Instant::now();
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

/// Confine the switch of a built-in gateway, its sockets open, to what it
/// still needs ([`sandbox`]), and say in the log what that came to. A passt
/// gateway is a process the switch starts, and starts again; an export's
/// switch reads other projects' sockets: neither is confined.
fn confine(options: &Options, uplink: Option<&Uplink>) {
    let Some(Uplink::BuiltIn(gateway)) = uplink else {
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

/// The rest of a turn, after the VMs' frames were taken: what a passt
/// sent goes to the ports, the ports send what they have queued, and the
/// built-in gateway has its turn.
fn exchange(
    uplink: Option<&mut Uplink>,
    ready: &Ready,
    switch: &mut Switch,
    ports: &mut [Port],
    drops: &mut Drops,
) -> Result<()> {
    let mut uplink = uplink;
    if let Some(Uplink::Passt(gateway)) = uplink.as_deref_mut() {
        let readable = ready.streams.first().copied().unwrap_or(false);
        gateway.exchange(readable, switch, ports, drops);
    }
    // Before the built-in gateway's turn: a port that drained now is
    // offered new data now, not at the next wake.
    let now = Instant::now();
    for (index, port) in ports.iter_mut().enumerate() {
        port.flush(ready.writable.contains(&index), now, drops);
    }
    if let Some(Uplink::BuiltIn(gateway)) = uplink {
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
    /// Log `drops`, and what the built-in gateway did not carry, where they changed.
    fn write(&mut self, drops: &Drops, uplink: Option<&Uplink>) {
        drops.report(&mut self.drops);
        if let Some(Uplink::BuiltIn(gateway)) = uplink {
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
    mut uplink: Option<&mut Uplink>,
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
            None => forward(switch, port, frame, ports, uplink.as_deref_mut(), drops),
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
    mut uplink: Option<&mut Uplink>,
    drops: &mut Drops,
) {
    let now = Instant::now();
    for out in switch.route(from, frame, now) {
        match ports.get_mut(out) {
            Some(port) => port.push(frame, now, drops),
            None => {
                if let Some(uplink) = uplink.as_deref_mut()
                    && !uplink.send(from, frame)
                {
                    drops.gateway_full += 1;
                }
            }
        }
    }
}

/// The host's IPv4 addresses, denied to egress; none when netlink cannot list them.
fn host_addresses() -> Vec<(String, Cidr)> {
    Netlink::open()
        .ok()
        .and_then(|mut netlink| hostnet::host_addresses(&mut netlink).ok())
        .unwrap_or_default()
}

/// Frames the switch could not deliver, by why, reported as they change.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Drops {
    /// Toward a VM whose queue was over [`port::QUEUE_MAX`], from its longest flow.
    vm_overflow: u64,
    /// Toward a VM that took nothing for [`port::STALL`].
    vm_stalled: u64,
    /// Toward a VM that is not running.
    vm_gone: u64,
    /// Toward a VM, for another reason.
    vm_other: u64,
    /// Toward a passt gateway, its queue full.
    gateway_full: u64,
    /// For a passt gateway, refused by the egress policy.
    denied: u64,
}

impl Drops {
    /// Log the counts if they changed since `reported`, which then holds them.
    fn report(&self, reported: &mut Self) {
        if self != reported {
            let passt = if self.gateway_full + self.denied > 0 {
                format!(
                    "; toward the gateway {} (queue full), {} (denied by policy)",
                    self.gateway_full, self.denied
                )
            } else {
                String::new()
            };
            eprintln!(
                "switch: dropped toward VMs {} (queue over its bound), {} (stalled), \
                 {} (not running), {} (other){passt}",
                self.vm_overflow, self.vm_stalled, self.vm_gone, self.vm_other,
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
    /// By the order they were given to [`wait`] in, each polled descriptor
    /// that has something to read, or has closed.
    streams: Vec<bool>,
    /// The ports, by index, whose sockets have room for what they queue.
    writable: Vec<usize>,
}

/// How often the switch looks at ports with frames queued, so a stuck one
/// is found within [`port::STALL`] of it.
const QUEUED_TICK: Duration = Duration::from_millis(100);

/// Wait for a datagram on `socket`, for one of `polled` (a passt's stream,
/// with the events it is wanted for, or the built-in gateway's poll set), or
/// for room in a port's socket that has frames queued; up to [`TICK`], or
/// [`QUEUED_TICK`] while any port has, or `limit` when that is sooner.
fn wait(
    socket: &OwnedFd,
    polled: &[Option<(libc::c_int, libc::c_short)>],
    ports: &[Port],
    limit: Option<Duration>,
) -> Result<Ready> {
    let mut polls = vec![libc::pollfd {
        fd: socket.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    }];
    // Index into polls of each of `polled`, when it is there.
    let mut stream_at = Vec::with_capacity(polled.len());
    for stream in polled {
        stream_at.push(stream.map(|(fd, events)| {
            polls.push(libc::pollfd {
                fd,
                events,
                revents: 0,
            });
            polls.len() - 1
        }));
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
    let streams = stream_at
        .iter()
        .map(|at| {
            at.is_some_and(|at| {
                polls[at].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0
            })
        })
        .collect();
    Ok(Ready {
        socket: polls[0].revents & libc::POLLIN != 0,
        streams,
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

    fn ipv4_to(destination: [u8; 4]) -> Vec<u8> {
        let mut header = vec![0x45, 0, 0, 20, 0, 0, 0, 0, 64, 6, 0, 0, 10, 30, 0, 2];
        header.extend(destination);
        frame(B, A, [0x08, 0x00], &header)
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
    fn the_gateway_gets_arp_for_itself_dns_and_public_ipv4_only() {
        let policy = egress_policy();
        let to_gateway = (A, GATEWAY_MAC);
        assert!(policy.allows(&arp_op(BROADCAST, 1, (A, VM_A), ([0; 6], GW_IP))));
        assert!(
            !policy.allows(&arp_op(BROADCAST, 1, (A, VM_A), ([0; 6], VM_B))),
            "ARP for another VM: passt would answer it as its own"
        );
        assert!(
            !policy.allows(&arp_op(GATEWAY_MAC, 2, (A, VM_A), (GATEWAY_MAC, GW_IP))),
            "ARP reply"
        );
        assert!(policy.allows(&datagram(to_gateway, (VM_A, GW_IP), UDP, 53, 0)));
        assert!(policy.allows(&datagram(to_gateway, (VM_A, GW_IP), TCP, 53, 0)));
        assert!(
            !policy.allows(&datagram(to_gateway, (VM_A, GW_IP), TCP, 22, 0)),
            "the gateway's other ports"
        );
        assert!(
            !policy.allows(&datagram(to_gateway, (VM_A, GW_IP), UDP, 53, 0x2000)),
            "a fragment, whose ports later fragments do not repeat"
        );
        assert!(policy.allows(&ipv4_to([1, 1, 1, 1])));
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
            assert!(!policy.allows(&ipv4_to(denied)), "{denied:?}");
        }
        assert!(!policy.allows(&frame(B, A, [0x86, 0xdd], &[0; 40])), "IPv6");
        assert!(!policy.allows(&frame(B, A, [0x81, 0x00], &[0; 40])), "VLAN");
        assert!(
            !policy.allows(&frame(B, A, [0x08, 0x00], &[0x45; 10])),
            "short IPv4"
        );
    }

    /// Two VM ports, 0 and 1, and the gateway on 2.
    fn egress_switch() -> Switch {
        Switch::new(
            3,
            Some(ToGateway::Frames(Policy::new(cidr("10.30.0.0/24"), &[]))),
        )
    }

    #[test]
    fn only_frames_for_the_gateway_reach_it_and_none_flood_to_it() {
        let now = Instant::now();
        let mut switch = egress_switch();
        assert_eq!(switch.gateway(), Some(2));
        let public = datagram((A, GATEWAY_MAC), (VM_A, [1, 1, 1, 1]), TCP, 443, 0);
        assert_eq!(switch.route(0, &public, now), [2], "not flooded to the VMs");
        let denied = datagram((A, GATEWAY_MAC), (VM_A, [192, 168, 1, 1]), TCP, 443, 0);
        assert_eq!(switch.route(0, &denied, now), [] as [usize; 0]);
        let unknown = datagram((A, B), (VM_A, [1, 1, 1, 1]), TCP, 443, 0);
        assert_eq!(
            switch.route(0, &unknown, now),
            [1],
            "flooded to the VMs, not to passt, which proxies whatever it gets"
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
            "the gateway's frames go through from_gateway"
        );
    }

    #[test]
    fn the_gateway_s_frames_go_by_address_to_where_it_was_last_seen() {
        let now = Instant::now();
        let mut switch = egress_switch();
        switch.route(0, &arp_op(BROADCAST, 1, (A, VM_A), ([0; 6], GW_IP)), now);
        switch.route(
            1,
            &datagram((B, GATEWAY_MAC), (VM_B, [1, 1, 1, 1]), TCP, 443, 0),
            now,
        );
        // passt sends to the last MAC it saw, B's, whoever the frame is for.
        let mut for_a = datagram((GATEWAY_MAC, B), ([1, 1, 1, 1], VM_A), TCP, 40000, 0);
        assert_eq!(switch.from_gateway(&mut for_a, now), Some(0));
        assert_eq!(for_a[0..6], A, "rewritten for A");
        let mut for_b = datagram((GATEWAY_MAC, B), ([1, 1, 1, 1], VM_B), TCP, 40000, 0);
        assert_eq!(switch.from_gateway(&mut for_b, now), Some(1));
        let mut unknown = datagram((GATEWAY_MAC, B), ([1, 1, 1, 1], [10, 30, 0, 9]), TCP, 1, 0);
        assert_eq!(switch.from_gateway(&mut unknown, now), None);
        let mut stale = datagram((GATEWAY_MAC, B), ([1, 1, 1, 1], VM_A), TCP, 40000, 0);
        assert_eq!(switch.from_gateway(&mut stale, now + AGEING), None);
        let mut forged = datagram((A, B), ([1, 1, 1, 1], VM_A), TCP, 40000, 0);
        assert_eq!(
            switch.from_gateway(&mut forged, now),
            None,
            "not from passt's MAC"
        );
    }

    #[test]
    fn of_the_gateway_s_arp_only_replies_as_254_pass_rewritten() {
        let now = Instant::now();
        let mut switch = egress_switch();
        switch.route(0, &arp_op(BROADCAST, 1, (A, VM_A), ([0; 6], GW_IP)), now);
        let mut reply = arp_op(B, 2, (GATEWAY_MAC, GW_IP), (B, VM_A));
        assert_eq!(switch.from_gateway(&mut reply, now), Some(0));
        assert_eq!(reply[0..6], A);
        assert_eq!(reply[32..38], A, "the target MAC too");
        let mut posing = arp_op(A, 2, (GATEWAY_MAC, VM_B), (A, VM_A));
        assert_eq!(
            switch.from_gateway(&mut posing, now),
            None,
            "passt answering for another VM's address"
        );
        let mut request = arp_op(BROADCAST, 1, (GATEWAY_MAC, GW_IP), ([0; 6], VM_A));
        assert_eq!(
            switch.from_gateway(&mut request, now),
            None,
            "its requests, which carry the host's LAN neighbours too"
        );
    }

    #[test]
    fn addresses_outside_the_subnet_or_the_gateway_s_are_not_learned() {
        let now = Instant::now();
        let mut switch = egress_switch();
        for address in [GW_IP, [10, 30, 0, 0], [10, 30, 0, 255], [10, 31, 0, 2]] {
            switch.route(
                0,
                &datagram((A, GATEWAY_MAC), (address, [1, 1, 1, 1]), TCP, 443, 0),
                now,
            );
            let mut back = datagram((GATEWAY_MAC, A), ([1, 1, 1, 1], address), TCP, 1, 0);
            assert_eq!(switch.from_gateway(&mut back, now), None, "{address:?}");
        }
    }

    #[test]
    fn options_round_trip_and_name_their_process() {
        let options = Options {
            project: "demo".to_owned(),
            network: "lan".to_owned(),
            dir: PathBuf::from("/run/user/1000/pontoon/demo/.net"),
            egress: Some(cidr("10.30.0.0/24")),
            passt: false,
            segment: None,
            ports: vec![PathBuf::from("/a.sock"), PathBuf::from("/b.sock")],
        };
        let after: Vec<OsString> = options.args()[1..].iter().map(OsString::from).collect();
        assert_eq!(Options::parse(&after).unwrap(), options);
        let mut argv = vec!["/proc/self/exe".to_owned()];
        argv.extend(options.args());
        assert!(options.is(&argv));
        assert!(options.same_network(&argv));
        let other = Options {
            ports: vec![PathBuf::from("/a.sock")],
            ..options.clone()
        };
        assert!(!other.is(&argv));
        assert!(other.same_network(&argv));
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
                port: 3128,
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
        header.extend([0; 16]);
        frame(macs.1, macs.0, [0x08, 0x00], &header)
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
            passt: false,
            segment: Some(Segment {
                registry: PathBuf::from("/r/.attachments"),
                export: "http".to_owned(),
                proxy: Ipv4Addr::from(PROXY_IP),
                port: 3128,
                proxy_mac: PROXY_MAC,
            }),
            ports: vec![PathBuf::from("/r/proxy/net1.sock")],
        };
        let after: Vec<OsString> = options.args()[1..].iter().map(OsString::from).collect();
        assert_eq!(Options::parse(&after).unwrap(), options);
    }
}
