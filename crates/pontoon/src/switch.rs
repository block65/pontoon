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
//! An egress network has one port more, its gateway: a passt process the
//! switch starts with one end of a stream socketpair, which answers as the
//! subnet's `.254` and carries the VMs' connections out through ordinary
//! sockets of the user pontoon runs as, so no host privilege is involved.
//! passt is built for one guest, so the switch adapts it to many:
//!
//! - passt proxies whatever it is sent and answers ARP for nearly any
//!   address, so it is sent only frames for its own MAC, filtered by
//!   [`Policy`] (IPv4 for destinations outside [`egress::denied`] and the
//!   network's subnet, DNS to `.254`), and ARP requests for `.254`;
//! - passt addresses everything to the last MAC it saw, so its IPv4 is
//!   delivered by destination address to the port and MAC that address was
//!   last seen from, and of its ARP only replies as `.254` pass.
//!
//! passt runs with `--no-map-gw`, so `.254` is not the host's loopback, and
//! forwards DNS sent to `.254` to the host's resolver. It reaches the host's
//! LAN and its own addresses like any host socket would, which the policy denies.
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

use std::collections::{HashMap, VecDeque};
use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::{self, Write as _};
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context as _, Result, anyhow, bail};

use crate::egress;

mod port;
use crate::hostnet::{self, Cidr};
use crate::netlink::Netlink;
use port::Port;

/// The hidden command a switch runs as:
/// `pontoon __switch PROJECT NETWORK DIR [--egress SUBNET] [--segment REGISTRY EXPORT PROXY:PORT MAC] -- PORT...`.
pub const COMMAND: &str = "__switch";

/// The program an egress network's gateway runs, found on `PATH`.
pub const PASST: &str = "passt";
/// The environment variable naming the passt to run instead of `PATH`'s.
pub const ENV_PASST: &str = "PONTOON_PASST";
/// The oldest passt the gateway is known to work with: Debian trixie's.
pub const MIN_PASST: (u32, u32, u32) = (2025, 5, 3);
/// The first passt that resends a FIN it could not write (`e992b14`, "tcp:
/// Retransmit FINs like data segments"). Before it, a FIN that meets a
/// full stream while the switch holds the VM's TCP passt back is lost, so
/// a download that ends at the connection's close can hang.
pub const FIN_PASST: (u32, u32, u32) = (2026, 5, 7);

/// The passt the gateway runs: `PONTOON_PASST` when set, else `passt` on `PATH`.
#[must_use]
pub fn passt_program() -> OsString {
    std::env::var_os(ENV_PASST)
        .filter(|path| !path.is_empty())
        .unwrap_or_else(|| PASST.into())
}

/// The snapshot date and commit in `passt --version`'s first line, which
/// upstream writes `passt 2026_10_02.cba3570`, Debian `passt
/// 0.0~git20250503.587980c-2+deb13u1` and Fedora `passt 0^20250503.g587980c-1`.
#[must_use]
pub fn passt_version(output: &str) -> Option<((u32, u32, u32), String)> {
    let line = output.lines().next()?;
    let version = line.strip_prefix("passt ")?.trim();
    let bytes = version.as_bytes();
    (0..bytes.len()).find_map(|start| {
        let rest = &version[start..];
        let digits = |text: &str, n: usize| -> Option<u32> {
            let part = text.get(..n)?;
            part.bytes()
                .all(|b| b.is_ascii_digit())
                .then(|| part.parse().ok())?
        };
        if start > 0 && bytes[start - 1].is_ascii_digit() {
            return None;
        }
        let year = digits(rest, 4)?;
        let mut at = 4;
        let skip = |at: &mut usize| {
            if rest.as_bytes().get(*at) == Some(&b'_') {
                *at += 1;
            }
        };
        skip(&mut at);
        let month = digits(&rest[at..], 2)?;
        at += 2;
        skip(&mut at);
        let day = digits(&rest[at..], 2)?;
        at += 2;
        let tail = rest[at..].strip_prefix('.')?;
        let tail = tail.strip_prefix('g').unwrap_or(tail);
        let commit: String = tail.chars().take_while(char::is_ascii_hexdigit).collect();
        ((2000..3000).contains(&year)
            && (1..=12).contains(&month)
            && (1..=31).contains(&day)
            && commit.len() >= 7)
            .then_some(((year, month, day), commit))
    })
}
/// The gateway's MAC, which passt answers ARP and sends from (passt's own default).
pub const GATEWAY_MAC: [u8; 6] = [0x9a, 0x55, 0x9a, 0x55, 0x9a, 0x55];
/// The descriptor passt is given its end of the socketpair on.
const GATEWAY_FD: libc::c_int = 3;
/// How long a gateway must run after starting to count as started.
const GATEWAY_SETTLE: Duration = Duration::from_millis(300);
/// The largest frame passt's stream framing carries.
const STREAM_FRAME_MAX: usize = 65535;
/// Most bytes queued for the gateway; past it, frames for it are dropped, as
/// a datagram port's full queue drops them.
const STREAM_QUEUE_MAX: usize = 4 << 20;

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
/// The longest wait before a gateway that keeps exiting is started again.
const BACKOFF_MAX: Duration = Duration::from_secs(30);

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
                "{COMMAND}: usage: PROJECT NETWORK DIR [--egress SUBNET] \
                 [--segment REGISTRY EXPORT PROXY:PORT MAC] -- PORT..."
            )
        };
        let [project, network, dir, flags @ ..] = head else {
            return Err(usage());
        };
        let mut egress = None;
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

/// The arguments passt runs with as `subnet`'s gateway, after the program,
/// its descriptor [`GATEWAY_FD`] being its end of the switch's socketpair.
///
/// It answers as `.254` from [`GATEWAY_MAC`]. Its "guest address", which it
/// never answers ARP for, is the subnet's network address, which no VM
/// takes. IPv4 only, with no DHCP or neighbour discovery: VMs are given their
/// addresses on the kernel command line, and passt would give them all one.
#[must_use]
pub fn passt_args(subnet: Cidr) -> Vec<String> {
    let gateway = gateway_address(subnet).to_string();
    let mac = format_mac(GATEWAY_MAC);
    [
        "--foreground",
        "--quiet",
        "--fd",
        &GATEWAY_FD.to_string(),
        "--ipv4-only",
        "--no-dhcp",
        "--no-ndp",
        "--no-dhcpv6",
        "--no-ra",
        "--no-map-gw",
        "--mac-addr",
        &mac,
        "--address",
        &subnet.network().address.to_string(),
        "--netmask",
        &subnet.prefix.to_string(),
        "--gateway",
        &gateway,
        "--dns-forward",
        &gateway,
        "--mtu",
        "1500",
    ]
    .map(str::to_owned)
    .to_vec()
}

const ARP: [u8; 2] = [0x08, 0x06];
const IPV4: [u8; 2] = [0x08, 0x00];
const BROADCAST: [u8; 6] = [0xff; 6];
const TCP: u8 = 6;
const UDP: u8 = 17;
const DNS: u16 = 53;

/// What may reach an egress network's gateway.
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

    /// Whether `frame` may go to the gateway: an ARP request for the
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
                        !self.deny.iter().any(|net| net.contains(destination))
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

/// An egress network's gateway port: what may reach it, and where each VM
/// address was last seen, to deliver the gateway's frames by.
#[derive(Debug, Clone)]
struct Egress {
    port: usize,
    policy: Policy,
    addresses: HashMap<Ipv4Addr, ([u8; 6], usize, Instant)>,
}

impl Switch {
    /// A switch of `ports` ports, the last of them the gateway when `policy` is given.
    #[must_use]
    pub fn new(ports: usize, policy: Option<Policy>) -> Self {
        Self {
            ports,
            egress: policy.map(|policy| Egress {
                port: ports.saturating_sub(1),
                policy,
                addresses: HashMap::new(),
            }),
            table: HashMap::new(),
            denied: 0,
        }
    }

    /// Replace the egress policy, as the host's addresses change.
    pub fn set_policy(&mut self, policy: Policy) {
        if let Some(egress) = &mut self.egress {
            egress.policy = policy;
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
        // passt proxies whatever it is sent: only frames for its MAC, and
        // ARP requests, may reach it, and only what the policy allows.
        if let Some(egress) = &self.egress
            && (to_gateway || (destination == BROADCAST && frame.get(12..14) == Some(&ARP)))
        {
            if egress.policy.allows(frame) {
                out.push(egress.port);
            } else {
                self.denied += 1;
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
                if arp_operation(frame)? != 2 || sha != GATEWAY_MAC || spa != egress.policy.gateway
                {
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

    /// Remember the port and MAC a VM address on an egress network sends
    /// from, by its IPv4 source or ARP sender address.
    fn learn_address(&mut self, frame: &[u8], port: usize, now: Instant) {
        let Some(egress) = &mut self.egress else {
            return;
        };
        let (Some(address), Ok(mac)) = (
            ipv4_source(frame).or_else(|| arp_addresses(frame).map(|(_, sender, _)| sender)),
            <[u8; 6]>::try_from(&frame[6..12]),
        ) else {
            return;
        };
        if !egress.policy.is_vm_address(address) {
            return;
        }
        if egress.addresses.len() >= TABLE_MAX && !egress.addresses.contains_key(&address) {
            egress
                .addresses
                .retain(|_, (_, _, seen)| now.duration_since(*seen) < AGEING);
            if egress.addresses.len() >= TABLE_MAX {
                return;
            }
        }
        egress.addresses.insert(address, (mac, port, now));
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

fn run(args: &[OsString]) -> Result<()> {
    let options = Options::parse(args)?;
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
    let mut gateway = match options.egress {
        Some(subnet) => Some(Gateways::start(subnet, ports.len())?),
        None => None,
    };
    // Locked only now, so a launch waiting on the lock fails when the gateway does.
    let Some(_lock) = lock(&files.pid)? else {
        bail!("another switch holds {}", files.pid.display());
    };
    let policy = options
        .egress
        .map(|subnet| Policy::new(subnet, &host_addresses()));
    // The gateway, when there is one, is the port after the VMs'.
    let mut switch = Switch::new(ports.len() + usize::from(policy.is_some()), policy);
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
    let mut refreshed = Instant::now();
    let mut buffer = vec![0_u8; FRAME_MAX];
    let mut drops = Drops::default();
    let mut reported = Drops::default();
    let mut reported_at = Instant::now();
    loop {
        if let Some(gateway) = &mut gateway {
            gateway.keep_running();
        }
        if let Some(gateway) = &mut gateway {
            gateway.pause_for(&ports, &mut drops);
        }
        let ready = wait(&socket, gateway.as_ref(), &ports)?;
        if ready.socket {
            switch_batch(
                &socket,
                &mut buffer,
                &mut ports,
                isolation.as_ref(),
                &mut switch,
                gateway.as_mut(),
                &mut drops,
            )?;
        }
        if let Some(gateway) = &mut gateway {
            gateway.exchange(&ready.streams, &mut switch, &mut ports, &mut drops);
        }
        let now = Instant::now();
        for (index, port) in ports.iter_mut().enumerate() {
            port.flush(ready.writable.contains(&index), now, &mut drops);
        }
        drops.denied = switch.denied;
        if reported_at.elapsed() >= REPORT {
            drops.report(&mut reported);
            reported_at = Instant::now();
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
                drops.report(&mut reported);
                eprintln!("switch: {} is gone; exiting", files.socket.display());
                return Ok(());
            }
        }
        if let Some(subnet) = options.egress
            && refreshed.elapsed() >= REFRESH
        {
            switch.set_policy(Policy::new(subnet, &host_addresses()));
            refreshed = Instant::now();
        }
    }
}

/// Take up to `BATCH` frames from the VMs' `socket` and send each where
/// `isolation`, or else `switch`, routes it.
fn switch_batch(
    socket: &OwnedFd,
    buffer: &mut [u8],
    ports: &mut [Port],
    isolation: Option<&Isolation>,
    switch: &mut Switch,
    mut gateway: Option<&mut Gateways>,
    drops: &mut Drops,
) -> Result<()> {
    for _ in 0..BATCH {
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
/// `ports`, or to the `gateway`.
fn forward(
    switch: &mut Switch,
    from: usize,
    frame: &[u8],
    ports: &mut [Port],
    mut gateway: Option<&mut Gateways>,
    drops: &mut Drops,
) {
    let now = Instant::now();
    for out in switch.route(from, frame, now) {
        match ports.get_mut(out) {
            Some(port) => port.push(frame, now, drops),
            None => {
                if let Some(gateway) = gateway.as_deref_mut()
                    && !gateway.send(from, frame)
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

/// What a gateway that cannot start needs, for the errors that say so.
const GATEWAY_HELP: &str = "egress needs passt (`passt` on PATH, or PONTOON_PASST) and unprivileged user namespaces, \
     which it sandboxes itself in; or give the network `host: true`";

/// An egress network's gateway, a passt process on one end of a stream
/// socketpair, started again when it exits.
struct Gateway {
    args: Vec<String>,
    child: Option<Child>,
    stream: Option<Stream>,
    started: Instant,
    backoff: Duration,
}

impl Gateway {
    fn new(args: Vec<String>) -> Self {
        Self {
            args,
            child: None,
            stream: None,
            started: Instant::now(),
            backoff: Duration::ZERO,
        }
    }

    /// Start the gateway and wait until it still runs a moment later.
    fn start(&mut self) -> Result<()> {
        self.spawn()?;
        let settled = Instant::now() + GATEWAY_SETTLE;
        while Instant::now() < settled {
            if let Some(child) = &mut self.child
                && let Some(status) = child.try_wait()?
            {
                bail!("the egress gateway exited with {status} while starting: {GATEWAY_HELP}");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(())
    }

    fn keep_running(&mut self) {
        if let Some(child) = &mut self.child {
            match child.try_wait() {
                Ok(None) => return,
                Ok(Some(status)) => {
                    eprintln!("switch: gateway exited with {status}");
                    // A gateway that ran a while failed afresh; one that keeps exiting waits longer each time.
                    self.backoff = if self.started.elapsed() > BACKOFF_MAX {
                        Duration::ZERO
                    } else {
                        (self.backoff * 2).clamp(TICK, BACKOFF_MAX)
                    };
                    self.child = None;
                    self.stream = None;
                }
                Err(error) => {
                    eprintln!("switch: cannot wait for the gateway: {error}");
                    return;
                }
            }
        }
        if self.started.elapsed() < self.backoff {
            return;
        }
        if let Err(error) = self.spawn() {
            eprintln!("switch: {error:#}");
        }
    }

    /// Send `frame` to the gateway, if it is running; false when its queue is full.
    fn send(&mut self, frame: &[u8]) -> bool {
        self.stream
            .as_mut()
            .is_none_or(|stream| stream.queue(frame))
    }

    /// Deliver what the gateway sent, when `readable`, to the VM `ports`,
    /// and write what is queued for it. The caller leaves a TCP passt
    /// unread while its VM is behind; the datagram passt is always read in
    /// full, as passt drops a UDP reply it cannot write, so the ports queue
    /// instead. A stream that closes or fails is dropped; passt exits with
    /// it and is started again.
    fn exchange(
        &mut self,
        readable: bool,
        only: Option<usize>,
        switch: &mut Switch,
        ports: &mut [Port],
        drops: &mut Drops,
    ) {
        let Some(stream) = &mut self.stream else {
            return;
        };
        if readable {
            match stream.read(READ_ROUND) {
                Read::Frames(frames) => {
                    for mut frame in frames {
                        let now = Instant::now();
                        if let Some(out) = switch.from_gateway(&mut frame, now)
                            && only.is_none_or(|only| only == out)
                            && let Some(port) = ports.get_mut(out)
                        {
                            port.push(&frame, now, drops);
                        }
                    }
                }
                Read::Closed => {
                    eprintln!("switch: the gateway closed its stream");
                    self.stream = None;
                    return;
                }
            }
        }
        if let Err(error) = stream.flush() {
            eprintln!("switch: cannot write to the gateway: {error}");
            self.stream = None;
        }
    }

    fn spawn(&mut self) -> Result<()> {
        self.started = Instant::now();
        let (ours, theirs) = stream_pair()?;
        let theirs_fd = theirs.as_raw_fd();
        let mut command = Command::new(passt_program());
        command
            .args(&self.args)
            .stdin(Stdio::null())
            .stdout(Stdio::null());
        // SAFETY: dup2, fcntl and prctl are async-signal-safe and touch no
        // memory of the parent's.
        unsafe {
            command.pre_exec(move || {
                // passt's end on GATEWAY_FD, open across exec.
                if theirs_fd == GATEWAY_FD {
                    if libc::fcntl(GATEWAY_FD, libc::F_SETFD, 0) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                } else if libc::dup2(theirs_fd, GATEWAY_FD) < 0 {
                    return Err(io::Error::last_os_error());
                }
                // The gateway goes when the switch does, however the switch goes.
                if libc::prctl(
                    libc::PR_SET_PDEATHSIG,
                    libc::c_ulong::try_from(libc::SIGKILL).unwrap_or_default(),
                    0,
                    0,
                    0,
                ) != 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = command.spawn().with_context(|| {
            format!(
                "cannot start the gateway {}: {GATEWAY_HELP}",
                passt_program().to_string_lossy()
            )
        })?;
        drop(theirs);
        eprintln!("switch: gateway started (pid={})", child.id());
        self.child = Some(child);
        self.stream = Some(Stream::new(ours));
        Ok(())
    }
}

/// Most bytes a VM's port may queue before the switch stops reading its
/// TCP gateway's stream, and the bytes it reads again under.
const PAUSE: usize = 4 << 20;
const RESUME: usize = 3584 << 10;
/// Most bytes read from one gateway stream in one turn of the loop, so a
/// pause takes effect within that much.
const READ_ROUND: usize = 256 << 10;

/// An egress network's gateways: passt split by IP protocol.
///
/// passt has no congestion control: it sends TCP up to the guest's window
/// as fast as its stream takes it, and resends the whole window on one
/// duplicate ACK. What it cannot write it keeps, for TCP, since it only
/// peeked the host socket; a UDP datagram it has already dequeued, and
/// loses. So each VM gets a passt of its own for TCP, which the switch
/// stops reading while that VM's port is behind, and passt waits with the
/// data in the host's socket: flow control, for that VM alone. UDP and
/// ICMP go through one passt for the network that is never paused, and a
/// DNS reply waits in the VM's queue rather than being lost in passt. A
/// frame goes by its IPv4 protocol number alone, every fragment with it.
struct Gateways {
    datagram: Gateway,
    /// By VM port: its TCP passt, and whether the switch stops reading it.
    tcp: Vec<(Gateway, bool)>,
}

impl Gateways {
    /// Start the datagram passt, waiting until it runs, and a TCP passt for
    /// each of `ports` VM ports.
    fn start(subnet: Cidr, ports: usize) -> Result<Self> {
        let mut datagram = Gateway::new(passt_role_args(subnet, Role::Datagram));
        datagram.start()?;
        let mut tcp = Vec::with_capacity(ports);
        for _ in 0..ports {
            let mut gateway = Gateway::new(passt_role_args(subnet, Role::Tcp));
            gateway.spawn()?;
            tcp.push((gateway, false));
        }
        Ok(Self { datagram, tcp })
    }

    fn keep_running(&mut self) {
        self.datagram.keep_running();
        for (gateway, _) in &mut self.tcp {
            gateway.keep_running();
        }
    }

    /// Stop reading the TCP passt of each port with more than [`PAUSE`] of
    /// TCP queued, or stuck, and read again once under [`RESUME`].
    fn pause_for(&mut self, ports: &[Port], drops: &mut Drops) {
        for ((_, paused), port) in self.tcp.iter_mut().zip(ports) {
            let queued = port.tcp_queued();
            if port.is_stuck() || queued > PAUSE {
                if !*paused {
                    drops.paused += 1;
                }
                *paused = true;
            } else if queued < RESUME {
                *paused = false;
            }
        }
    }

    /// Send `frame`, from VM port `from`, to the passt for its protocol;
    /// false when that one's queue is full.
    fn send(&mut self, from: usize, frame: &[u8]) -> bool {
        let tcp = frame.get(12..14) == Some(&IPV4) && frame.get(23) == Some(&TCP);
        match self.tcp.get_mut(from) {
            Some((gateway, _)) if tcp => gateway.send(frame),
            _ => self.datagram.send(frame),
        }
    }

    /// Every gateway's stream, with the events to wait for on it.
    fn polls(&self) -> Vec<Option<(libc::c_int, libc::c_short)>> {
        let poll = |gateway: &Gateway, paused: bool| {
            gateway.stream.as_ref().map(|stream| {
                let mut events = if paused { 0 } else { libc::POLLIN };
                if stream.wants_to_write() {
                    events |= libc::POLLOUT;
                }
                (stream.socket.as_raw_fd(), events)
            })
        };
        std::iter::once(poll(&self.datagram, false))
            .chain(
                self.tcp
                    .iter()
                    .map(|(gateway, paused)| poll(gateway, *paused)),
            )
            .collect()
    }

    /// Deliver what each gateway sent, by `readable` as [`Gateways::polls`]
    /// listed them, to the VM `ports`, and write what is queued for each.
    /// A TCP passt's frames go to its own VM alone.
    fn exchange(
        &mut self,
        readable: &[bool],
        switch: &mut Switch,
        ports: &mut [Port],
        drops: &mut Drops,
    ) {
        let ready = |index: usize| readable.get(index).copied().unwrap_or(false);
        self.datagram.exchange(ready(0), None, switch, ports, drops);
        for (index, (gateway, paused)) in self.tcp.iter_mut().enumerate() {
            gateway.exchange(
                ready(index + 1) && !*paused,
                Some(index),
                switch,
                ports,
                drops,
            );
        }
    }
}

/// Which of an egress network's passts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    /// One VM's TCP.
    Tcp,
    /// The network's UDP and ICMP, and its ARP.
    Datagram,
}

/// [`passt_args`], with those that keep passt to `role`'s protocols.
fn passt_role_args(subnet: Cidr, role: Role) -> Vec<String> {
    let mut args = passt_args(subnet);
    match role {
        Role::Tcp => args.extend(["--no-udp".to_owned(), "--no-icmp".to_owned()]),
        Role::Datagram => args.push("--no-tcp".to_owned()),
    }
    args
}

/// A connected pair of stream sockets, both close-on-exec: the switch's end
/// non-blocking, passt's blocking. passt sends with `MSG_DONTWAIT` and
/// finishes a frame a short send split with a plain `writev`, which on a
/// non-blocking socket fails with EAGAIN ("tap: partial frame send"): the
/// stream's framing is then broken and passt drops it, with every
/// connection through it. `SOCK_NONBLOCK` would set both ends.
fn stream_pair() -> Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: fds has room for the two descriptors socketpair writes.
    let rc = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        )
    };
    if rc != 0 {
        bail!("cannot create a socketpair: {}", io::Error::last_os_error());
    }
    // SAFETY: socketpair returned two new descriptors owned here alone.
    let (ours, theirs) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    // SAFETY: fcntl on a descriptor this function owns.
    let flags = unsafe { libc::fcntl(ours.as_raw_fd(), libc::F_GETFL) };
    if flags < 0
        || unsafe { libc::fcntl(ours.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } != 0
    {
        bail!(
            "cannot make the gateway stream non-blocking: {}",
            io::Error::last_os_error()
        );
    }
    Ok((ours, theirs))
}

/// The switch's end of passt's stream: each frame a 4-byte big-endian
/// length and the frame, buffered both ways as the socket allows.
struct Stream {
    socket: OwnedFd,
    buffer: Box<[u8]>,
    received: Vec<u8>,
    queued: VecDeque<u8>,
}

/// What reading the gateway's stream found.
#[derive(Debug, PartialEq, Eq)]
enum Read {
    /// Every whole frame that arrived; more may follow.
    Frames(Vec<Vec<u8>>),
    /// passt closed its end, or sent a length no frame has.
    Closed,
}

impl Stream {
    fn new(socket: OwnedFd) -> Self {
        Self {
            socket,
            buffer: vec![0_u8; STREAM_FRAME_MAX + 4].into_boxed_slice(),
            received: Vec::new(),
            queued: VecDeque::new(),
        }
    }

    /// Queue `frame`; false, and dropped, when it is too long for the
    /// framing or the queue is full.
    fn queue(&mut self, frame: &[u8]) -> bool {
        let Ok(length) = u32::try_from(frame.len()) else {
            return false;
        };
        if frame.len() > STREAM_FRAME_MAX || self.queued.len() + frame.len() > STREAM_QUEUE_MAX {
            return false;
        }
        self.queued.extend(length.to_be_bytes());
        self.queued.extend(frame);
        true
    }

    fn wants_to_write(&self) -> bool {
        !self.queued.is_empty()
    }

    /// Write what is queued, as far as the socket takes it now.
    fn flush(&mut self) -> io::Result<()> {
        while !self.queued.is_empty() {
            let (front, _) = self.queued.as_slices();
            // SAFETY: front is valid for its length.
            let written = unsafe {
                libc::send(
                    self.socket.as_raw_fd(),
                    front.as_ptr().cast(),
                    front.len(),
                    libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
                )
            };
            if written < 0 {
                let error = io::Error::last_os_error();
                return match error.kind() {
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => Ok(()),
                    _ => Err(error),
                };
            }
            self.queued
                .drain(..usize::try_from(written).unwrap_or_default());
        }
        Ok(())
    }

    /// Read what has arrived, up to about `most` bytes, and take the whole
    /// frames out of it.
    fn read(&mut self, most: usize) -> Read {
        let mut taken = 0;
        while taken < most {
            // SAFETY: the buffer is valid for its length.
            let received = unsafe {
                libc::recv(
                    self.socket.as_raw_fd(),
                    self.buffer.as_mut_ptr().cast(),
                    self.buffer.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            match received {
                0 => return Read::Closed,
                count if count > 0 => {
                    let count = usize::try_from(count).unwrap_or_default();
                    taken += count;
                    self.received.extend_from_slice(&self.buffer[..count]);
                }
                _ => match io::Error::last_os_error().kind() {
                    io::ErrorKind::WouldBlock => break,
                    io::ErrorKind::Interrupted => {}
                    _ => return Read::Closed,
                },
            }
        }
        take_frames(&mut self.received)
    }
}

/// Take every whole length-prefixed frame from the front of `received`,
/// leaving a partial one; `Closed` on a length no Ethernet frame has.
fn take_frames(received: &mut Vec<u8>) -> Read {
    let mut frames = Vec::new();
    let mut at = 0;
    while let Some(prefix) = received.get(at..at + 4) {
        let length = usize::try_from(u32::from_be_bytes(prefix.try_into().unwrap_or_default()))
            .unwrap_or(usize::MAX);
        if !(14..=STREAM_FRAME_MAX).contains(&length) {
            return Read::Closed;
        }
        let Some(frame) = received.get(at + 4..at + 4 + length) else {
            break;
        };
        frames.push(frame.to_vec());
        at += 4 + length;
    }
    received.drain(..at);
    Read::Frames(frames)
}

/// Whether passt starts as an egress gateway on this host: it needs
/// unprivileged user namespaces, without which it exits at once.
///
/// # Errors
/// passt is missing or exits while starting, with what it needs.
pub fn passt_starts() -> Result<()> {
    let subnet = Cidr::parse("10.255.255.0/24").context("the probe subnet")?;
    let mut gateway = Gateway::new(passt_args(subnet));
    let result = gateway.start();
    if let Some(child) = &mut gateway.child {
        gateway.stream = None;
        let _ = child.kill();
        let _ = child.wait();
    }
    result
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
    /// Toward the gateway, its queue full.
    gateway_full: u64,
    /// For the gateway, refused by the egress policy.
    denied: u64,
    /// Not a drop: how often the switch stopped reading a VM's TCP passt
    /// because that VM was behind.
    paused: u64,
}

impl Drops {
    /// Log the counts if they changed since `reported`, which then holds them.
    fn report(&self, reported: &mut Self) {
        if self != reported {
            eprintln!(
                "switch: dropped toward VMs {} (queue over its bound), {} (stalled), \
                 {} (not running), {} (other); toward the gateway {} (queue full), \
                 {} (denied by policy); TCP gateways paused {} times for a VM behind",
                self.vm_overflow,
                self.vm_stalled,
                self.vm_gone,
                self.vm_other,
                self.gateway_full,
                self.denied,
                self.paused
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
    /// By [`Gateways::polls`]' order, each gateway stream that has
    /// something to read, or has closed.
    streams: Vec<bool>,
    /// The ports, by index, whose sockets have room for what they queue.
    writable: Vec<usize>,
}

/// How often the switch looks at ports with frames queued, so a stuck one
/// is found within [`port::STALL`] of it.
const QUEUED_TICK: Duration = Duration::from_millis(100);

/// Wait for a datagram on `socket`, for a gateway's stream to have
/// something to read (unless paused) or room for what is queued for it, or
/// for room in a port's socket that has frames queued; up to [`TICK`], or
/// [`QUEUED_TICK`] while any port has.
fn wait(socket: &OwnedFd, gateways: Option<&Gateways>, ports: &[Port]) -> Result<Ready> {
    let mut polls = vec![libc::pollfd {
        fd: socket.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    }];
    let streams = gateways.map_or_else(Vec::new, Gateways::polls);
    // Index into polls of each gateway stream, when it has one.
    let mut stream_at = Vec::with_capacity(streams.len());
    for stream in &streams {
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
    let millis = libc::c_int::try_from(timeout.as_millis()).unwrap_or(libc::c_int::MAX);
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
    fn an_unknown_destination_floods_and_a_learned_one_goes_to_its_port() {
        let now = Instant::now();
        let mut switch = Switch::new(3, None);
        assert_eq!(switch.route(0, &frame(B, A, [8, 6], &[]), now), [1, 2]);
        assert_eq!(switch.route(1, &frame(A, B, [8, 6], &[]), now), [0]);
        assert_eq!(switch.route(0, &frame(B, A, [8, 0], &[]), now), [1]);
        assert_eq!(
            switch.route(2, &frame(BROADCAST, [2, 0, 0, 0, 0, 9], [8, 6], &[]), now),
            [0, 1]
        );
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

    #[test]
    fn passt_versions_parse_as_upstream_debian_and_fedora_write_them() {
        let parsed = |text: &str| passt_version(text);
        assert_eq!(
            parsed("passt 2026_10_02.cba3570\nCopyright Red Hat\n"),
            Some(((2026, 10, 2), "cba3570".to_owned()))
        );
        assert_eq!(
            parsed("passt 0.0~git20250503.587980c-2+deb13u1\n"),
            Some(((2025, 5, 3), "587980c".to_owned()))
        );
        assert_eq!(
            parsed("passt 0^20250503.g587980c-1.fc43\n"),
            Some(((2025, 5, 3), "587980c".to_owned()))
        );
        assert_eq!(parsed("passt unknown version\n"), None);
        assert_eq!(parsed("pasta 2026_10_02.cba3570\n"), None);
        assert_eq!(parsed(""), None);
        assert!(parsed("passt 0.0~git20230625.32660ce-1").unwrap().0 < MIN_PASST);
    }

    /// Two VM ports, 0 and 1, and the gateway on 2.
    fn egress_switch() -> Switch {
        Switch::new(3, Some(Policy::new(cidr("10.30.0.0/24"), &[])))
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
    fn frames_are_taken_whole_from_the_stream_however_they_arrive() {
        let one = frame(A, B, IPV4, &[1; 20]);
        let two = frame(B, A, ARP, &[2; 28]);
        let mut stream = Vec::new();
        for frame in [&one, &two] {
            stream.extend(u32::try_from(frame.len()).unwrap().to_be_bytes());
            stream.extend(frame.iter());
        }
        for split in 0..stream.len() {
            let mut received = stream[..split].to_vec();
            let Read::Frames(mut frames) = take_frames(&mut received) else {
                panic!("closed at {split}");
            };
            received.extend(&stream[split..]);
            let Read::Frames(rest) = take_frames(&mut received) else {
                panic!("closed after {split}");
            };
            frames.extend(rest);
            assert_eq!(frames, [one.clone(), two.clone()], "split at {split}");
            assert!(received.is_empty(), "split at {split}");
        }
        let mut short = 13_u32.to_be_bytes().to_vec();
        short.extend([0; 13]);
        assert_eq!(take_frames(&mut short), Read::Closed);
        let mut long = 65536_u32.to_be_bytes().to_vec();
        assert_eq!(take_frames(&mut long), Read::Closed);
    }

    #[test]
    fn only_the_switchs_end_of_the_gateway_stream_is_non_blocking() {
        let (ours, theirs) = stream_pair().unwrap();
        // SAFETY: F_GETFL on descriptors the test owns.
        let flags = |fd: &OwnedFd| unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
        assert_ne!(flags(&ours) & libc::O_NONBLOCK, 0, "the switch's end");
        assert_eq!(flags(&theirs) & libc::O_NONBLOCK, 0, "passt's end");
    }

    #[test]
    fn a_full_queue_drops_frames_for_the_gateway() {
        let (ours, _theirs) = stream_pair().unwrap();
        let mut stream = Stream::new(ours);
        let big = vec![0; STREAM_FRAME_MAX];
        stream.queue(&vec![0; STREAM_FRAME_MAX + 1]);
        assert!(!stream.wants_to_write(), "too long for the framing");
        while stream.queued.len() + big.len() <= STREAM_QUEUE_MAX {
            stream.queue(&big);
        }
        let full = stream.queued.len();
        stream.queue(&big);
        assert_eq!(stream.queued.len(), full);
    }

    #[test]
    fn options_round_trip_and_name_their_process() {
        let options = Options {
            project: "demo".to_owned(),
            network: "lan".to_owned(),
            dir: PathBuf::from("/run/user/1000/pontoon/demo/.net"),
            egress: Some(cidr("10.30.0.0/24")),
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

    #[test]
    fn passt_answers_as_254_without_the_host_s_loopback_or_dhcp() {
        let args = passt_args(cidr("10.30.0.0/24"));
        let value = |flag: &str| {
            args.iter()
                .position(|arg| arg == flag)
                .and_then(|at| args.get(at + 1))
                .map(String::as_str)
        };
        assert_eq!(value("--gateway"), Some("10.30.0.254"));
        assert_eq!(value("--dns-forward"), Some("10.30.0.254"));
        assert_eq!(value("--address"), Some("10.30.0.0"), "no VM's address");
        assert_eq!(value("--netmask"), Some("24"));
        assert_eq!(value("--mac-addr"), Some("9a:55:9a:55:9a:55"));
        assert_eq!(value("--fd"), Some("3"));
        for flag in ["--no-map-gw", "--no-dhcp", "--ipv4-only", "--foreground"] {
            assert!(args.iter().any(|arg| arg == flag), "{flag}");
        }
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
