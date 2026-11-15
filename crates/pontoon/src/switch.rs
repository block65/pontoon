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
//! An egress network has one port more: a QEMU with no guest (`-M none`)
//! whose user-mode network stack (libslirp) answers as the subnet's `.254` and
//! carries the VMs' connections out through ordinary sockets of the user
//! pontoon runs as, so no host privilege is involved. That stack would also
//! reach the host's loopback (it maps `.254` there), the host's LAN and the
//! host's own addresses, so the switch passes it only ARP and IPv4 frames for
//! destinations outside [`egress::denied`] and the network's own subnet.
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
//! or the runtime directory going with the user's session), and the gateway
//! QEMU with it.

use std::collections::HashMap;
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
use crate::hostnet::{self, Cidr};
use crate::netlink::Netlink;
use crate::vmstate::QEMU;

/// The hidden command a switch runs as:
/// `pontoon __switch PROJECT NETWORK DIR [--egress SUBNET] [--segment REGISTRY EXPORT PROXY:PORT MAC] -- PORT...`.
pub const COMMAND: &str = "__switch";

/// How long a gateway QEMU may take to bind its socket at startup.
const GATEWAY_START: Duration = Duration::from_secs(5);
/// How long a gateway must outlive binding its socket to count as started.
const GATEWAY_SETTLE: Duration = Duration::from_millis(300);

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

/// A network's switch files in `dir`, the project's [`crate::socknet::NET_DIR`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Files {
    /// The socket the switch binds; every port sends to it.
    pub socket: PathBuf,
    /// The pidfile the switch holds a lock on from the moment it forwards
    /// (its gateway, if any, running) for as long as it runs.
    pub pid: PathBuf,
    /// The socket the gateway QEMU of an egress network binds.
    pub gateway: PathBuf,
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
            gateway: dir.join(format!("{network}.gw.sock")),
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

/// The QEMU that is an egress network's gateway: no guest, its user-mode
/// network stack joined by a hub to a datagram socket on the switch.
///
/// The stack's DNS address is the subnet's own network address and its DHCP
/// pool starts at the broadcast address, both addresses no VM takes, so it
/// answers ARP for `.254` and nothing a VM may be given. IPv6 is off.
#[must_use]
pub fn gateway_argv(options: &Options, subnet: Cidr) -> Vec<String> {
    let files = options.files();
    let network = subnet.network();
    let host = subnet
        .host_address()
        .map_or(network.address, |host| host.address);
    vec![
        QEMU.to_owned(),
        "-name".to_owned(),
        format!(
            "guest=pontoon-gateway.{}.{}",
            options.project, options.network
        ),
        "-M".to_owned(),
        "none".to_owned(),
        "-nodefaults".to_owned(),
        "-display".to_owned(),
        "none".to_owned(),
        "-netdev".to_owned(),
        format!(
            "user,id=slirp,net={network},host={host},dns={},dhcpstart={},ipv6=off",
            network.address,
            subnet.broadcast()
        ),
        "-netdev".to_owned(),
        format!(
            "dgram,id=switch,local.type=unix,local.path={},remote.type=unix,remote.path={}",
            files.gateway.display(),
            files.socket.display()
        ),
        "-netdev".to_owned(),
        "hubport,id=hub0,hubid=0,netdev=slirp".to_owned(),
        "-netdev".to_owned(),
        "hubport,id=hub1,hubid=0,netdev=switch".to_owned(),
    ]
}

/// What may reach an egress network's gateway.
#[derive(Debug, Clone, PartialEq)]
pub struct Policy {
    deny: Vec<Cidr>,
}

impl Policy {
    /// The policy for `subnet` on a host with `host_addresses`.
    #[must_use]
    pub fn new(subnet: Cidr, host_addresses: &[(String, Cidr)]) -> Self {
        let mut deny = egress::denied(host_addresses);
        deny.push(subnet.network());
        Self { deny }
    }

    /// Whether `frame` may go to the gateway: ARP, or IPv4 for a destination
    /// not denied. Everything else, IPv6 and VLAN-tagged frames included, is not.
    #[must_use]
    pub fn allows(&self, frame: &[u8]) -> bool {
        const ARP: [u8; 2] = [0x08, 0x06];
        const IPV4: [u8; 2] = [0x08, 0x00];
        match frame.get(12..14) {
            Some(kind) if kind == ARP => true,
            Some(kind) if kind == IPV4 => match frame.get(30..34) {
                Some(&[a, b, c, d]) => {
                    let destination = Ipv4Addr::new(a, b, c, d);
                    !self.deny.iter().any(|net| net.contains(destination))
                }
                _ => false,
            },
            _ => false,
        }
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
        const ARP: [u8; 2] = [0x08, 0x06];
        const IPV4: [u8; 2] = [0x08, 0x00];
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
    let version_ihl = *frame.get(14)?;
    let header = usize::from(version_ihl & 0x0f) * 4;
    if version_ihl >> 4 != 4 || header < 20 || frame.get(23) != Some(&6) {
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
        address(26)?,
        address(30)?,
        port(14 + header)?,
        port(14 + header + 2)?,
    ))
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
fn load_segment(segment: &Segment, ports: &mut Vec<Address>, fixed: usize) -> Isolation {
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
        ports.push(address);
        consumers.push((mac, record.address));
    }
    Isolation::new(segment, consumers)
}

/// The forwarding table and the decision where each frame goes.
#[derive(Debug, Clone)]
pub struct Switch {
    ports: usize,
    gateway: Option<usize>,
    policy: Option<Policy>,
    table: HashMap<[u8; 6], (usize, Instant)>,
}

impl Switch {
    /// A switch of `ports` ports, the last of them the gateway when `policy` is given.
    #[must_use]
    pub fn new(ports: usize, policy: Option<Policy>) -> Self {
        Self {
            ports,
            gateway: policy.as_ref().map(|_| ports.saturating_sub(1)),
            policy,
            table: HashMap::new(),
        }
    }

    /// Replace the egress policy, as the host's addresses change.
    pub fn set_policy(&mut self, policy: Policy) {
        if self.policy.is_some() {
            self.policy = Some(policy);
        }
    }

    /// The ports `frame`, arriving on port `from` at `now`, goes out of; its source is learned.
    pub fn route(&mut self, from: usize, frame: &[u8], now: Instant) -> Vec<usize> {
        let (Some(destination), Some(source)) = (frame.get(0..6), frame.get(6..12)) else {
            return Vec::new();
        };
        if frame.len() < 14 || from >= self.ports {
            return Vec::new();
        }
        if source[0] & 1 == 0 {
            self.learn(source, from, now);
        }
        let known = (destination[0] & 1 == 0)
            .then(|| self.table.get(destination))
            .flatten()
            .filter(|(_, seen)| now.duration_since(*seen) < AGEING)
            .map(|(port, _)| *port);
        let mut out: Vec<usize> = match known {
            Some(port) if port == from => Vec::new(),
            Some(port) => vec![port],
            None => (0..self.ports).filter(|&port| port != from).collect(),
        };
        if let (Some(gateway), Some(policy)) = (self.gateway, &self.policy)
            && !policy.allows(frame)
        {
            out.retain(|&port| port != gateway);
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
    let mut ports: Vec<Address> = options
        .ports
        .iter()
        .map(|port| Address::new(port))
        .collect::<Result<_>>()?;
    let mut gateway = match options.egress {
        Some(subnet) => {
            ports.push(Address::new(&files.gateway)?);
            let mut gateway = Gateway::new(gateway_argv(&options, subnet));
            gateway.start(&files.gateway)?;
            Some(gateway)
        }
        None => None,
    };
    // Locked only now, so a launch waiting on the lock fails when the gateway does.
    let Some(_lock) = lock(&files.pid)? else {
        bail!("another switch holds {}", files.pid.display());
    };
    let policy = options
        .egress
        .map(|subnet| Policy::new(subnet, &host_addresses()));
    let mut switch = Switch::new(ports.len(), policy);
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
    loop {
        if let Some(gateway) = &mut gateway {
            gateway.keep_running();
        }
        if readable(&socket, TICK)? {
            for _ in 0..BATCH {
                let Some((length, from)) = receive(&socket, &mut buffer)? else {
                    break;
                };
                let Some(port) = ports.iter().position(|port| port.matches(&from)) else {
                    continue;
                };
                let frame = &buffer[..length];
                if let Some(isolation) = &isolation {
                    if let Some(out) = isolation.route(port, frame) {
                        ports[out].send(&socket, frame);
                    }
                    continue;
                }
                for out in switch.route(port, frame, Instant::now()) {
                    ports[out].send(&socket, frame);
                }
            }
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

/// The host's IPv4 addresses, denied to egress; none when netlink cannot list them.
fn host_addresses() -> Vec<(String, Cidr)> {
    Netlink::open()
        .ok()
        .and_then(|mut netlink| hostnet::host_addresses(&mut netlink).ok())
        .unwrap_or_default()
}

/// An egress network's gateway QEMU, started again when it exits.
struct Gateway {
    argv: Vec<String>,
    child: Option<Child>,
    started: Instant,
    backoff: Duration,
}

impl Gateway {
    fn new(argv: Vec<String>) -> Self {
        Self {
            argv,
            child: None,
            started: Instant::now(),
            backoff: Duration::ZERO,
        }
    }

    /// Start the gateway and wait until it has bound `socket` and still runs a moment later.
    fn start(&mut self, socket: &Path) -> Result<()> {
        let deadline = Instant::now() + GATEWAY_START;
        self.spawn()?;
        let mut bound: Option<Instant> = None;
        loop {
            if let Some(child) = &mut self.child
                && let Some(status) = child.try_wait()?
            {
                bail!(
                    "the egress gateway (QEMU's user-mode network) exited with {status} while starting"
                );
            }
            match bound {
                Some(at) if at.elapsed() >= GATEWAY_SETTLE => return Ok(()),
                None if socket.exists() => bound = Some(Instant::now()),
                None if Instant::now() >= deadline => {
                    bail!(
                        "the egress gateway did not bind {} within {}s",
                        socket.display(),
                        GATEWAY_START.as_secs()
                    );
                }
                _ => {}
            }
            std::thread::sleep(Duration::from_millis(20));
        }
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

    fn spawn(&mut self) -> Result<()> {
        self.started = Instant::now();
        let Some((program, args)) = self.argv.split_first() else {
            bail!("the gateway has no command line");
        };
        let mut command = Command::new(program);
        command.args(args).stdin(Stdio::null());
        // SAFETY: prctl is async-signal-safe and touches no memory of the parent's.
        unsafe {
            command.pre_exec(|| {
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
        let child = command
            .spawn()
            .with_context(|| format!("cannot start the gateway {program}"))?;
        eprintln!("switch: gateway started (pid={})", child.id());
        self.child = Some(child);
        Ok(())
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

    /// Send `frame` here without waiting: a peer that is not running, or
    /// whose queue is full, loses it, as a congested switch port would.
    fn send(&self, socket: &OwnedFd, frame: &[u8]) {
        // SAFETY: frame and raw are valid for the lengths given.
        unsafe {
            libc::sendto(
                socket.as_raw_fd(),
                frame.as_ptr().cast(),
                frame.len(),
                libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
                (&raw const self.raw).cast(),
                self.length,
            );
        }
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

/// Whether `socket` has a datagram waiting, waiting up to `timeout`.
fn readable(socket: &OwnedFd, timeout: Duration) -> Result<bool> {
    let mut poll = libc::pollfd {
        fd: socket.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let millis = libc::c_int::try_from(timeout.as_millis()).unwrap_or(libc::c_int::MAX);
    // SAFETY: poll is given one valid pollfd.
    let rc = unsafe { libc::poll(&raw mut poll, 1, millis) };
    if rc < 0 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            return Ok(false);
        }
        bail!("cannot poll the switch socket: {error}");
    }
    Ok(rc > 0)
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
    const BROADCAST: [u8; 6] = [0xff; 6];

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

    #[test]
    fn the_gateway_gets_arp_and_public_ipv4_only() {
        let policy = Policy::new(
            cidr("10.30.0.0/24"),
            &[
                ("eth0".to_owned(), cidr("203.0.113.7/24")),
                ("lo".to_owned(), cidr("127.0.0.1/8")),
            ],
        );
        assert!(policy.allows(&frame(BROADCAST, A, [0x08, 0x06], &[0; 28])));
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
    fn the_policy_keeps_denied_frames_from_the_gateway_port_only() {
        let now = Instant::now();
        let mut switch = Switch::new(3, Some(Policy::new(cidr("10.30.0.0/24"), &[])));
        let local = ipv4_to([10, 30, 0, 254]);
        assert_eq!(switch.route(0, &local, now), [1]);
        let public = ipv4_to([1, 1, 1, 1]);
        assert_eq!(switch.route(0, &public, now), [1, 2]);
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
    fn the_gateway_answers_only_as_254() {
        let options = Options {
            project: "demo".to_owned(),
            network: "wan".to_owned(),
            dir: PathBuf::from("/r"),
            egress: Some(cidr("10.30.0.0/24")),
            segment: None,
            ports: Vec::new(),
        };
        let argv = gateway_argv(&options, cidr("10.30.0.0/24"));
        assert!(argv.contains(
            &"user,id=slirp,net=10.30.0.0/24,host=10.30.0.254,dns=10.30.0.0,dhcpstart=10.30.0.255,ipv6=off"
                .to_owned()
        ));
        assert!(argv.contains(
            &"dgram,id=switch,local.type=unix,local.path=/r/wan.gw.sock,remote.type=unix,remote.path=/r/wan.sock"
                .to_owned()
        ));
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
