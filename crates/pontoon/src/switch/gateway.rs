//! An egress network's gateway, built in: the subnet's `.254`, answered by
//! the switch itself and carried out through ordinary sockets of the user
//! pontoon runs as, so no host privilege and no other program is involved.
//!
//! The protocols are `slirm`'s: each VM port is a point-to-point link with a
//! [`Relay`] of its own, which answers ARP as `.254`, terminates the VM's TCP,
//! and hands every new flow to [`Verdicts`]. One [`SocketEgress`] carries the
//! flows of all ports. This file holds no protocol state: it decides what
//! each flow may reach, gives the relays their frames and their turns, and
//! says how long the switch may sleep.
//!
//! What a VM reaches is decided once per flow, not per frame:
//!
//! - DNS to `.254`, UDP or TCP, is carried to the host's first nameserver
//!   ([`ResolverFile`]), which is followed when the host changes it; any
//!   other port of `.254` is refused, and `.254` answers ping itself;
//! - a TCP destination the network's `allow` lists is connected to;
//! - a destination the [`Policy`] denies (private and reserved ranges, the
//!   host's own networks, the subnet; with no `egress`, any) is answered with ICMP "communication
//!   administratively prohibited", so a connection to it fails at once;
//! - everything else is connected to the destination it asked for.
//!
//! A VM that reads slowly holds its own downloads back and no one else's:
//! a relay sends a port only what the port's gates allow
//! ([`Port::gate_open`]), and what it does not send stays in the host's
//! sockets, where the far end sees a full window. Nothing is dropped to
//! make room.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsFd as _, AsRawFd as _, RawFd};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, anyhow};
use slirm::link::Ethernet;
use slirm::{
    Admission, Class, Clock as _, Decision, Egress, FlowKey, FlowProtocol, FrameSink, IcmpClass,
    MemoryAccount, Relay, RelayConfig, Request, SinkRefused, Stopped, SystemClock, Target, Verdict,
};
use slirm_sockets::resolver::ResolverFile;
use slirm_sockets::{SocketEgress, SocketEgressConfig};

use super::port::{Origin, Port};
use super::{Drops, GATEWAY_MAC, Policy, TICK, gateway_address};
use crate::hostnet::Cidr;

/// Most frames taken from the VMs before the relays are serviced: what a
/// relay's answer queue holds, so a batch's answers all fit.
pub(super) const BATCH: usize = slirm::DEFAULT_ANSWER_HEADROOM;
/// The memory the connections of one switch may hold in buffers; each
/// port's own share is `slirm`'s default, half of this.
const MEMORY: usize = 128 << 20;
/// The size of each connection's two buffers, while its port's share of
/// [`MEMORY`] is under half used; past that `slirm` gives a new connection
/// its small ones. What a buffer holds is the most a flow has on its way to
/// the VM: with `slirm`'s default of 64 KiB one download carried about a
/// fifth less than with this size.
const BUFFER: usize = 256 << 10;
/// [`BUFFER`] on a network whose `mtu` is over [`MTU`]: 256 KiB holds four
/// 64 KiB segments, and a 1-vCPU guest sending at a 65520 MTU went from
/// 7.7-9.6 Gbit/s to 10.4-11.1 with this size (three runs each).
const LARGE_BUFFER: usize = 1 << 20;
/// New connections, datagram flows and pings a VM may start a second.
const NEW_FLOW_RATE: u32 = 1000;
/// How many of them may come back to back: the VM's cap on connections.
const NEW_FLOW_BURST: u32 = 1024;
/// Sockets the switch wants for flows, when the descriptor limit allows.
pub const SOCKETS: usize = 4096;
/// Descriptors kept for the switch itself, besides one for each port.
pub const RESERVED: usize = 64;
/// How often a relay held at a closed gate is looked at all the same, for
/// the timers that need no room.
const BLOCKED_LOOK: Duration = Duration::from_secs(1);
/// The largest IP packet a VM's interface carries, unless its network sets `mtu`.
pub const MTU: u16 = 1500;
const DNS: u16 = 53;

/// A test hook: `ADDRESS:PORT=ADDRESS:PORT` in this variable, read when the
/// switch starts, connects flows for the first to the second, so a load
/// test reaches a server on the host. Only the user who starts pontoon can
/// set it; a VM cannot.
pub const ENV_REDIRECT: &str = "PONTOON_EGRESS_REDIRECT";

/// A test hook: the size in bytes of each connection's two buffers, in place
/// of [`BUFFER`], read when the switch starts, so a load test measures the
/// throughput another size gives.
pub const ENV_BUFFER: &str = "PONTOON_EGRESS_BUFFER";

/// The host's resolver file and the nameserver a gateway started now
/// would carry `.254`'s DNS to, if the file names a usable one.
#[must_use]
pub fn host_nameserver() -> (std::path::PathBuf, Option<IpAddr>) {
    let resolver = ResolverFile::system();
    (resolver.path().to_owned(), resolver.nameserver())
}

/// `ENV_REDIRECT`'s value as the two addresses it names.
#[must_use]
pub fn parse_redirect(text: &str) -> Option<(SocketAddr, SocketAddr)> {
    let (from, to) = text.split_once('=')?;
    Some((from.trim().parse().ok()?, to.trim().parse().ok()?))
}

/// What becomes of each new flow: the whole product policy.
#[derive(Debug, Clone, PartialEq)]
pub struct Verdicts {
    policy: Policy,
    /// The host's nameserver, where DNS to `.254` goes.
    resolver: Option<SocketAddr>,
    redirect: Option<(SocketAddr, SocketAddr)>,
}

impl Verdicts {
    /// The verdicts of `policy`, with DNS to its gateway carried to
    /// `resolver` and flows for `redirect`'s first address to its second.
    #[must_use]
    pub fn new(
        policy: Policy,
        resolver: Option<SocketAddr>,
        redirect: Option<(SocketAddr, SocketAddr)>,
    ) -> Self {
        Self {
            policy,
            resolver,
            redirect,
        }
    }

    /// What `flow` is answered with.
    #[must_use]
    pub fn verdict(&self, flow: &FlowKey) -> Verdict {
        let to = flow.destination;
        let IpAddr::V4(address) = to.ip else {
            return Verdict::Unreachable(IcmpClass::Prohibited);
        };
        if let Some((from, target)) = self.redirect
            && from == SocketAddr::new(to.ip, to.port)
            && flow.protocol != FlowProtocol::Icmp
        {
            return Verdict::Connect(Target::Address(target));
        }
        if address == self.policy.gateway {
            return match self.resolver {
                Some(resolver) if to.port == DNS && flow.protocol != FlowProtocol::Icmp => {
                    Verdict::Connect(Target::Address(resolver))
                }
                _ => Verdict::Refuse,
            };
        }
        if flow.protocol == FlowProtocol::Tcp && self.policy.opens(address, to.port) {
            return Verdict::Connect(Target::Destination);
        }
        if self.policy.denies(address) {
            return Verdict::Unreachable(IcmpClass::Prohibited);
        }
        Verdict::Connect(Target::Destination)
    }
}

impl Admission for Verdicts {
    fn admit(&mut self, request: Request<'_>) -> Decision {
        Decision::Verdict(self.verdict(request.flow))
    }
}

/// One VM port's relay, and what the switch's loop remembers of it between turns.
struct Lane {
    relay: Relay,
    /// Why its last service stopped.
    stopped: Stopped,
    /// A frame or an egress event reached it since its last service.
    touched: bool,
    serviced: Instant,
}

impl Lane {
    /// Whether the last service stopped at gates of `port` that are all
    /// still closed: one class it held back whose gate has opened is work.
    /// A relay cannot see its sink and says its next work is due now; the
    /// wake is then the port making room, not the relay's word.
    fn blocked(&self, port: &Port, now: Instant) -> bool {
        let stream = self.stopped.stream;
        let datagram = self.stopped.datagram || self.stopped.answers;
        (stream || datagram)
            && !(stream && port.gate_open(Origin::Stream, now))
            && !(datagram && port.gate_open(Origin::Datagram, now))
    }

    /// How long the relay can go without a service, with nothing arriving:
    /// zero when it has work now, `None` when only a frame or an event can
    /// make work.
    fn idle(&mut self, port: &Port, now: Instant) -> Option<Duration> {
        if self.touched || self.stopped.budget {
            return Some(Duration::ZERO);
        }
        let wait = self.relay.poll_at()?.saturating_duration_since(now);
        if self.blocked(port, now) {
            let look = BLOCKED_LOOK.saturating_sub(now.saturating_duration_since(self.serviced));
            Some(wait.max(look))
        } else {
            Some(wait)
        }
    }
}

/// A port as a relay's sink: the port's gates, and its queue.
struct PortSink<'a> {
    port: &'a mut Port,
    drops: &'a mut Drops,
    now: Instant,
}

impl FrameSink for PortSink<'_> {
    fn ready(&self, class: Class) -> bool {
        let gate = match class {
            Class::Stream => Origin::Stream,
            _ => Origin::Datagram,
        };
        self.port.gate_open(gate, self.now)
    }

    fn send(&mut self, frame: &[u8]) -> Result<(), SinkRefused> {
        if self.port.push_from_gateway(frame, self.now, self.drops) {
            Ok(())
        } else {
            Err(SinkRefused)
        }
    }
}

/// What the gateway did not carry, by why, and what it holds now.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct Tally {
    /// Flows for destinations the policy denies.
    denied: u64,
    /// Flows for `.254` itself that it does not serve.
    refused: u64,
    /// Flows past a budget: the new-flow rate, the connection and
    /// datagram-flow caps, the memory account, the socket limit.
    over_budget: u64,
    /// Frames a port would not take from its relay, which keeps them.
    held: u64,
    /// Answers given up because a port took none for too long.
    answers_dropped: u64,
    /// Echo requests the kernel gave no ping socket for.
    ping_denied: u64,
}

impl Tally {
    /// Log the counts, with what the gateway holds `now`, if they changed
    /// since `reported`, which then holds them.
    pub(super) fn report(&self, reported: &mut Self, now: &Holding) {
        if self != reported {
            eprintln!(
                "switch: gateway did not carry {} flows (denied by policy), {} (to .254, not DNS), \
                 {} (over a budget), {} pings (no ping socket: net.ipv4.ping_group_range); \
                 kept {} frames a VM had no room for, gave up {} answers; \
                 now {} flows on {} sockets, {} KiB of {} KiB buffers",
                self.denied,
                self.refused,
                self.over_budget,
                self.ping_denied,
                self.held,
                self.answers_dropped,
                now.flows,
                now.sockets,
                now.memory >> 10,
                MEMORY >> 10,
            );
            *reported = *self;
        }
    }
}

/// What the gateway holds at one moment.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct Holding {
    flows: usize,
    sockets: usize,
    memory: usize,
}

/// An egress network's built-in gateway.
pub(super) struct Gateway {
    /// By VM port.
    lanes: Vec<Lane>,
    /// Shared by the relays: a flow's id carries its port as the scope.
    egress: SocketEgress,
    account: Arc<MemoryAccount>,
    verdicts: Verdicts,
    resolver: ResolverFile,
    resolver_read: Instant,
    /// The resolver file could not be read at the last try, which was said.
    resolver_unreadable: bool,
}

impl Gateway {
    /// The gateway of `subnet` for `ports` VM ports, deciding by `policy`,
    /// sending and taking IP packets of up to `mtu` bytes ([`MTU`] if none).
    ///
    /// # Errors
    /// The poll set cannot be made, or the subnet's gateway address is not
    /// one a relay takes.
    pub(super) fn start(
        subnet: Cidr,
        ports: usize,
        policy: Policy,
        mtu: Option<u16>,
    ) -> Result<Self> {
        let mtu = usize::from(mtu.unwrap_or(MTU));
        let clock = Arc::new(SystemClock);
        raise_descriptor_limit(SOCKETS + RESERVED + ports);
        let mut config = SocketEgressConfig::default();
        config.max_sockets = SOCKETS;
        config.reserved_descriptors = RESERVED + ports;
        let egress = SocketEgress::new(config, clock.clone())
            .context("cannot create the gateway's poll set")?;
        let account = Arc::new(MemoryAccount::new(MEMORY));
        let address = slirm::Cidr::new(IpAddr::V4(gateway_address(subnet)), subnet.prefix)
            .map_err(|error| anyhow!("the gateway's address: {error}"))?;
        let now = clock.now();
        let buffer = buffer_from_environment().unwrap_or(if mtu > usize::from(MTU) {
            LARGE_BUFFER
        } else {
            BUFFER
        });
        let mut lanes = Vec::with_capacity(ports);
        for port in 0..ports {
            let mut config = RelayConfig::new(address);
            config.scope = u32::try_from(port).context("too many ports")?;
            // One VM behind each port: it may hold every slot of its relay.
            config.terminator.source_share_divisor = 1;
            config.terminator.reassembly_source_divisor = 1;
            config.terminator.receive_buffer = buffer;
            config.terminator.transmit_buffer = buffer;
            config.terminator.mtu = mtu;
            // slirm's 200 a second, 400 at once, drops the SYN past them,
            // and a VM opening 500 connections back to back, as a package
            // install or a build may, waited a second on one. The VM's caps
            // on connections and flows already bound what it holds open.
            config.new_flow_rate = NEW_FLOW_RATE;
            config.new_flow_burst = NEW_FLOW_BURST;
            // A turn may send a port as many segments as a batch takes
            // from the VMs: with fewer, a VM that sends without pause
            // takes the larger part of every pass, and another VM's
            // download under half the rate it has alone.
            config.terminator.service.segments = BATCH;
            let relay = Relay::with_account(
                Box::new(Ethernet::new(gateway_address(subnet), GATEWAY_MAC, mtu)),
                config,
                clock.clone(),
                Arc::clone(&account),
            )
            .map_err(|error| anyhow!("the gateway's configuration: {error}"))?;
            lanes.push(Lane {
                relay,
                stopped: Stopped::default(),
                touched: false,
                serviced: now,
            });
        }
        let resolver = ResolverFile::system();
        let redirect = redirect_from_environment();
        match resolver.address() {
            Some(address) => eprintln!("switch: gateway built in; DNS at .254 goes to {address}"),
            None => eprintln!(
                "switch: gateway built in; no nameserver in {}, so .254 refuses DNS",
                resolver.path().display()
            ),
        }
        eprintln!(
            "switch: gateway carries up to {} flows on sockets",
            egress.socket_limit()
        );
        Ok(Self {
            lanes,
            egress,
            account,
            verdicts: Verdicts::new(policy, resolver.address(), redirect),
            resolver,
            resolver_read: now,
            resolver_unreadable: false,
        })
    }

    /// The host's resolver file, which the gateway rereads.
    pub(super) fn resolver_file(&self) -> &std::path::Path {
        self.resolver.path()
    }

    /// The descriptor that is readable when a socket of a flow has
    /// something for [`Gateway::service`].
    pub(super) fn poll_fd(&self) -> RawFd {
        self.egress.poll_fd().as_fd().as_raw_fd()
    }

    /// Take `frame` from VM port `port`. Nothing is sent here: answers
    /// leave in the next [`Gateway::service`].
    pub(super) fn ingest(&mut self, port: usize, frame: &[u8]) {
        if let Some(lane) = self.lanes.get_mut(port) {
            lane.relay.ingest(
                frame,
                &mut self.verdicts,
                &mut Egress::full(&mut self.egress),
            );
            lane.touched = true;
        }
    }

    /// One turn: what the flows' sockets have, to the relays, then each
    /// relay with work its service, into its port. A port found not
    /// running has its flows ended.
    ///
    /// # Errors
    /// The poll set fails.
    pub(super) fn service(&mut self, ports: &mut [Port], drops: &mut Drops) -> io::Result<()> {
        let now = Instant::now();
        self.follow_resolver(now);
        self.egress.turn()?;
        while let Some((id, event)) = self.egress.next_event() {
            let lane = usize::try_from(id.scope())
                .ok()
                .and_then(|port| self.lanes.get_mut(port));
            if let Some(lane) = lane {
                lane.relay.egress_event(
                    id,
                    event,
                    &mut self.verdicts,
                    &mut Egress::full(&mut self.egress),
                );
                lane.touched = true;
            }
        }
        for (lane, port) in self.lanes.iter_mut().zip(ports.iter_mut()) {
            // A frame for the VM was lost, from another port or from an
            // earlier service: it is not running. No timer of the relay's
            // ends flows whose VM will not come back for them, and a VM
            // that starts again starts new ones.
            if port.take_gone() && lane.relay.flows() > 0 {
                lane.relay
                    .end_all(&mut self.verdicts, &mut Egress::full(&mut self.egress));
                lane.touched = true;
            }
            if lane.idle(port, now) != Some(Duration::ZERO) {
                continue;
            }
            let mut sink = PortSink { port, drops, now };
            let serviced = lane.relay.service(
                &mut self.verdicts,
                &mut Egress::full(&mut self.egress),
                &mut sink,
            );
            lane.stopped = serviced.stopped;
            lane.touched = false;
            lane.serviced = now;
        }
        Ok(())
    }

    /// Decide by `policy` from now on, and end the flows it no longer allows.
    pub(super) fn set_policy(&mut self, policy: Policy) {
        if policy != self.verdicts.policy {
            self.verdicts.policy = policy;
            self.end_denied();
        }
    }

    /// How long the switch may sleep with nothing arriving: zero while a
    /// relay or the egress has work now; else until the earliest timer,
    /// which for a relay held at a closed gate of its port is not the
    /// relay's "now" but its next look.
    pub(super) fn wait_limit(&mut self, ports: &[Port]) -> Option<Duration> {
        if self.egress.has_events() {
            return Some(Duration::ZERO);
        }
        let now = Instant::now();
        let egress = self
            .egress
            .deadline()
            .map(|at| at.saturating_duration_since(now));
        self.lanes
            .iter_mut()
            .zip(ports)
            .filter_map(|(lane, port)| lane.idle(port, now))
            .chain(egress)
            .min()
    }

    /// What was not carried so far, and what is held now.
    pub(super) fn tally(&self) -> (Tally, Holding) {
        let mut tally = Tally::default();
        let mut holding = Holding {
            flows: 0,
            sockets: self.egress.sockets(),
            memory: self.account.used(),
        };
        for lane in &self.lanes {
            let counters = lane.relay.counters();
            tally.denied += counters.verdicts_unreachable;
            tally.refused += counters.verdicts_refuse;
            tally.over_budget += counters.new_flows_rate_limited
                + counters.syn_refused_half_open
                + counters.syn_refused_connections
                + counters.syn_refused_source
                + counters.accept_refused_memory
                + counters.datagram_flows_refused_cap
                + counters.datagram_flows_refused_source;
            tally.held +=
                counters.segments_refused + counters.datagrams_refused + counters.answers_refused;
            tally.answers_dropped += counters.answers_dropped;
            holding.flows += lane.relay.flows();
        }
        let counters = self.egress.counters();
        tally.over_budget += counters.sockets_refused;
        tally.ping_denied = counters.ping_sockets_denied;
        (tally, holding)
    }

    /// Reread the host's resolver file once a [`TICK`], and when its
    /// nameserver changed, send DNS to the new one and end the flows to
    /// the old.
    fn follow_resolver(&mut self, now: Instant) {
        if now.saturating_duration_since(self.resolver_read) < TICK {
            return;
        }
        self.resolver_read = now;
        let changed = match self.resolver.try_refresh() {
            Ok(changed) => {
                self.resolver_unreadable = false;
                changed
            }
            // The host pointed the file somewhere this switch, confined to
            // the directories it was in at the start, may not read. That
            // is not the nameserver going: DNS stays where it went.
            Err(error) => {
                if !std::mem::replace(&mut self.resolver_unreadable, true) {
                    let kept = self
                        .resolver
                        .address()
                        .map_or_else(|| "none".to_owned(), |address| address.to_string());
                    eprintln!(
                        "switch: cannot read {} now ({error}); DNS at .254 stays with {kept} \
                         until it can be read again, or the switch is started again",
                        self.resolver.path().display()
                    );
                }
                false
            }
        };
        if changed {
            match self.resolver.address() {
                Some(address) => eprintln!("switch: DNS at .254 now goes to {address}"),
                None => eprintln!(
                    "switch: no nameserver in {} now, so .254 refuses DNS",
                    self.resolver.path().display()
                ),
            }
            self.verdicts.resolver = self.resolver.address();
            self.end_denied();
        }
    }

    /// End every flow that would not be connected as it is, were it new.
    fn end_denied(&mut self) {
        let verdicts = self.verdicts.clone();
        for lane in &mut self.lanes {
            let ended = lane.relay.retain(
                &mut |flow, target| verdicts.verdict(flow) == Verdict::Connect(*target),
                &mut self.verdicts,
                &mut Egress::full(&mut self.egress),
            );
            lane.touched |= ended > 0;
        }
    }
}

impl Drop for Gateway {
    /// A relay is ended before it is dropped; the egress resets what is still open.
    fn drop(&mut self) {
        for lane in &mut self.lanes {
            lane.relay
                .end_all(&mut self.verdicts, &mut Egress::full(&mut self.egress));
        }
    }
}

/// On glibc, start this program again with the allocator set as
/// [`slirm_sockets::memory`] says, unless `GLIBC_TUNABLES` is set already:
/// with glibc's defaults the memory of closed connections stays in the
/// process. glibc reads the setting only when a process starts, hence the
/// second start, which keeps the process and its descriptors. The release
/// binary is static musl, whose allocator needs nothing.
#[cfg(target_env = "gnu")]
pub(super) fn with_allocator_set() {
    use std::os::unix::process::CommandExt as _;

    const TUNABLES: &str = "GLIBC_TUNABLES";
    if std::env::var_os(TUNABLES).is_some() {
        return;
    }
    // Returns only if the program could not be started again: it goes on as it is.
    let error = std::process::Command::new(crate::spawn::SELF_EXE)
        .args(std::env::args_os().skip(1))
        .env(TUNABLES, slirm_sockets::memory::GLIBC_TUNABLES)
        .exec();
    eprintln!("switch: running with the allocator's defaults: {error}");
}

/// Only glibc needs it.
#[cfg(not(target_env = "gnu"))]
pub(super) fn with_allocator_set() {}

/// [`ENV_REDIRECT`] as set, said in the log: it is a test hook.
fn redirect_from_environment() -> Option<(SocketAddr, SocketAddr)> {
    let text = std::env::var(ENV_REDIRECT)
        .ok()
        .filter(|text| !text.is_empty())?;
    let redirect = parse_redirect(&text);
    match redirect {
        Some((from, to)) => eprintln!(
            "switch: warning: {ENV_REDIRECT} is set: flows for {from} are connected to {to} (a test hook)"
        ),
        None => eprintln!(
            "switch: warning: {ENV_REDIRECT}={text} is not ADDRESS:PORT=ADDRESS:PORT; ignored"
        ),
    }
    redirect
}

/// [`ENV_BUFFER`] as set, said in the log: it is a test hook.
fn buffer_from_environment() -> Option<usize> {
    let text = std::env::var(ENV_BUFFER)
        .ok()
        .filter(|text| !text.is_empty())?;
    let buffer = text.parse().ok().filter(|bytes| *bytes > 0);
    match buffer {
        Some(bytes) => eprintln!(
            "switch: warning: {ENV_BUFFER} is set: each connection's buffers are {bytes} bytes (a test hook)"
        ),
        None => eprintln!("switch: warning: {ENV_BUFFER}={text} is not a size in bytes; ignored"),
    }
    buffer
}

/// Raise the soft limit on open descriptors toward `wanted`, as far as the
/// hard limit allows: each flow holds a socket, and the usual soft limit is
/// 1024. Best effort; the egress fits its ceiling to the limit it finds.
fn raise_descriptor_limit(wanted: usize) {
    let wanted = libc::rlim_t::try_from(wanted).unwrap_or(libc::rlim_t::MAX);
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: limit is a valid rlimit for getrlimit to fill.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit) } != 0 {
        return;
    }
    if limit.rlim_cur >= wanted {
        return;
    }
    limit.rlim_cur = wanted.min(limit.rlim_max);
    // SAFETY: limit is a valid rlimit; a refusal leaves the limit as it was.
    unsafe {
        libc::setrlimit(libc::RLIMIT_NOFILE, &raw const limit);
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use slirm::Endpoint;

    use super::*;

    const GATEWAY: &str = "10.30.0.254";

    fn verdicts(resolver: Option<&str>) -> Verdicts {
        let subnet = Cidr::parse("10.30.0.0/24").unwrap();
        let host = [("eth0".to_owned(), Cidr::parse("203.0.113.7/24").unwrap())];
        Verdicts::new(
            Policy::new(subnet, &host),
            resolver.map(|text| text.parse().unwrap()),
            parse_redirect("198.51.100.9:443=127.0.0.1:8443"),
        )
    }

    fn flow(protocol: FlowProtocol, to: &str, port: u16) -> FlowKey {
        FlowKey {
            protocol,
            source: Endpoint::new(IpAddr::V4(Ipv4Addr::new(10, 30, 0, 2)), 40000),
            destination: Endpoint::new(to.parse().unwrap(), port),
        }
    }

    #[test]
    fn dns_to_the_gateway_goes_to_the_resolver_and_its_other_ports_are_refused() {
        let gateway = GATEWAY;
        let with = verdicts(Some("127.0.0.53:53"));
        let resolver = Verdict::Connect(Target::Address("127.0.0.53:53".parse().unwrap()));
        assert_eq!(
            with.verdict(&flow(FlowProtocol::Udp, gateway, 53)),
            resolver
        );
        assert_eq!(
            with.verdict(&flow(FlowProtocol::Tcp, gateway, 53)),
            resolver
        );
        assert_eq!(
            with.verdict(&flow(FlowProtocol::Tcp, gateway, 22)),
            Verdict::Refuse
        );
        assert_eq!(
            with.verdict(&flow(FlowProtocol::Udp, gateway, 123)),
            Verdict::Refuse
        );
        assert_eq!(
            verdicts(None).verdict(&flow(FlowProtocol::Udp, gateway, 53)),
            Verdict::Refuse,
            "no nameserver on the host"
        );
    }

    #[test]
    fn denied_destinations_are_prohibited_and_public_ones_connected_as_asked() {
        let verdicts = verdicts(Some("192.168.1.1:53"));
        let prohibited = Verdict::Unreachable(IcmpClass::Prohibited);
        for denied in [
            "127.0.0.1",
            "10.30.0.3",
            "192.168.1.1",
            "169.254.169.254",
            "203.0.113.7",
            "203.0.113.200",
            "224.0.0.251",
            "255.255.255.255",
        ] {
            for protocol in [FlowProtocol::Tcp, FlowProtocol::Udp, FlowProtocol::Icmp] {
                assert_eq!(
                    verdicts.verdict(&flow(protocol, denied, 80)),
                    prohibited,
                    "{denied}"
                );
            }
        }
        assert_eq!(
            verdicts.verdict(&flow(FlowProtocol::Tcp, "2001:db8::1", 80)),
            prohibited
        );
        let connected = Verdict::Connect(Target::Destination);
        assert_eq!(
            verdicts.verdict(&flow(FlowProtocol::Tcp, "198.51.100.9", 80)),
            connected
        );
        assert_eq!(
            verdicts.verdict(&flow(FlowProtocol::Icmp, "8.8.8.8", 0)),
            connected
        );
    }

    #[test]
    fn an_allowed_destination_is_connected_over_tcp_alone() {
        let subnet = Cidr::parse("10.30.0.0/24").unwrap();
        let host = [("eth0".to_owned(), Cidr::parse("203.0.113.7/24").unwrap())];
        let allow = vec![crate::egress::Allow::parse("192.168.1.10:9080").unwrap()];
        let verdicts = Verdicts::new(Policy::new(subnet, &host).opening(allow, false), None, None);
        let prohibited = Verdict::Unreachable(IcmpClass::Prohibited);
        assert_eq!(
            verdicts.verdict(&flow(FlowProtocol::Tcp, "192.168.1.10", 9080)),
            Verdict::Connect(Target::Destination)
        );
        for (protocol, to, port) in [
            (FlowProtocol::Udp, "192.168.1.10", 9080),
            (FlowProtocol::Tcp, "192.168.1.10", 22),
            (FlowProtocol::Tcp, "192.168.1.11", 9080),
            (FlowProtocol::Tcp, "198.51.100.9", 80),
        ] {
            assert_eq!(
                verdicts.verdict(&flow(protocol, to, port)),
                prohibited,
                "{to}:{port}"
            );
        }
    }

    #[test]
    fn the_redirect_hook_moves_its_one_destination_and_nothing_else() {
        let verdicts = verdicts(None);
        assert_eq!(
            verdicts.verdict(&flow(FlowProtocol::Tcp, "198.51.100.9", 443)),
            Verdict::Connect(Target::Address("127.0.0.1:8443".parse().unwrap()))
        );
        assert_eq!(
            verdicts.verdict(&flow(FlowProtocol::Tcp, "198.51.100.9", 444)),
            Verdict::Connect(Target::Destination)
        );
        assert_eq!(parse_redirect("198.51.100.9:443"), None);
        assert_eq!(parse_redirect("example.com:443=127.0.0.1:1"), None);
    }
}
