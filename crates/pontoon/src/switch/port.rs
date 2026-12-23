//! A VM's port on the switch: its own connected socket, and a queue for the
//! frames that socket cannot take yet.
//!
//! A Unix datagram is charged to its sender's send buffer until the receiver
//! reads it, so one socket fits about 93 full-size frames in flight
//! (212992 bytes at about 2.3 KB each), and an unprivileged switch cannot
//! raise that past `net.core.wmem_max`, which is commonly the same. On a
//! network with a larger `mtu` a port asks for room for [`LARGE_FRAMES`]
//! frames, which the kernel caps at `wmem_max`. A burst toward a guest that falls behind for a moment would
//! lose what does not fit. A port therefore
//! sends from a socket of its own, keeps what does not fit, and sends it as
//! the socket makes room (`POLLOUT`).
//!
//! The queue is bounded and served fairly across flows (deficit round
//! robin), so a DNS reply does not wait behind a bulk download. What queues
//! here from another VM cannot be held back at its source:
//! when the queue overflows it gives up frames from the longest of those
//! flows, so a bulk transfer loses a little and resends, and the drop is
//! counted. The
//! built-in gateway is held back instead: it sends a port only what the
//! port's gates allow ([`Port::gate_open`]), and nothing of its is dropped
//! to make room. A port that takes nothing for [`STALL`] is stuck: its queue
//! is dropped, as is what arrives for it, until it has room again.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsFd as _, AsRawFd, BorrowedFd, FromRawFd as _, OwnedFd};
use std::time::{Duration, Instant};

use super::{Address, Drops, transport};

/// Frames a port's socket asks room for on a network with an `mtu` over
/// 1500, where the default buffer holds about three of 64 KiB.
pub const LARGE_FRAMES: usize = 16;
/// The send buffer each port's socket asks for: 0 keeps the kernel's default.
static SEND_BUFFER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Size the ports' sockets made from now on for IP packets of `mtu` bytes.
pub fn size_for(mtu: u16) {
    if mtu > super::gateway::MTU {
        // Each frame is charged its Ethernet header and the kernel's own
        // overhead besides; a page more than the packet is ample.
        let buffer = LARGE_FRAMES * (usize::from(mtu) + 4096);
        SEND_BUFFER.store(buffer, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Most bytes a port keeps queued.
pub const QUEUE_MAX: usize = 8 << 20;
/// How long a port with frames queued may take none before it is stuck:
/// about a TCP retransmission timer's first wait, and well under a resolver's.
pub const STALL: Duration = Duration::from_secs(1);
/// Bytes a flow may send each round when the port is busy: one frame.
const QUANTUM: usize = 1514;
/// An Ethernet header's length.
const ETHERNET_HEADER: usize = 14;
/// How long a port whose peer is not running waits before connecting again.
const RECONNECT: Duration = Duration::from_millis(200);
/// The gateway's stream data queued here at which the gateway is asked for
/// no more: a VM that reads slowly then leaves its downloads in the host's
/// sockets, where the far end's TCP sees a full window. It bounds what a
/// VM's downloads carry each round trip through the switch and QEMU, and
/// at a 65520 MTU 64 KiB would be a single frame.
pub const STREAM_GATE: usize = 1 << 20;
/// The same for the gateway's datagrams and echo replies.
pub const DATAGRAM_GATE: usize = 16 << 10;
/// How long the oldest of the gateway's TCP frames may wait here before the
/// stream gate closes whatever is queued: a VM reading under
/// [`STREAM_GATE`] a second would otherwise hold a segment past the
/// gateway's retransmission timer, which starts at a second.
pub const GATE_AGE: Duration = Duration::from_millis(250);

/// Who queued a frame: what the built-in gateway's gates count.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Origin {
    /// Another port: it cannot be held back.
    Switched,
    /// The built-in gateway, a TCP segment.
    Stream,
    /// The built-in gateway, anything else: datagrams, echo replies, ICMP errors, ARP.
    Datagram,
}

impl Origin {
    /// The gate a frame from the built-in gateway passes: TCP is the stream's.
    fn of_gateway(frame: &[u8]) -> Self {
        if frame.get(12..14) == Some(&[0x08, 0x00]) && frame.get(23) == Some(&6) {
            Self::Stream
        } else {
            Self::Datagram
        }
    }
}

/// A flow: an IPv4 protocol, addresses and ports; `None` for the rest.
type Flow = Option<(u8, Ipv4Addr, Ipv4Addr, u16, u16)>;

#[derive(Default)]
struct Queue {
    /// Each frame with when it was queued.
    frames: VecDeque<(Vec<u8>, Instant)>,
    bytes: usize,
    deficit: usize,
}

/// What one send did.
enum Sent {
    Done,
    Full,
    Lost,
}

pub struct Port {
    pub address: Address,
    /// The largest frame the network carries: its MTU and an Ethernet header.
    frame_max: usize,
    socket: Option<OwnedFd>,
    tried: Option<Instant>,
    flows: HashMap<(Origin, Flow), Queue>,
    /// The flows with frames queued, in serving order.
    round: VecDeque<(Origin, Flow)>,
    bytes: usize,
    /// Of `bytes`, the built-in gateway's TCP segments and its other frames.
    gateway_stream: usize,
    gateway_datagram: usize,
    /// A frame was lost because the VM is not running, or the VM was found
    /// to have started again, since [`Port::take_gone`].
    gone: bool,
    /// When the port last took a frame, or last had none queued.
    progress: Instant,
    stuck: bool,
}

impl Port {
    /// A port at `address` on a network of `mtu` ([`super::gateway::MTU`] if none).
    pub fn new(address: Address, mtu: Option<u16>) -> Self {
        Self {
            address,
            frame_max: usize::from(mtu.unwrap_or(super::gateway::MTU)) + ETHERNET_HEADER,
            socket: None,
            tried: None,
            flows: HashMap::new(),
            round: VecDeque::new(),
            bytes: 0,
            gateway_stream: 0,
            gateway_datagram: 0,
            gone: false,
            progress: Instant::now(),
            stuck: false,
        }
    }

    /// Send `frame` here, or queue it behind what waits.
    pub fn push(&mut self, frame: &[u8], now: Instant, drops: &mut Drops) {
        if self.stuck {
            drops.stalled += 1;
            return;
        }
        if self.bytes == 0 {
            match self.send(frame, now, drops) {
                Sent::Done | Sent::Lost => return,
                Sent::Full => self.progress = now,
            }
        }
        self.queue(Origin::Switched, frame, now);
        // What the gateway queued fits the bound by itself, so the other
        // VMs' frames always suffice.
        while self.bytes > QUEUE_MAX && self.drop_from_longest(drops) {}
    }

    /// Send `frame`, from the built-in gateway, here, or queue it behind
    /// what waits. False, and not taken, when the port is stuck or its
    /// queue has no room: the gateway keeps what it could not hand over,
    /// so nothing of its is dropped to make room.
    pub fn push_from_gateway(&mut self, frame: &[u8], now: Instant, drops: &mut Drops) -> bool {
        if self.stuck || self.bytes + frame.len() > QUEUE_MAX {
            return false;
        }
        if self.bytes == 0 {
            match self.send(frame, now, drops) {
                Sent::Done | Sent::Lost => return true,
                Sent::Full => self.progress = now,
            }
        }
        self.queue(Origin::of_gateway(frame), frame, now);
        true
    }

    fn queue(&mut self, origin: Origin, frame: &[u8], now: Instant) {
        let key = (origin, transport(frame));
        let queue = self.flows.entry(key).or_default();
        if queue.frames.is_empty() {
            self.round.push_back(key);
        }
        queue.frames.push_back((frame.to_vec(), now));
        queue.bytes += frame.len();
        self.bytes += frame.len();
        if let Some(queued) = self.gateway_queued(origin) {
            *queued += frame.len();
        }
    }

    /// The count of the built-in gateway's queued bytes that `origin`'s frames are in.
    fn gateway_queued(&mut self, origin: Origin) -> Option<&mut usize> {
        match origin {
            Origin::Switched => None,
            Origin::Stream => Some(&mut self.gateway_stream),
            Origin::Datagram => Some(&mut self.gateway_datagram),
        }
    }

    /// Whether the built-in gateway may send a frame of `gate`'s kind: the
    /// port takes frames, has room for the largest the network carries (so
    /// [`Port::push_from_gateway`] takes whichever comes), and holds less of the
    /// gateway's own than the gate allows, none of its TCP for
    /// [`GATE_AGE`]. Frames from other VMs do not count against a gate:
    /// they cannot be held back, so counting them would stop a VM's
    /// downloads while another VM fills its queue.
    pub fn gate_open(&self, gate: Origin, now: Instant) -> bool {
        if self.stuck || self.bytes + self.frame_max > QUEUE_MAX {
            return false;
        }
        match gate {
            Origin::Switched => true,
            Origin::Datagram => self.gateway_datagram < DATAGRAM_GATE,
            Origin::Stream => {
                self.gateway_stream < STREAM_GATE
                    && self
                        .round
                        .iter()
                        .filter(|(origin, _)| *origin == Origin::Stream)
                        .filter_map(|key| self.flows.get(key)?.frames.front())
                        .all(|(_, queued)| now.duration_since(*queued) < GATE_AGE)
            }
        }
    }

    /// Whether the VM that was running went, since the last call: a frame
    /// was lost because it is not running, or it was found started again.
    pub fn take_gone(&mut self) -> bool {
        std::mem::take(&mut self.gone)
    }

    /// Whether the port waits for room in its socket.
    pub fn wants_to_write(&self) -> bool {
        self.socket.is_some() && (self.bytes > 0 || self.stuck)
    }

    pub fn socket(&self) -> Option<BorrowedFd<'_>> {
        self.socket.as_ref().map(OwnedFd::as_fd)
    }

    /// Send what is queued, as far as the socket takes it, a quantum per
    /// flow each round; `writable` when poll found room. A port that has
    /// taken nothing for [`STALL`] loses its queue and is stuck until then.
    pub fn flush(&mut self, writable: bool, now: Instant, drops: &mut Drops) {
        if writable {
            self.stuck = false;
        }
        while let Some(flow) = self.round.pop_front() {
            let Some(mut queue) = self.flows.remove(&flow) else {
                continue;
            };
            queue.deficit += QUANTUM;
            let mut full = false;
            while let Some((frame, _)) = queue.frames.front() {
                if frame.len() > queue.deficit {
                    break;
                }
                match self.send(frame, now, drops) {
                    Sent::Full => {
                        full = true;
                        break;
                    }
                    Sent::Done | Sent::Lost => {}
                }
                let length = frame.len();
                queue.frames.pop_front();
                queue.deficit -= length;
                queue.bytes -= length;
                self.bytes -= length;
                if let Some(queued) = self.gateway_queued(flow.0) {
                    *queued -= length;
                }
            }
            if queue.frames.is_empty() {
                // An idle flow keeps no credit.
                continue;
            }
            if full {
                self.round.push_front(flow);
                self.flows.insert(flow, queue);
                break;
            }
            self.round.push_back(flow);
            self.flows.insert(flow, queue);
        }
        if self.bytes == 0 {
            self.progress = now;
        } else if now.duration_since(self.progress) >= STALL {
            let queued: usize = self.flows.values().map(|queue| queue.frames.len()).sum();
            drops.stalled += u64::try_from(queued).unwrap_or(u64::MAX);
            self.flows.clear();
            self.round.clear();
            self.bytes = 0;
            self.gateway_stream = 0;
            self.gateway_datagram = 0;
            self.stuck = true;
        }
    }

    /// Drop the newest frame of the other VMs' flow with the most bytes
    /// queued; false when none of theirs is queued. The gateway's flows are
    /// passed over: it was told the port had room for what it handed over.
    fn drop_from_longest(&mut self, drops: &mut Drops) -> bool {
        let Some((&flow, queue)) = self
            .flows
            .iter_mut()
            .filter(|((origin, _), _)| *origin == Origin::Switched)
            .max_by_key(|(_, queue)| queue.bytes)
        else {
            return false;
        };
        if let Some((frame, _)) = queue.frames.pop_back() {
            queue.bytes -= frame.len();
            self.bytes -= frame.len();
            drops.overflow += 1;
        }
        if queue.frames.is_empty() {
            self.flows.remove(&flow);
            self.round.retain(|other| *other != flow);
        }
        true
    }

    fn send(&mut self, frame: &[u8], now: Instant, drops: &mut Drops) -> Sent {
        let mut renewed = false;
        for attempt in 0..2 {
            let Some(socket) = self.connected(now, attempt > 0) else {
                drops.gone += 1;
                self.gone = true;
                return Sent::Lost;
            };
            // SAFETY: frame is valid for its length.
            let sent = unsafe {
                libc::send(
                    socket,
                    frame.as_ptr().cast(),
                    frame.len(),
                    libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
                )
            };
            if sent >= 0 {
                self.progress = now;
                // The socket connected before was refused, and the one at
                // its path took the frame: the VM started again. What
                // the gateway held for the one that ran before is not
                // this one's, though no frame was lost.
                self.gone |= renewed;
                return Sent::Done;
            }
            match io::Error::last_os_error().raw_os_error() {
                Some(libc::EAGAIN | libc::ENOBUFS) => return Sent::Full,
                Some(libc::EINTR) => {}
                // The peer went, or came back as a new socket: connect again.
                Some(libc::ECONNREFUSED | libc::ENOENT | libc::ENOTCONN) => {
                    self.socket = None;
                    renewed = true;
                }
                _ => {
                    drops.other += 1;
                    return Sent::Lost;
                }
            }
        }
        drops.gone += 1;
        self.gone = true;
        Sent::Lost
    }

    /// The port's connected socket, connecting it if the last try was long
    /// enough ago, or at once when `now_or_never`.
    fn connected(&mut self, now: Instant, now_or_never: bool) -> Option<libc::c_int> {
        if self.socket.is_none()
            && (now_or_never
                || self
                    .tried
                    .is_none_or(|at| now.duration_since(at) >= RECONNECT))
        {
            self.tried = Some(now);
            self.socket = connect(&self.address).ok();
        }
        self.socket.as_ref().map(AsRawFd::as_raw_fd)
    }
}

/// A non-blocking datagram socket connected to `address`.
fn connect(address: &Address) -> io::Result<OwnedFd> {
    // SAFETY: socket has no memory preconditions.
    let fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: socket returned a new descriptor owned here alone.
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: raw is a valid sockaddr_un of the length given.
    let rc = unsafe {
        libc::connect(
            socket.as_raw_fd(),
            (&raw const address.raw).cast(),
            address.length,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let buffer = SEND_BUFFER.load(std::sync::atomic::Ordering::Relaxed);
    if buffer > 0 {
        let buffer = libc::c_int::try_from(buffer).unwrap_or(libc::c_int::MAX);
        // SAFETY: the option is an int of the size given. A refusal leaves
        // the default, which still takes the largest frame.
        unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&raw const buffer).cast(),
                libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>()).unwrap_or(4),
            );
        }
    }
    Ok(socket)
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixDatagram;

    use super::*;

    /// An IPv4 frame of `length` bytes and `protocol`, to port `flow`.
    fn frame(protocol: u8, flow: u16, length: usize) -> Vec<u8> {
        let mut frame = vec![0_u8; length];
        frame[12..14].copy_from_slice(&[0x08, 0x00]);
        frame[14] = 0x45;
        frame[23] = protocol;
        frame[36..38].copy_from_slice(&flow.to_be_bytes());
        frame
    }

    /// A port whose VM's socket, also returned, exists and is never read.
    fn unread_port(dir: &std::path::Path, mtu: Option<u16>) -> (Port, UnixDatagram) {
        let path = dir.join("vm.sock");
        let socket = UnixDatagram::bind(&path).unwrap();
        (Port::new(Address::new(&path).unwrap(), mtu), socket)
    }

    #[test]
    fn a_gate_is_shut_once_the_queue_has_no_room_for_the_networks_largest_frame() {
        let dir = tempfile::tempdir().unwrap();
        let mtu = 65520;
        let (mut port, _socket) = unread_port(dir.path(), Some(mtu));
        let largest = frame(super::super::UDP, 53, usize::from(mtu) + 14);
        let (now, mut drops) = (Instant::now(), Drops::default());
        let filler = frame(super::super::UDP, 9, 1514);
        while port.bytes + largest.len() <= QUEUE_MAX {
            port.push(&filler, now, &mut drops);
        }
        assert!(
            port.bytes + filler.len() <= QUEUE_MAX,
            "room for a small frame"
        );

        let open = port.gate_open(Origin::Switched, now);

        assert!(!port.push_from_gateway(&largest, now, &mut drops));
        assert!(!open, "the gate was open for a frame the port then refused");
    }

    #[test]
    fn an_overflow_of_other_vms_frames_drops_none_of_the_gateways() {
        let dir = tempfile::tempdir().unwrap();
        let (mut port, _socket) = unread_port(dir.path(), None);
        let (now, mut drops) = (Instant::now(), Drops::default());
        // First the socket's fill, so that what follows is queued.
        while port.bytes == 0 {
            port.push(&frame(super::super::UDP, 9, 1514), now, &mut drops);
        }
        let segment = frame(super::super::TCP, 443, 1514);
        while port.gate_open(Origin::Stream, now) {
            assert!(port.push_from_gateway(&segment, now, &mut drops));
        }
        let held = port.gateway_stream;
        assert!(held >= STREAM_GATE);

        // Many flows from other VMs, each shorter than the gateway's.
        let mut flow = 0_u16;
        while drops.overflow == 0 {
            flow = flow % 64 + 1;
            port.push(
                &frame(super::super::UDP, 1000 + flow, 1514),
                now,
                &mut drops,
            );
        }

        assert_eq!(
            port.gateway_stream, held,
            "a segment of the gateway's was dropped"
        );
    }

    #[test]
    fn a_vm_found_started_again_is_reported_gone_though_no_frame_was_lost() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vm.sock");
        let frame = [0x5a_u8; 64];
        let mut drops = Drops::default();
        let mut port = Port::new(Address::new(&path).unwrap(), None);

        let first = UnixDatagram::bind(&path).unwrap();
        port.push(&frame, Instant::now(), &mut drops);
        assert!(!port.take_gone(), "the VM it first reaches is no new one");

        // QEMU ends and another starts: a new socket at the same path.
        drop(first);
        std::fs::remove_file(&path).unwrap();
        let second = UnixDatagram::bind(&path).unwrap();
        second.set_nonblocking(true).unwrap();
        port.push(&frame, Instant::now(), &mut drops);
        let mut buffer = [0_u8; 128];
        assert_eq!(second.recv(&mut buffer).unwrap(), frame.len(), "delivered");
        assert_eq!(drops, Drops::default(), "nothing was lost");
        assert!(
            port.take_gone(),
            "the gateway's flows were the VM's that ran before"
        );
        port.push(&frame, Instant::now(), &mut drops);
        assert!(!port.take_gone(), "said once");
    }
}
