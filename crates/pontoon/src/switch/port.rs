//! A VM's port on the switch: its own connected socket, and a queue for the
//! frames that socket cannot take yet.
//!
//! A Unix datagram is charged to its sender's send buffer until the receiver
//! reads it, so one socket fits about 93 full-size frames in flight
//! (212992 bytes at about 2.3 KB each), and an unprivileged switch cannot
//! raise that. passt writes TCP in bursts of up to 128 frames, so a guest
//! that falls behind for a moment would lose the rest. A port therefore
//! sends from a socket of its own, keeps what does not fit, and sends it as
//! the socket makes room (`POLLOUT`).
//!
//! The queue is bounded, served fairly across classes (deficit round robin):
//! all TCP in one, in the order it came, and each UDP flow, a DNS lookup
//! among them, in one of its own. The switch holds a VM's TCP passt back
//! once the VM's TCP queued here passes a bound (see `Gateways::pause_for`),
//! so passt keeps that data in the host's sockets; UDP cannot be held back,
//! as passt drops a UDP reply it cannot write, and frames from other VMs
//! neither. When the queue overflows it gives up frames from its longest
//! class. A port that takes nothing for [`STALL`] is stuck: its queue is
//! dropped, as is what arrives for it, until it has room again.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsFd as _, AsRawFd, BorrowedFd, FromRawFd as _, OwnedFd};
use std::time::{Duration, Instant};

use super::{Address, Drops, transport};

/// Most bytes a port keeps queued.
pub const QUEUE_MAX: usize = 8 << 20;
/// How long a port with frames queued may take none before it is stuck:
/// under passt's TCP retransmission timer, and well under a resolver's.
pub const STALL: Duration = Duration::from_secs(1);
/// Bytes a flow may send each round when the port is busy: one frame.
const QUANTUM: usize = 1514;
/// How long a port whose peer is not running waits before connecting again.
const RECONNECT: Duration = Duration::from_millis(200);

/// A queue's class: an IPv4 protocol, addresses and ports; all TCP in one,
/// with zeroes; `None` for the rest.
type Flow = Option<(u8, Ipv4Addr, Ipv4Addr, u16, u16)>;

/// The class `frame` queues in. TCP is one class, in the order it came:
/// passt sends a connection's window in a burst and resends it after 2 s
/// without an ACK, so a burst served a share at a time behind other
/// connections would be resent though nothing was lost. Each UDP flow,
/// a DNS lookup among them, is a class of its own, served beside it.
fn class(frame: &[u8]) -> Flow {
    match transport(frame) {
        Some((6, ..)) => TCP,
        other => other,
    }
}

/// The class all TCP queues in.
const TCP: Flow = Some((6, Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED, 0, 0));

#[derive(Default)]
struct Queue {
    frames: VecDeque<Vec<u8>>,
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
    socket: Option<OwnedFd>,
    tried: Option<Instant>,
    flows: HashMap<Flow, Queue>,
    /// The flows with frames queued, in serving order.
    round: VecDeque<Flow>,
    bytes: usize,
    /// When the port last took a frame, or last had none queued.
    progress: Instant,
    stuck: bool,
}

impl Port {
    pub fn new(address: Address) -> Self {
        Self {
            address,
            socket: None,
            tried: None,
            flows: HashMap::new(),
            round: VecDeque::new(),
            bytes: 0,
            progress: Instant::now(),
            stuck: false,
        }
    }

    /// Send `frame` here, or queue it behind what waits.
    pub fn push(&mut self, frame: &[u8], now: Instant, drops: &mut Drops) {
        if self.stuck {
            drops.vm_stalled += 1;
            return;
        }
        if self.bytes == 0 {
            match self.send(frame, now, drops) {
                Sent::Done | Sent::Lost => return,
                Sent::Full => self.progress = now,
            }
        }
        let flow = class(frame);
        let queue = self.flows.entry(flow).or_default();
        if queue.frames.is_empty() {
            self.round.push_back(flow);
        }
        queue.frames.push_back(frame.to_vec());
        queue.bytes += frame.len();
        self.bytes += frame.len();
        while self.bytes > QUEUE_MAX {
            self.drop_from_longest(drops);
        }
    }

    /// The TCP bytes queued here: what its TCP passt is held back by. Other
    /// traffic, UDP from passt or frames from other VMs, cannot be held
    /// back, so counting it would stop the VM's downloads while another VM
    /// fills its queue.
    pub fn tcp_queued(&self) -> usize {
        self.flows.get(&TCP).map_or(0, |queue| queue.bytes)
    }

    /// Whether the port took nothing for [`STALL`] and has not had room since.
    pub fn is_stuck(&self) -> bool {
        self.stuck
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
            while let Some(frame) = queue.frames.front() {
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
            drops.vm_stalled += u64::try_from(queued).unwrap_or(u64::MAX);
            self.flows.clear();
            self.round.clear();
            self.bytes = 0;
            self.stuck = true;
        }
    }

    /// Drop the newest frame of the flow with the most bytes queued.
    fn drop_from_longest(&mut self, drops: &mut Drops) {
        let Some((&flow, _)) = self.flows.iter().max_by_key(|(_, queue)| queue.bytes) else {
            self.bytes = 0;
            return;
        };
        let Some(queue) = self.flows.get_mut(&flow) else {
            return;
        };
        if let Some(frame) = queue.frames.pop_back() {
            queue.bytes -= frame.len();
            self.bytes -= frame.len();
            drops.vm_overflow += 1;
        }
        if queue.frames.is_empty() {
            self.flows.remove(&flow);
            self.round.retain(|other| *other != flow);
        }
    }

    fn send(&mut self, frame: &[u8], now: Instant, drops: &mut Drops) -> Sent {
        for attempt in 0..2 {
            let Some(socket) = self.connected(now, attempt > 0) else {
                drops.vm_gone += 1;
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
                return Sent::Done;
            }
            match io::Error::last_os_error().raw_os_error() {
                Some(libc::EAGAIN | libc::ENOBUFS) => return Sent::Full,
                Some(libc::EINTR) => {}
                // The peer went, or came back as a new socket: connect again.
                Some(libc::ECONNREFUSED | libc::ENOENT | libc::ENOTCONN) => self.socket = None,
                _ => {
                    drops.vm_other += 1;
                    return Sent::Lost;
                }
            }
        }
        drops.vm_gone += 1;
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
    Ok(socket)
}
