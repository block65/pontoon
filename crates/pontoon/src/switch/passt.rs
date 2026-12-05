//! An egress network's gateway as passt processes behind the switch: the
//! path `PONTOON_GATEWAY=passt` selects, kept for one release beside the
//! built-in gateway ([`super::gateway`]).
//!
//! passt answers as the subnet's `.254` on one end of a stream socketpair
//! and carries the VMs' connections out through ordinary sockets of the user
//! pontoon runs as. It is built for one guest, so the switch adapts it to
//! many:
//!
//! - passt proxies whatever it is sent and answers ARP for nearly any
//!   address, so it is sent only frames for its own MAC, filtered by
//!   [`Policy`](super::Policy) (IPv4 for destinations outside
//!   [`crate::egress::denied`] and the network's subnet, DNS to `.254`), and
//!   ARP requests for `.254`;
//! - passt addresses everything to the last MAC it saw, so its IPv4 is
//!   delivered by destination address to the port and MAC that address was
//!   last seen from, and of its ARP only replies as `.254` pass.
//!
//! passt runs with `--no-map-gw`, so `.254` is not the host's loopback, and
//! forwards DNS sent to `.254` to the host's resolver. It reaches the host's
//! LAN and its own addresses like any host socket would, which the policy denies.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::io;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::process::CommandExt as _;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail};

use super::port::Port;
use super::{Drops, GATEWAY_MAC, IPV4, Switch, TCP, TICK, format_mac, gateway_address};
use crate::hostnet::Cidr;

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
/// The descriptor passt is given its end of the socketpair on.
const GATEWAY_FD: libc::c_int = 3;
/// How long a gateway must run after starting to count as started.
const GATEWAY_SETTLE: Duration = Duration::from_millis(300);
/// The largest frame passt's stream framing carries.
const STREAM_FRAME_MAX: usize = 65535;
/// Most bytes queued for the gateway; past it, frames for it are dropped, as
/// a datagram port's full queue drops them.
const STREAM_QUEUE_MAX: usize = 4 << 20;
/// The longest wait before a gateway that keeps exiting is started again.
const BACKOFF_MAX: Duration = Duration::from_secs(30);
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
pub(super) struct Gateways {
    datagram: Gateway,
    /// By VM port: its TCP passt, and whether the switch stops reading it.
    tcp: Vec<(Gateway, bool)>,
}

impl Gateways {
    /// Start the datagram passt, waiting until it runs, and a TCP passt for
    /// each of `ports` VM ports.
    pub(super) fn start(subnet: Cidr, ports: usize) -> Result<Self> {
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

    pub(super) fn keep_running(&mut self) {
        self.datagram.keep_running();
        for (gateway, _) in &mut self.tcp {
            gateway.keep_running();
        }
    }

    /// Stop reading the TCP passt of each port with more than [`PAUSE`] of
    /// TCP queued, or stuck, and read again once under [`RESUME`].
    pub(super) fn pause_for(&mut self, ports: &[Port], drops: &mut Drops) {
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
    pub(super) fn send(&mut self, from: usize, frame: &[u8]) -> bool {
        let tcp = frame.get(12..14) == Some(&IPV4) && frame.get(23) == Some(&TCP);
        match self.tcp.get_mut(from) {
            Some((gateway, _)) if tcp => gateway.send(frame),
            _ => self.datagram.send(frame),
        }
    }

    /// Every gateway's stream, with the events to wait for on it.
    pub(super) fn polls(&self) -> Vec<Option<(libc::c_int, libc::c_short)>> {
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
    pub(super) fn exchange(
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

#[cfg(test)]
mod tests {
    use super::super::ARP;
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
}
