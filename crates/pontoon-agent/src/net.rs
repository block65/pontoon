//! `pontoon-agent net`: the guest's links, addresses and routes, from the
//! kernel cmdline pontoon writes, set over rtnetlink so the init needs no `ip`.
//! Debian's slim image has none, and Alpine's comes from whichever busybox its
//! release ships.
//!
//! Reads `net.ip=eth0:ADDR/CIDR,...`, `net.gw=GW` and `net.route=DEST=GW,...`.
//! The numbers are from the kernel's uapi headers (`linux/netlink.h`,
//! `linux/rtnetlink.h`, `linux/if_addr.h`).

use std::ffi::CString;
use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::process::ExitCode;
use std::thread::sleep;
use std::time::Duration;

const NLMSG_HDRLEN: usize = 16;
const NLMSG_ERROR: u16 = 2;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_REPLACE: u16 = 0x100;
const NLM_F_CREATE: u16 = 0x400;

const RTM_NEWLINK: u16 = 16;
const RTM_NEWADDR: u16 = 20;
const RTM_NEWROUTE: u16 = 24;

const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const RTA_DST: u16 = 1;
const RTA_GATEWAY: u16 = 5;

const AF_INET: u8 = 2;
const IFF_UP: u32 = 1;
const RT_TABLE_MAIN: u8 = 254;
const RTPROT_BOOT: u8 = 3;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RTN_UNICAST: u8 = 1;

/// How many times a route is applied, a second apart, before boot goes on without it.
const ROUTE_TRIES: u32 = 30;

/// What the cmdline asks of the guest's network.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Plan {
    /// (interface, address, prefix length).
    pub addresses: Vec<(String, Ipv4Addr, u8)>,
    /// (destination, prefix length, gateway); the default route first.
    pub routes: Vec<(Ipv4Addr, u8, Ipv4Addr)>,
}

/// `A.B.C.D/N`, or a bare address as `/32`.
fn cidr(text: &str) -> Option<(Ipv4Addr, u8)> {
    let (address, prefix) = match text.split_once('/') {
        Some((address, prefix)) => (address, prefix.parse().ok().filter(|p| *p <= 32)?),
        None => (text, 32),
    };
    Some((address.parse().ok()?, prefix))
}

impl Plan {
    /// The plan `cmdline` (`/proc/cmdline`'s text) describes.
    ///
    /// # Errors
    /// An entry that does not parse, named in the message.
    pub fn parse(cmdline: &str) -> Result<Self, String> {
        let mut plan = Self::default();
        let mut gateway = None;
        let mut routes = Vec::new();
        for arg in cmdline.split_whitespace() {
            if let Some(list) = arg.strip_prefix("net.ip=") {
                for entry in list.split(',').filter(|e| !e.is_empty()) {
                    let parsed = entry
                        .split_once(':')
                        .and_then(|(iface, addr)| Some((iface, cidr(addr)?)))
                        .filter(|(iface, _)| !iface.is_empty());
                    let Some((iface, (address, prefix))) = parsed else {
                        return Err(format!("net.ip: cannot read {entry:?}"));
                    };
                    plan.addresses.push((iface.to_owned(), address, prefix));
                }
            } else if let Some(gw) = arg.strip_prefix("net.gw=") {
                gateway = Some(
                    gw.parse::<Ipv4Addr>()
                        .map_err(|_| format!("net.gw: cannot read {gw:?}"))?,
                );
            } else if let Some(list) = arg.strip_prefix("net.route=") {
                for entry in list.split(',').filter(|e| !e.is_empty()) {
                    let parsed = entry.split_once('=').and_then(|(dest, gw)| {
                        let (dest, prefix) = if dest == "default" {
                            (Ipv4Addr::UNSPECIFIED, 0)
                        } else {
                            cidr(dest)?
                        };
                        Some((dest, prefix, gw.parse().ok()?))
                    });
                    routes.push(parsed.ok_or_else(|| format!("net.route: cannot read {entry:?}"))?);
                }
            }
        }
        plan.routes
            .extend(gateway.map(|gw| (Ipv4Addr::UNSPECIFIED, 0, gw)));
        plan.routes.extend(routes);
        Ok(plan)
    }
}

fn push_attr(buf: &mut Vec<u8>, kind: u16, value: &[u8]) {
    let len = 4 + value.len();
    buf.extend_from_slice(&u16::try_from(len).unwrap_or(u16::MAX).to_ne_bytes());
    buf.extend_from_slice(&kind.to_ne_bytes());
    buf.extend_from_slice(value);
    buf.resize(buf.len() + len.next_multiple_of(4) - len, 0);
}

/// Bring the link whose index is `index` up: `struct ifinfomsg` with `IFF_UP` set and changed.
fn link_up(index: u32) -> (u16, u16, Vec<u8>) {
    let mut body = vec![0_u8; 16];
    body[4..8].copy_from_slice(&index.to_ne_bytes());
    body[8..12].copy_from_slice(&IFF_UP.to_ne_bytes());
    body[12..16].copy_from_slice(&IFF_UP.to_ne_bytes());
    (RTM_NEWLINK, 0, body)
}

/// Give link `index` the address `address/prefix`, replacing it if held.
fn add_address(index: u32, address: Ipv4Addr, prefix: u8) -> (u16, u16, Vec<u8>) {
    let mut body = vec![AF_INET, prefix, 0, RT_SCOPE_UNIVERSE];
    body.extend_from_slice(&index.to_ne_bytes());
    push_attr(&mut body, IFA_LOCAL, &address.octets());
    push_attr(&mut body, IFA_ADDRESS, &address.octets());
    (RTM_NEWADDR, NLM_F_CREATE | NLM_F_REPLACE, body)
}

/// `ip route replace DEST/PREFIX via GW`: `struct rtmsg`, then the destination and gateway.
fn replace_route(dest: Ipv4Addr, prefix: u8, gateway: Ipv4Addr) -> (u16, u16, Vec<u8>) {
    let mut body = vec![
        AF_INET,
        prefix,
        0,
        0,
        RT_TABLE_MAIN,
        RTPROT_BOOT,
        RT_SCOPE_UNIVERSE,
        RTN_UNICAST,
        0,
        0,
        0,
        0,
    ];
    if prefix > 0 {
        push_attr(&mut body, RTA_DST, &dest.octets());
    }
    push_attr(&mut body, RTA_GATEWAY, &gateway.octets());
    (RTM_NEWROUTE, NLM_F_CREATE | NLM_F_REPLACE, body)
}

/// One request as sent: the netlink header, then `body`.
fn encode((kind, flags, body): &(u16, u16, Vec<u8>), seq: u32) -> Vec<u8> {
    let len = NLMSG_HDRLEN + body.len();
    let mut out = Vec::with_capacity(len);
    out.extend_from_slice(&u32::try_from(len).unwrap_or(u32::MAX).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(&(flags | NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
    out.extend_from_slice(&seq.to_ne_bytes());
    out.extend_from_slice(&0_u32.to_ne_bytes());
    out.extend_from_slice(body);
    out
}

struct Netlink {
    fd: OwnedFd,
    seq: u32,
}

impl Netlink {
    fn open() -> io::Result<Self> {
        // SAFETY: socket has no memory preconditions.
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fd is a socket just opened and owned by nothing else.
        Ok(Self {
            fd: unsafe { OwnedFd::from_raw_fd(fd) },
            seq: 0,
        })
    }

    /// Send `request` and wait for the kernel's acknowledgement.
    fn execute(&mut self, request: &(u16, u16, Vec<u8>)) -> io::Result<()> {
        self.seq = self.seq.wrapping_add(1);
        let message = encode(request, self.seq);
        // SAFETY: message is a live buffer of the length given.
        let sent = unsafe {
            libc::send(
                self.fd.as_raw_fd(),
                message.as_ptr().cast(),
                message.len(),
                0,
            )
        };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buf = [0_u8; 4096];
        loop {
            // SAFETY: buf is a live, writable buffer of the length given.
            let got =
                unsafe { libc::recv(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            let Ok(got) = usize::try_from(got) else {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            };
            let mut rest = &buf[..got];
            while rest.len() >= NLMSG_HDRLEN {
                let word =
                    |at: usize| u32::from_ne_bytes(rest[at..at + 4].try_into().unwrap_or_default());
                let len = usize::try_from(word(0)).unwrap_or(usize::MAX);
                let kind = u16::from_ne_bytes([rest[4], rest[5]]);
                if len < NLMSG_HDRLEN || len > rest.len() {
                    break;
                }
                if kind == NLMSG_ERROR && word(8) == self.seq && len >= NLMSG_HDRLEN + 4 {
                    let code = word(NLMSG_HDRLEN).cast_signed();
                    return if code == 0 {
                        Ok(())
                    } else {
                        Err(io::Error::from_raw_os_error(-code))
                    };
                }
                rest = rest.get(len.next_multiple_of(4)..).unwrap_or_default();
            }
        }
    }
}

/// How many empty NAPI polls an interface makes before it takes interrupts
/// again, and how long, in ns, it waits between them. A guest receiving at
/// MTU 1500 over virtio-net-pci went from 3.3 to 4.6 Gbit/s with these, at no
/// cost to request-response latency (25 µs either way); 50 µs between polls
/// added 25 µs to it.
const NAPI_DEFER_HARD_IRQS: &str = "2";
const GRO_FLUSH_TIMEOUT_NS: &str = "10000";

/// Have `iface` batch what it receives: after its last frame, poll for more
/// before taking the next interrupt. Best effort: a kernel without these
/// knobs receives as before.
fn batch_receive(iface: &str) {
    for (knob, value) in [
        ("napi_defer_hard_irqs", NAPI_DEFER_HARD_IRQS),
        ("gro_flush_timeout", GRO_FLUSH_TIMEOUT_NS),
    ] {
        if let Err(error) = std::fs::write(format!("/sys/class/net/{iface}/{knob}"), value) {
            eprintln!("warning: {iface} {knob}: {error}");
        }
    }
}

fn link_index(name: &str) -> io::Result<u32> {
    let c_name = CString::new(name).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    // SAFETY: c_name is a NUL-terminated string that outlives the call.
    match unsafe { libc::if_nametoindex(c_name.as_ptr()) } {
        0 => Err(io::Error::last_os_error()),
        index => Ok(index),
    }
}

/// Configure the network as `plan` says. Loopback, links and addresses must
/// all take; a route via a gateway installs only once the kernel holds the
/// connected route for the gateway's subnet, a variable moment after its link
/// comes up, so each is retried a second apart, and boot goes on without one
/// that never takes, with a warning.
fn apply(plan: &Plan) -> Result<(), String> {
    let mut nl = Netlink::open().map_err(|e| format!("netlink: {e}"))?;
    let lo = link_index("lo").map_err(|e| format!("lo: {e}"))?;
    nl.execute(&link_up(lo))
        .map_err(|e| format!("lo up: {e}"))?;
    nl.execute(&add_address(lo, Ipv4Addr::LOCALHOST, 8))
        .map_err(|e| format!("lo 127.0.0.1/8: {e}"))?;
    for (iface, address, prefix) in &plan.addresses {
        let index = link_index(iface).map_err(|e| format!("{iface}: {e}"))?;
        nl.execute(&link_up(index))
            .map_err(|e| format!("{iface} up: {e}"))?;
        nl.execute(&add_address(index, *address, *prefix))
            .map_err(|e| format!("{iface} {address}/{prefix}: {e}"))?;
        batch_receive(iface);
    }
    for (dest, prefix, gateway) in &plan.routes {
        let request = replace_route(*dest, *prefix, *gateway);
        let mut tries = 0;
        while let Err(error) = nl.execute(&request) {
            tries += 1;
            if tries >= ROUTE_TRIES {
                eprintln!(
                    "warning: route {dest}/{prefix} via {gateway} not in FIB after {tries} tries: {error}"
                );
                break;
            }
            sleep(Duration::from_secs(1));
        }
    }
    Ok(())
}

/// `pontoon-agent net`: exit 0 once the network is configured, or 1 with the reason on stderr.
pub fn main() -> ExitCode {
    let result = std::fs::read_to_string("/proc/cmdline")
        .map_err(|e| format!("/proc/cmdline: {e}"))
        .and_then(|cmdline| Plan::parse(&cmdline))
        .and_then(|plan| apply(&plan));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(reason) => {
            eprintln!("pontoon-agent net: {reason}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> Ipv4Addr {
        text.parse().unwrap()
    }

    #[test]
    fn the_cmdline_names_addresses_then_the_default_route_before_static_ones() {
        let plan = Plan::parse(
            "console=ttyS0 net.ip=eth0:10.20.6.1/24,eth1:10.20.8.1/30 \
             net.route=10.20.7.0/24=10.20.8.2,10.9.9.9=10.20.8.2 net.gw=10.20.6.254 rdinit=/init",
        )
        .unwrap();
        assert_eq!(
            plan.addresses,
            [
                ("eth0".to_owned(), ip("10.20.6.1"), 24),
                ("eth1".to_owned(), ip("10.20.8.1"), 30)
            ]
        );
        assert_eq!(
            plan.routes,
            [
                (Ipv4Addr::UNSPECIFIED, 0, ip("10.20.6.254")),
                (ip("10.20.7.0"), 24, ip("10.20.8.2")),
                (ip("10.9.9.9"), 32, ip("10.20.8.2")),
            ]
        );
        assert_eq!(Plan::parse("console=ttyS0").unwrap(), Plan::default());
    }

    #[test]
    fn an_entry_that_does_not_parse_is_named() {
        for (cmdline, want) in [
            ("net.ip=eth0", "net.ip: cannot read \"eth0\""),
            ("net.ip=eth0:10.0.0.1/33", "net.ip"),
            ("net.ip=:10.0.0.1/24", "net.ip"),
            ("net.gw=nope", "net.gw: cannot read \"nope\""),
            (
                "net.route=10.0.0.0/8",
                "net.route: cannot read \"10.0.0.0/8\"",
            ),
            ("net.route=10.0.0.0/8=x", "net.route"),
        ] {
            let error = Plan::parse(cmdline).unwrap_err();
            assert!(error.contains(want), "{cmdline}: {error}");
        }
    }

    #[test]
    fn a_route_names_its_destination_only_when_it_has_a_prefix() {
        let (kind, flags, body) = replace_route(Ipv4Addr::UNSPECIFIED, 0, ip("10.0.0.254"));
        assert_eq!((kind, flags), (RTM_NEWROUTE, NLM_F_CREATE | NLM_F_REPLACE));
        assert_eq!(&body[..12], &[2, 0, 0, 0, 254, 3, 0, 1, 0, 0, 0, 0]);
        assert_eq!(&body[12..], &[8, 0, 5, 0, 10, 0, 0, 254]);
        let (_, _, body) = replace_route(ip("10.20.7.0"), 24, ip("10.20.8.2"));
        assert_eq!(
            &body[12..],
            &[8, 0, 1, 0, 10, 20, 7, 0, 8, 0, 5, 0, 10, 20, 8, 2]
        );
    }

    #[test]
    fn requests_ask_for_an_acknowledgement() {
        let message = encode(&link_up(3), 7);
        assert_eq!(message.len(), NLMSG_HDRLEN + 16);
        assert_eq!(u16::from_ne_bytes([message[4], message[5]]), RTM_NEWLINK);
        assert_eq!(
            u16::from_ne_bytes([message[6], message[7]]),
            NLM_F_REQUEST | NLM_F_ACK
        );
        assert_eq!(&message[8..12], &7_u32.to_ne_bytes());
        assert_eq!(&message[20..24], &3_u32.to_ne_bytes());
    }
}
