//! The kernel calls behind `network up` and `network down`: rtnetlink requests
//! and the TUN device, made directly so the host needs no `ip` at all, nor one
//! built with `tuntap` (busybox's has none).
//!
//! Only the handful of messages pontoon sends are built here; the numbers are
//! from the kernel's uapi headers (`linux/netlink.h`, `linux/rtnetlink.h`,
//! `linux/if_link.h`, `linux/if_addr.h`).

use std::ffi::CString;
use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

const NLMSG_HDRLEN: usize = 16;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;

const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_DUMP: u16 = 0x300;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_CREATE: u16 = 0x400;

const RTM_NEWLINK: u16 = 16;
const RTM_DELLINK: u16 = 17;
const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;

const IFLA_IFNAME: u16 = 3;
const IFLA_MASTER: u16 = 10;
const IFLA_LINKINFO: u16 = 18;
const IFLA_IFALIAS: u16 = 20;
const IFLA_INFO_KIND: u16 = 1;

const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;

const AF_INET: u8 = 2;
const IFF_UP: u32 = 1;

/// `linux/if_tun.h`: fail rather than attach when the device already exists.
const IFF_TUN_EXCL: i16 = 0x8000_u16.cast_signed();

/// The bytes a netlink attribute's header takes, and the alignment of attributes and messages.
const ALIGN: usize = 4;

fn align(len: usize) -> usize {
    len.div_ceil(ALIGN) * ALIGN
}

/// `struct ifinfomsg`: family, type, index, then the flags to set and which of them to change.
fn ifinfomsg(flags: u32, change: u32) -> Vec<u8> {
    let mut header = vec![0_u8; 16];
    header[8..12].copy_from_slice(&flags.to_ne_bytes());
    header[12..16].copy_from_slice(&change.to_ne_bytes());
    header
}

/// `struct ifaddrmsg`: family, prefix length, flags, scope, index.
fn ifaddrmsg(prefix: u8, index: u32) -> Vec<u8> {
    let mut header = vec![AF_INET, prefix, 0, 0];
    header.extend_from_slice(&index.to_ne_bytes());
    header
}

/// One rtnetlink request: its type, flags, and the family header and attributes after the netlink header.
#[derive(Debug, Clone, PartialEq)]
pub struct Request {
    kind: u16,
    flags: u16,
    body: Vec<u8>,
}

impl Request {
    fn new(kind: u16, flags: u16, header: Vec<u8>) -> Self {
        Self {
            kind,
            flags,
            body: header,
        }
    }

    #[must_use]
    fn attr(mut self, kind: u16, value: &[u8]) -> Self {
        push_attr(&mut self.body, kind, value);
        self
    }

    /// A link named `name`: the kernel looks it up by `IFLA_IFNAME` when the index is 0.
    fn link(kind: u16, flags: u16, header: Vec<u8>, name: &str) -> Self {
        Self::new(kind, flags, header).attr(IFLA_IFNAME, &nul_terminated(name))
    }

    /// Create bridge `name`, failing if an interface of that name exists.
    #[must_use]
    pub fn new_bridge(name: &str) -> Self {
        let mut info = Vec::new();
        push_attr(&mut info, IFLA_INFO_KIND, b"bridge");
        Self::link(
            RTM_NEWLINK,
            NLM_F_CREATE | NLM_F_EXCL,
            ifinfomsg(0, 0),
            name,
        )
        .attr(IFLA_LINKINFO, &info)
    }

    /// Set link `name`'s alias.
    #[must_use]
    pub fn set_alias(name: &str, alias: &str) -> Self {
        Self::link(RTM_NEWLINK, 0, ifinfomsg(0, 0), name).attr(IFLA_IFALIAS, alias.as_bytes())
    }

    /// Enslave link `name` to the bridge whose index is `master`.
    #[must_use]
    pub fn set_master(name: &str, master: u32) -> Self {
        Self::link(RTM_NEWLINK, 0, ifinfomsg(0, 0), name).attr(IFLA_MASTER, &master.to_ne_bytes())
    }

    /// Bring link `name` up.
    #[must_use]
    pub fn set_up(name: &str) -> Self {
        Self::link(RTM_NEWLINK, 0, ifinfomsg(IFF_UP, IFF_UP), name)
    }

    /// Delete link `name`.
    #[must_use]
    pub fn delete_link(name: &str) -> Self {
        Self::link(RTM_DELLINK, 0, ifinfomsg(0, 0), name)
    }

    /// Give the link whose index is `index` the address `address/prefix`.
    #[must_use]
    pub fn add_address(index: u32, address: Ipv4Addr, prefix: u8) -> Self {
        Self::new(
            RTM_NEWADDR,
            NLM_F_CREATE | NLM_F_EXCL,
            ifaddrmsg(prefix, index),
        )
        .attr(IFA_LOCAL, &address.octets())
        .attr(IFA_ADDRESS, &address.octets())
    }

    /// List every IPv4 address on the host.
    #[must_use]
    pub fn dump_addresses() -> Self {
        Self::new(RTM_GETADDR, NLM_F_DUMP, ifaddrmsg(0, 0))
    }

    /// The message as sent, with sequence number `seq`; `NLM_F_REQUEST` and `extra` flags added.
    #[must_use]
    pub fn encode(&self, seq: u32, extra: u16) -> Vec<u8> {
        let len = NLMSG_HDRLEN + self.body.len();
        let mut out = Vec::with_capacity(len);
        out.extend_from_slice(&u32::try_from(len).unwrap_or(u32::MAX).to_ne_bytes());
        out.extend_from_slice(&self.kind.to_ne_bytes());
        out.extend_from_slice(&(self.flags | NLM_F_REQUEST | extra).to_ne_bytes());
        out.extend_from_slice(&seq.to_ne_bytes());
        out.extend_from_slice(&0_u32.to_ne_bytes());
        out.extend_from_slice(&self.body);
        out
    }
}

fn nul_terminated(text: &str) -> Vec<u8> {
    let mut bytes = text.as_bytes().to_vec();
    bytes.push(0);
    bytes
}

fn push_attr(buf: &mut Vec<u8>, kind: u16, value: &[u8]) {
    let len = ALIGN + value.len();
    buf.extend_from_slice(&u16::try_from(len).unwrap_or(u16::MAX).to_ne_bytes());
    buf.extend_from_slice(&kind.to_ne_bytes());
    buf.extend_from_slice(value);
    buf.resize(buf.len() + align(len) - len, 0);
}

fn u16_at(buf: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(buf.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(buf: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(buf.get(at..at + 4)?.try_into().ok()?))
}

/// A received netlink message: its type, sequence number and payload.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Reply<'a> {
    /// `nlmsg_type`.
    pub kind: u16,
    /// `nlmsg_seq`.
    pub seq: u32,
    /// What follows the netlink header.
    pub payload: &'a [u8],
}

/// The messages in one datagram, stopping at the first malformed one.
#[must_use]
pub fn replies(mut buf: &[u8]) -> Vec<Reply<'_>> {
    let mut out = Vec::new();
    while let (Some(len), Some(kind), Some(seq)) = (u32_at(buf, 0), u16_at(buf, 4), u32_at(buf, 8))
    {
        let Ok(len) = usize::try_from(len) else { break };
        if len < NLMSG_HDRLEN || len > buf.len() {
            break;
        }
        out.push(Reply {
            kind,
            seq,
            payload: &buf[NLMSG_HDRLEN..len],
        });
        buf = buf.get(align(len)..).unwrap_or_default();
    }
    out
}

/// The attributes in `buf`, as (type, value), stopping at the first malformed one.
#[must_use]
pub fn attrs(mut buf: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    while let (Some(len), Some(kind)) = (u16_at(buf, 0), u16_at(buf, 2)) {
        let len = usize::from(len);
        if len < ALIGN || len > buf.len() {
            break;
        }
        out.push((kind, &buf[ALIGN..len]));
        buf = buf.get(align(len)..).unwrap_or_default();
    }
    out
}

/// The error an `NLMSG_ERROR` payload carries; `None` for an acknowledgement.
fn ack_error(payload: &[u8]) -> Option<io::Error> {
    let code = u32_at(payload, 0).map_or(-libc::EPROTO, u32::cast_signed);
    (code != 0).then(|| io::Error::from_raw_os_error(-code))
}

/// An IPv4 address on the host, from an `RTM_NEWADDR` payload: (link index, address, prefix length).
#[must_use]
pub fn parse_address(payload: &[u8]) -> Option<(u32, Ipv4Addr, u8)> {
    let (&family, &prefix) = (payload.first()?, payload.get(1)?);
    let index = u32_at(payload, 4)?;
    if family != AF_INET {
        return None;
    }
    let attributes = attrs(payload.get(8..)?);
    let find = |want: u16| {
        attributes
            .iter()
            .find(|(kind, _)| *kind == want)
            .and_then(|(_, value)| <[u8; 4]>::try_from(*value).ok())
    };
    // IFA_ADDRESS is the peer on a point-to-point link; IFA_LOCAL is always this end.
    let octets = find(IFA_LOCAL).or_else(|| find(IFA_ADDRESS))?;
    Some((index, Ipv4Addr::from(octets), prefix))
}

/// An rtnetlink socket.
#[derive(Debug)]
pub struct Netlink {
    fd: OwnedFd,
    seq: u32,
}

impl Netlink {
    /// Open a `NETLINK_ROUTE` socket; needs no privilege.
    ///
    /// # Errors
    /// The kernel refuses the socket.
    pub fn open() -> io::Result<Self> {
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
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        Ok(Self { fd, seq: 0 })
    }

    fn send(&mut self, request: &Request, extra: u16) -> io::Result<u32> {
        self.seq = self.seq.wrapping_add(1);
        let message = request.encode(self.seq, extra);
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
        Ok(self.seq)
    }

    fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            // SAFETY: buf is a live, writable buffer of the length given.
            let got =
                unsafe { libc::recv(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            if let Ok(got) = usize::try_from(got) {
                return Ok(got);
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }

    /// Send `request` and wait for the kernel to acknowledge it.
    ///
    /// # Errors
    /// The kernel's refusal, as the errno it gives.
    pub fn execute(&mut self, request: &Request) -> io::Result<()> {
        let seq = self.send(request, NLM_F_ACK)?;
        let mut buf = vec![0_u8; 8192];
        loop {
            let got = self.recv(&mut buf)?;
            for reply in replies(&buf[..got]) {
                if reply.seq == seq && reply.kind == NLMSG_ERROR {
                    return ack_error(reply.payload).map_or(Ok(()), Err);
                }
            }
        }
    }

    /// Send a dump `request` and collect the payload of every message answering it.
    ///
    /// # Errors
    /// The kernel's refusal, as the errno it gives.
    pub fn dump(&mut self, request: &Request) -> io::Result<Vec<Vec<u8>>> {
        let seq = self.send(request, 0)?;
        let mut buf = vec![0_u8; 32768];
        let mut out = Vec::new();
        loop {
            let got = self.recv(&mut buf)?;
            for reply in replies(&buf[..got]) {
                if reply.seq != seq {
                    continue;
                }
                match reply.kind {
                    NLMSG_DONE => return Ok(out),
                    NLMSG_ERROR => {
                        return Err(ack_error(reply.payload)
                            .unwrap_or_else(|| io::Error::from_raw_os_error(libc::EPROTO)));
                    }
                    _ => out.push(reply.payload.to_vec()),
                }
            }
        }
    }

    /// Every IPv4 address on the host: (link index, address, prefix length).
    ///
    /// # Errors
    /// The kernel refuses the dump.
    pub fn addresses(&mut self) -> io::Result<Vec<(u32, Ipv4Addr, u8)>> {
        Ok(self
            .dump(&Request::dump_addresses())?
            .iter()
            .filter_map(|payload| parse_address(payload))
            .collect())
    }
}

/// The index of link `name`, if it exists.
#[must_use]
pub fn link_index(name: &str) -> Option<u32> {
    let name = CString::new(name).ok()?;
    // SAFETY: name is a NUL-terminated string that outlives the call.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    (index != 0).then_some(index)
}

/// The name of the link whose index is `index`, if it exists.
#[must_use]
pub fn link_name(index: u32) -> Option<String> {
    let mut buf = [0_u8; libc::IF_NAMESIZE];
    // SAFETY: buf has the IF_NAMESIZE bytes if_indextoname writes at most.
    let named = unsafe { libc::if_indextoname(index, buf.as_mut_ptr().cast()) };
    if named.is_null() {
        return None;
    }
    let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    Some(String::from_utf8_lossy(&buf[..len]).into_owned())
}

/// `struct ifreq` as `TUNSETIFF` reads it: the name, then the flags.
fn tun_ifreq(name: &str) -> io::Result<[u8; 40]> {
    if name.is_empty() || name.len() >= libc::IF_NAMESIZE || name.contains('\0') {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    let mut ifreq = [0_u8; 40];
    ifreq[..name.len()].copy_from_slice(name.as_bytes());
    let flags = i16::try_from(libc::IFF_TAP | libc::IFF_NO_PI).unwrap_or_default() | IFF_TUN_EXCL;
    ifreq[libc::IF_NAMESIZE..libc::IF_NAMESIZE + 2].copy_from_slice(&flags.to_ne_bytes());
    Ok(ifreq)
}

/// Create persistent TAP `name` that `owner` may open, failing if an interface of that name exists.
///
/// # Errors
/// No `/dev/net/tun`, or the kernel refuses the device.
pub fn create_tap(name: &str, owner: u32) -> io::Result<()> {
    let mut ifreq = tun_ifreq(name)?;
    let tun = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/net/tun")?;
    let fd = tun.as_raw_fd();
    // SAFETY: ifreq is a live 40-byte struct ifreq, as TUNSETIFF reads and writes.
    if unsafe { libc::ioctl(fd, libc::TUNSETIFF, ifreq.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    for (request, value) in [
        (libc::TUNSETOWNER, libc::c_ulong::from(owner)),
        (libc::TUNSETPERSIST, 1),
    ] {
        // SAFETY: TUNSETOWNER and TUNSETPERSIST take their argument by value.
        if unsafe { libc::ioctl(fd, request, value) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attributes_are_padded_to_four_bytes() {
        let request = Request::delete_link("ab");
        let encoded = request.encode(7, 0);
        // header 16 + ifinfomsg 16 + attribute 4 + "ab\0" 3 padded to 4
        assert_eq!(encoded.len(), 40);
        assert_eq!(u32_at(&encoded, 0), Some(40));
        assert_eq!(u16_at(&encoded, 4), Some(RTM_DELLINK));
        assert_eq!(u16_at(&encoded, 6), Some(NLM_F_REQUEST));
        assert_eq!(u32_at(&encoded, 8), Some(7));
        assert_eq!(attrs(&encoded[32..]), [(IFLA_IFNAME, &b"ab\0"[..])]);
    }

    #[test]
    fn a_bridge_is_created_exclusively_with_its_kind_nested() {
        let encoded = Request::new_bridge("pb1234-lan").encode(1, NLM_F_ACK);
        let flags = u16_at(&encoded, 6).unwrap();
        assert_eq!(flags, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL);
        let attributes = attrs(&encoded[32..]);
        assert_eq!(attributes[0], (IFLA_IFNAME, &b"pb1234-lan\0"[..]));
        assert_eq!(attributes[1].0, IFLA_LINKINFO);
        assert_eq!(attrs(attributes[1].1), [(IFLA_INFO_KIND, &b"bridge"[..])]);
    }

    #[test]
    fn up_sets_and_changes_only_iff_up() {
        let encoded = Request::set_up("t0").encode(1, 0);
        assert_eq!(u32_at(&encoded, 16 + 8), Some(IFF_UP));
        assert_eq!(u32_at(&encoded, 16 + 12), Some(IFF_UP));
    }

    #[test]
    fn master_is_the_bridge_index() {
        let encoded = Request::set_master("t0", 0x0102_0304).encode(1, 0);
        let attributes = attrs(&encoded[32..]);
        assert_eq!(
            attributes[1],
            (IFLA_MASTER, &0x0102_0304_u32.to_ne_bytes()[..])
        );
    }

    #[test]
    fn alias_goes_without_a_terminator() {
        let alias = "pontoon p /x/pontoon.yml";
        let encoded = Request::set_alias("t0", alias).encode(1, 0);
        assert_eq!(attrs(&encoded[32..])[1], (IFLA_IFALIAS, alias.as_bytes()));
    }

    #[test]
    fn an_added_address_parses_back() {
        let address = Ipv4Addr::new(10, 9, 4, 254);
        let encoded = Request::add_address(42, address, 24).encode(1, 0);
        let parsed = replies(&encoded);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parse_address(parsed[0].payload), Some((42, address, 24)));
    }

    #[test]
    fn replies_split_a_datagram_and_stop_at_garbage() {
        let mut datagram = Request::delete_link("a").encode(1, 0);
        datagram.extend(Request::delete_link("bcdefgh").encode(2, 0));
        datagram.extend([0xff; 7]);
        let parsed = replies(&datagram);
        assert_eq!(parsed.iter().map(|r| r.seq).collect::<Vec<_>>(), [1, 2]);
        let mut short = Request::delete_link("a").encode(1, 0);
        short.truncate(20);
        assert!(replies(&short).is_empty());
        assert!(attrs(&[8, 0, 1, 0, 1]).is_empty());
    }

    #[test]
    fn an_error_reply_carries_the_negated_errno() {
        assert!(ack_error(&0_i32.to_ne_bytes()).is_none());
        let error = ack_error(&(-libc::EEXIST).to_ne_bytes()).unwrap();
        assert_eq!(error.raw_os_error(), Some(libc::EEXIST));
        assert_eq!(ack_error(&[]).unwrap().raw_os_error(), Some(libc::EPROTO));
    }

    #[test]
    fn a_tap_request_is_exclusive_and_without_packet_info() {
        let ifreq = tun_ifreq("tabcdvm-0e0").unwrap();
        assert_eq!(&ifreq[..12], b"tabcdvm-0e0\0");
        let flags = i16::from_ne_bytes([ifreq[16], ifreq[17]]);
        assert_eq!(
            i32::from(flags) & 0xffff,
            libc::IFF_TAP | libc::IFF_NO_PI | 0x8000
        );
        assert!(tun_ifreq("sixteen-chars-xx").is_err());
        assert!(tun_ifreq("").is_err());
    }
}
