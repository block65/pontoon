//! `ports:`, a VM's guest TCP ports published on host addresses, and
//! `pontoon __publish`, the process that relays them.
//!
//! The launch binds each host address itself, so a taken port fails it
//! before QEMU starts, and hands the listeners to `__publish` once QEMU runs.
//! `__publish` relays every connection over vsock to the guest agent, which
//! connects to the port on the guest's loopback (see the agent's forward.rs),
//! and exits when QEMU does: nothing else stops it, and no network, packet
//! filter or host package is involved.

use std::ffi::OsString;
use std::fmt;
use std::fs::File;
use std::io::{ErrorKind, Write as _};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;
use std::process::{Child, ExitCode};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};

use crate::agent_proto::{FORWARD_OK, FORWARD_PORT};
use crate::project::Project;
use crate::spawn::{RunAs, SELF_EXE, await_pidfile, spawn};
use crate::vsock::{Stream, relay};
use crate::yaml::{Map, Node};

/// `pontoon __publish PIDFILE QEMU_PIDFD CID FD:PORT...`.
pub const COMMAND: &str = "__publish";
/// The keys of a port written as a mapping.
const PORT_KEYS: [&str; 3] = ["target", "published", "host_ip"];
/// Where a port is published when its entry names no address: the host's
/// loopback, reachable by the host's own users and nothing beyond it.
const DEFAULT_HOST_IP: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
/// How long a launch waits for a published address a VM's previous run
/// still holds: its `__publish` exits as soon as its QEMU has.
const BIND_RETRY: Duration = Duration::from_secs(3);
/// How long the guest agent has to answer a forwarded connection.
const AGENT_TIMEOUT: Duration = Duration::from_secs(10);
/// The file `__publish` locks, as QEMU does its pidfile, in the VM's runtime directory.
pub const PIDFILE: &str = "publish.pid";

/// One published port: connections to `host_ip:published` on the host reach
/// `target` on the guest's loopback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Port {
    pub host_ip: IpAddr,
    pub published: u16,
    pub target: u16,
}

impl Port {
    /// The host address it is published on.
    #[must_use]
    pub fn host(&self) -> SocketAddr {
        SocketAddr::new(self.host_ip, self.published)
    }

    /// Whether `self` and `other` cannot both be bound: the same port on the
    /// same address, or on one address and every address.
    fn clashes(&self, other: &Self) -> bool {
        self.published == other.published
            && (self.host_ip == other.host_ip
                || self.host_ip.is_unspecified()
                || other.host_ip.is_unspecified())
    }

    fn to_node(self) -> Node {
        let mut map = Map::new();
        map.set("target", Node::int(i64::from(self.target)));
        map.set("published", Node::int(i64::from(self.published)));
        map.set("host_ip", Node::string(self.host_ip.to_string()));
        Node::Map(map)
    }
}

impl fmt::Display for Port {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}→{}", self.host(), self.target)
    }
}

/// A port number, 1 to 65535, from an integer or its text.
fn port_number(node: &Node, what: &str) -> Result<u16> {
    let text = node.scalar_text().unwrap_or_default();
    text.parse::<u16>()
        .ok()
        .filter(|port| *port != 0)
        .ok_or_else(|| anyhow!("{what} must be a port from 1 to 65535, got {}", node.repr()))
}

fn port_text(text: &str, entry: &Node) -> Result<u16> {
    text.parse::<u16>()
        .ok()
        .filter(|port| *port != 0)
        .ok_or_else(|| {
            anyhow!(
                "{} is not PORT, HOST_PORT:PORT or HOST_IP:HOST_PORT:PORT (ports 1 to 65535; \
                 an IPv6 HOST_IP in brackets)",
                entry.repr()
            )
        })
}

/// One `ports:` entry: `PORT`, `HOST_PORT:PORT`, `HOST_IP:HOST_PORT:PORT`
/// (an IPv6 address in brackets), or a mapping of `target`, `published` and
/// `host_ip`. Unnamed, the host port is the guest's and the address loopback.
fn parse(entry: &Node) -> Result<Port> {
    if let Some(map) = entry.as_map() {
        crate::validate::known_keys(map, &PORT_KEYS, "ports", "a port")?;
        let target = port_number(
            map.get("target")
                .ok_or_else(|| anyhow!("a port mapping requires target"))?,
            "target",
        )?;
        let published = map
            .get("published")
            .map_or(Ok(target), |node| port_number(node, "published"))?;
        let host_ip = match map.get("host_ip") {
            None => DEFAULT_HOST_IP,
            Some(node) => node
                .as_str()
                .and_then(|text| text.parse().ok())
                .ok_or_else(|| anyhow!("host_ip must be an IP address, got {}", node.repr()))?,
        };
        return Ok(Port {
            host_ip,
            published,
            target,
        });
    }
    let Some(text) = entry.scalar_text().filter(|_| !entry.is_null()) else {
        bail!("a port must be text or a mapping, got {}", entry.repr());
    };
    let (host_ip, rest) = if let Some(bracketed) = text.strip_prefix('[') {
        let (ip, rest) = bracketed
            .split_once("]:")
            .ok_or_else(|| anyhow!("{} has an unclosed [", entry.repr()))?;
        let ip: std::net::Ipv6Addr = ip
            .parse()
            .map_err(|_| anyhow!("{}: {ip} is not an IPv6 address", entry.repr()))?;
        (Some(IpAddr::V6(ip)), rest)
    } else {
        match text.matches(':').count() {
            0 | 1 => (None, text),
            2 => {
                let (ip, rest) = text.split_once(':').unwrap_or_default();
                let ip: Ipv4Addr = ip
                    .parse()
                    .map_err(|_| anyhow!("{}: {ip} is not an IPv4 address", entry.repr()))?;
                (Some(IpAddr::V4(ip)), rest)
            }
            _ => bail!(
                "{} is not PORT, HOST_PORT:PORT or HOST_IP:HOST_PORT:PORT (an IPv6 HOST_IP in brackets)",
                entry.repr()
            ),
        }
    };
    let (published, target) = match rest.split_once(':') {
        Some((published, target)) => (port_text(published, entry)?, port_text(target, entry)?),
        None if host_ip.is_none() => {
            let port = port_text(rest, entry)?;
            (port, port)
        }
        None => bail!("{} names an address but no host port", entry.repr()),
    };
    Ok(Port {
        host_ip: host_ip.unwrap_or(DEFAULT_HOST_IP),
        published,
        target,
    })
}

/// Rewrite every service's `ports` as mappings with every field given, and
/// give each service that publishes a vsock device, which carries them.
///
/// # Errors
/// An entry that is not a port, `vsock: false` beside ports, or two ports
/// in the project that cannot both be bound.
pub fn normalize(services: &mut Map) -> Result<()> {
    let mut seen: Vec<(Port, String)> = Vec::new();
    for (vm, svc) in services.iter_mut() {
        let vm = vm.to_text();
        let Some(svc) = svc.as_map_mut() else {
            continue;
        };
        let Some(entries) = svc.get("ports") else {
            continue;
        };
        let entries = match entries {
            Node::Seq(entries) => entries,
            node if node.is_null() => {
                svc.remove("ports");
                continue;
            }
            node => bail!("{vm}: ports must be a list, got {}", node.repr()),
        };
        let ports = entries
            .iter()
            .map(|entry| parse(entry).map_err(|error| anyhow!("{vm}: ports: {error:#}")))
            .collect::<Result<Vec<_>>>()?;
        if ports.is_empty() {
            svc.remove("ports");
            continue;
        }
        for port in &ports {
            if let Some((other, owner)) = seen.iter().find(|(other, _)| other.clashes(port)) {
                bail!(
                    "{vm}: ports: {} is already published{} as {other}",
                    port.host(),
                    if *owner == vm {
                        String::new()
                    } else {
                        format!(" by {owner}")
                    }
                );
            }
            seen.push((*port, vm.clone()));
        }
        if svc.get("vsock").and_then(Node::as_bool) == Some(false) {
            bail!("{vm}: ports are relayed over vsock; drop vsock: false");
        }
        svc.set("vsock", Node::bool(true));
        svc.set(
            "ports",
            Node::Seq(ports.into_iter().map(Port::to_node).collect()),
        );
    }
    Ok(())
}

/// A service's ports, as [`normalize`] left them.
#[must_use]
pub fn ports(svc: &Map) -> Vec<Port> {
    let Some(Node::Seq(entries)) = svc.get("ports") else {
        return Vec::new();
    };
    entries
        .iter()
        .filter_map(|entry| parse(entry).ok())
        .collect()
}

/// Bind each of `vm`'s published addresses, waiting briefly for one its
/// previous run still holds.
///
/// # Errors
/// An address that stays taken, or that the host has not.
pub fn bind(project: &Project, vm: &str) -> Result<Vec<(Port, TcpListener)>> {
    let Some(svc) = project.compose.services.get(vm).and_then(Node::as_map) else {
        return Ok(Vec::new());
    };
    let deadline = Instant::now() + BIND_RETRY;
    ports(svc)
        .into_iter()
        .map(|port| {
            loop {
                match TcpListener::bind(port.host()) {
                    Ok(listener) => break Ok((port, listener)),
                    Err(error)
                        if error.kind() == ErrorKind::AddrInUse && Instant::now() < deadline =>
                    {
                        thread::sleep(Duration::from_millis(100));
                    }
                    Err(error) if error.kind() == ErrorKind::AddrInUse => {
                        break Err(anyhow!(
                            "cannot publish {port}: {} is in use on the host; change the port's \
                         published number or stop what holds it",
                            port.host()
                        ));
                    }
                    Err(error) => break Err(anyhow!("cannot publish {port}: {error}")),
                }
            }
        })
        .collect()
}

/// Start `vm`'s `__publish` for `listeners`, relaying to the QEMU `qemu`
/// started, its output in `log`; none when nothing is published.
///
/// # Errors
/// QEMU has already gone, or `__publish` does not start.
pub fn start(
    project: &Project,
    vm: &str,
    qemu: i32,
    listeners: Vec<(Port, TcpListener)>,
    log: (&File, &Path),
    run_as: &RunAs,
) -> Result<Option<Child>> {
    if listeners.is_empty() {
        return Ok(None);
    }
    let cid = project
        .cid(vm)
        .and_then(|cid| u32::try_from(cid).ok())
        .context("the VM has no vsock CID")?;
    let pidfd = pidfd_open(qemu).context("cannot watch QEMU")?;
    let pidfile = project.vm_dir(vm)?.join(PIDFILE);
    let mut argv = vec![
        SELF_EXE.to_owned(),
        COMMAND.to_owned(),
        pidfile.display().to_string(),
        pidfd.as_raw_fd().to_string(),
        cid.to_string(),
    ];
    let mut pass = vec![pidfd.as_raw_fd()];
    for (port, listener) in &listeners {
        argv.push(format!("{}:{}", listener.as_raw_fd(), port.target));
        pass.push(listener.as_raw_fd());
    }
    let mut child = spawn(&argv, log.0, pass, run_as)?;
    // The relay holds its own copies now; the address closes with it alone.
    drop(listeners);
    await_pidfile(&mut child, &pidfile, log.1, "the port publisher")?;
    Ok(Some(child))
}

/// The pid of `vm`'s running `__publish`, if any.
#[must_use]
pub fn publisher_pid(project: &Project, vm: &str) -> Option<i32> {
    crate::vmstate::lock_holder(&project.vm_dir(vm).ok()?.join(PIDFILE))
}

fn pidfd_open(pid: i32) -> std::io::Result<OwnedFd> {
    // SAFETY: pidfd_open takes a pid and flags and has no memory preconditions.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // INVARIANT: a descriptor fits RawFd.
    let fd = RawFd::try_from(fd).map_err(|_| std::io::Error::from(ErrorKind::InvalidData))?;
    // SAFETY: fd was just returned by pidfd_open and nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// `pontoon __publish`: relay until QEMU exits.
pub fn main(args: &[OsString]) -> ExitCode {
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("publish: {error:#}");
            ExitCode::FAILURE
        }
    }
}

struct Options {
    pidfile: OsString,
    qemu: RawFd,
    cid: u32,
    listeners: Vec<(RawFd, u16)>,
}

impl Options {
    fn parse(args: &[OsString]) -> Result<Self> {
        let usage = || anyhow!("{COMMAND}: usage: PIDFILE QEMU_PIDFD CID FD:PORT...");
        let [pidfile, qemu, cid, listeners @ ..] = args else {
            return Err(usage());
        };
        let number = |arg: &OsString| arg.to_str().and_then(|text| text.parse().ok());
        let (Some(qemu), Some(cid)) = (number(qemu), number(cid)) else {
            return Err(usage());
        };
        let listeners = listeners
            .iter()
            .map(|arg| {
                let (fd, port) = arg
                    .to_str()
                    .and_then(|arg| arg.split_once(':'))
                    .ok_or_else(usage)?;
                Ok((
                    fd.parse().map_err(|_| usage())?,
                    port.parse().map_err(|_| usage())?,
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        if listeners.is_empty() {
            return Err(usage());
        }
        Ok(Self {
            pidfile: pidfile.clone(),
            qemu,
            cid: u32::try_from(cid).map_err(|_| usage())?,
            listeners,
        })
    }
}

fn run(args: &[OsString]) -> Result<()> {
    let options = Options::parse(args)?;
    // An installed pontoon may carry CAP_NET_ADMIN in its file; a relay needs none.
    crate::switch::drop_capabilities();
    // SAFETY: the launch passed this descriptor, numbered in argv, and nothing
    // else in this process owns it.
    let qemu = unsafe { OwnedFd::from_raw_fd(options.qemu) };
    let mut listeners = Vec::new();
    for (fd, target) in options.listeners {
        // SAFETY: as for the pidfd.
        let listener = unsafe { TcpListener::from_raw_fd(fd) };
        listener
            .local_addr()
            .with_context(|| format!("descriptor {fd} is not a listening socket"))?;
        listeners.push((listener, target));
    }
    let _pidfile = lock_pidfile(Path::new(&options.pidfile))?;
    for (listener, target) in listeners {
        let cid = options.cid;
        thread::spawn(move || serve(&listener, cid, target));
    }
    wait_exit(&qemu)
}

/// Return once the process `pidfd` refers to has exited: its pidfd turns readable.
fn wait_exit(pidfd: &OwnedFd) -> Result<()> {
    let mut pfd = libc::pollfd {
        fd: pidfd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        // SAFETY: one valid pollfd, length 1.
        if unsafe { libc::poll(&raw mut pfd, 1, -1) } > 0 {
            return Ok(());
        }
        let error = std::io::Error::last_os_error();
        if error.kind() != ErrorKind::Interrupted {
            bail!("cannot watch QEMU: {error}");
        }
    }
}

/// Take the POSIX lock QEMU takes on its pidfile, on `path`, and write this
/// process's pid there; held until the returned file closes.
fn lock_pidfile(path: &Path) -> Result<File> {
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .with_context(|| format!("cannot open {}", path.display()))?;
    // SAFETY: lockf on a descriptor this function owns.
    if unsafe { libc::lockf(file.as_raw_fd(), libc::F_TLOCK, 0) } != 0 {
        bail!(
            "cannot lock {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        );
    }
    file.set_len(0)?;
    writeln!(file, "{}", std::process::id())?;
    Ok(file)
}

fn serve(listener: &TcpListener, cid: u32, target: u16) {
    for tcp in listener.incoming() {
        match tcp {
            Ok(tcp) => {
                thread::spawn(move || forward(tcp, cid, target));
            }
            // Out of descriptors, or a connection reset before it was taken:
            // the listener itself is fine.
            Err(error) => {
                eprintln!("publish: guest port {target}: {error}");
                thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

fn forward(tcp: TcpStream, cid: u32, target: u16) {
    let vsock = match Stream::connect(cid, FORWARD_PORT) {
        Ok(vsock) => vsock,
        Err(error) => {
            eprintln!("publish: guest port {target}: cannot reach the guest agent: {error}");
            return;
        }
    };
    let mut status = [0u8; 1];
    let answered = (&vsock).write_all(&target.to_be_bytes()).is_ok()
        && vsock.read_exact_within(&mut status, AGENT_TIMEOUT).is_ok();
    if !answered {
        eprintln!("publish: guest port {target}: the guest agent did not answer");
        return;
    }
    if status[0] != FORWARD_OK {
        // Nothing listens there yet; the client sees its connection closed.
        return;
    }
    relay(tcp, vsock);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(yaml: &str) -> Node {
        crate::yaml::parse(yaml).unwrap().unwrap()
    }

    fn port(host_ip: &str, published: u16, target: u16) -> Port {
        Port {
            host_ip: host_ip.parse().unwrap(),
            published,
            target,
        }
    }

    #[test]
    fn short_entries_default_to_the_same_port_on_loopback() {
        assert_eq!(
            parse(&entry("3000")).unwrap(),
            port("127.0.0.1", 3000, 3000)
        );
        assert_eq!(
            parse(&entry("'8080:3000'")).unwrap(),
            port("127.0.0.1", 8080, 3000)
        );
        assert_eq!(
            parse(&entry("'0.0.0.0:8080:3000'")).unwrap(),
            port("0.0.0.0", 8080, 3000)
        );
        assert_eq!(
            parse(&entry("'[::1]:8080:3000'")).unwrap(),
            port("::1", 8080, 3000)
        );
    }

    #[test]
    fn a_mapping_names_each_part() {
        assert_eq!(
            parse(&entry("{target: 3000}")).unwrap(),
            port("127.0.0.1", 3000, 3000)
        );
        assert_eq!(
            parse(&entry("{target: 3000, published: 18080, host_ip: '::'}")).unwrap(),
            port("::", 18080, 3000)
        );
    }

    #[test]
    fn malformed_entries_are_refused() {
        for (yaml, expected) in [
            ("0", "is not PORT"),
            ("70000", "is not PORT"),
            ("'a:3000'", "is not PORT"),
            ("'1.2.3:80:3000'", "is not an IPv4 address"),
            ("'[::1:80:3000'", "unclosed ["),
            ("'1:2:3:4'", "is not PORT"),
            ("'[::1]:3000'", "no host port"),
            ("{published: 80}", "requires target"),
            ("{target: 80, host: x}", "unknown key 'host'"),
            ("{target: 80, host_ip: localhost}", "must be an IP address"),
            ("[80]", "text or a mapping"),
            ("~", "text or a mapping"),
        ] {
            let error = format!("{:#}", parse(&entry(yaml)).unwrap_err());
            assert!(error.contains(expected), "{yaml}: {error}");
        }
    }

    fn normalized(yaml: &str) -> Result<Map> {
        let mut services = entry(yaml).as_map().unwrap().clone();
        normalize(&mut services)?;
        Ok(services)
    }

    #[test]
    fn publishing_gives_the_service_vsock_and_writes_every_field() {
        let services = normalized("vm: {ports: ['3000', {target: 3001}]}").unwrap();
        let svc = services.get("vm").unwrap().as_map().unwrap();
        assert_eq!(svc.get("vsock").and_then(Node::as_bool), Some(true));
        assert_eq!(
            ports(svc),
            [port("127.0.0.1", 3000, 3000), port("127.0.0.1", 3001, 3001)]
        );
        let services = normalized("vm: {ports: [], vsock: false}").unwrap();
        let svc = services.get("vm").unwrap().as_map().unwrap();
        assert!(svc.get("ports").is_none());
        assert_eq!(svc.get("vsock").and_then(Node::as_bool), Some(false));
    }

    #[test]
    fn ports_that_cannot_both_be_bound_are_refused() {
        for (yaml, expected) in [
            (
                "{a: {ports: ['3000']}, b: {ports: ['3000:4000']}}",
                "b: ports: 127.0.0.1:3000 is already published by a",
            ),
            (
                "{a: {ports: ['3000', '0.0.0.0:3000:3001']}}",
                "a: ports: 0.0.0.0:3000 is already published as",
            ),
            ("{a: {ports: '3000'}}", "ports must be a list"),
            ("{a: {ports: ['3000'], vsock: false}}", "drop vsock: false"),
        ] {
            let error = format!("{:#}", normalized(yaml).unwrap_err());
            assert!(error.contains(expected), "{yaml}: {error}");
        }
        normalized("{a: {ports: ['127.0.0.1:3000:3000', '127.0.0.2:3000:3000']}}").unwrap();
    }

    #[test]
    fn options_round_trip_and_refuse_garbage() {
        let args = |words: &[&str]| words.iter().map(OsString::from).collect::<Vec<_>>();
        let options = Options::parse(&args(&["/run/p", "5", "7", "6:3000", "8:3001"])).unwrap();
        assert_eq!((options.qemu, options.cid), (5, 7));
        assert_eq!(options.listeners, [(6, 3000), (8, 3001)]);
        for bad in [
            &["/run/p", "5", "7"][..],
            &["/run/p", "x", "7", "6:3000"],
            &["/run/p", "5", "7", "6"],
            &["/run/p", "5", "-1", "6:3000"],
        ] {
            assert!(Options::parse(&args(bad)).is_err(), "{bad:?}");
        }
    }
}
