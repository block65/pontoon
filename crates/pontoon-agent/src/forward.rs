//! Published ports, guest side: the host connects on [`FORWARD_PORT`], names
//! a guest TCP port, and the agent relays the connection to it on the
//! guest's loopback, where a dev server listening on 127.0.0.1 is reached.

use std::io::{self, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::thread;
use std::time::Duration;

use crate::proto::{FORWARD_OK, FORWARD_PORT, FORWARD_REFUSED, PORTS_ARG};
use crate::vsock::{Listener, Stream, relay};

/// How long the host has to name the port after connecting.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// How long connecting to the guest port may take.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// How long to wait after a failed accept before the next.
const ACCEPT_RETRY: Duration = Duration::from_millis(100);

/// Serve forwarded connections in the background. A VM without a vsock
/// device has none to serve, and the agent goes on without.
pub fn spawn() {
    let allowed = std::fs::read_to_string("/proc/cmdline")
        .map(|cmdline| published(&cmdline))
        .unwrap_or_default();
    if allowed.is_empty() {
        return;
    }
    let Ok(listener) = Listener::bind(FORWARD_PORT) else {
        return;
    };
    let serve_all = move || {
        // The serial port signals connection changes with SIGIO, which the
        // main thread blocks to read from a signalfd. A thread that left it
        // unblocked would take it and die of it, and the agent with it. The
        // connection threads, and theirs, inherit this mask.
        block_sigio();
        loop {
            let (stream, cid) = next_connection(|| listener.accept());
            // Only the host publishes; vhost-vsock routes nothing else here,
            // and anything claiming another CID is dropped unanswered.
            if cid != libc::VMADDR_CID_HOST {
                continue;
            }
            let allowed = allowed.clone();
            // A thread that cannot start drops the connection: the host sees
            // it close, and the agent, which a panic would abort, goes on.
            let _ = thread::Builder::new().spawn(move || serve(stream, &allowed));
        }
    };
    let _ = thread::Builder::new().spawn(serve_all);
}

/// The next connection `accept` gives, trying again after each failure: out
/// of descriptors, or a connection reset before it was taken, the listener
/// itself is fine.
fn next_connection<C>(mut accept: impl FnMut() -> io::Result<C>) -> C {
    loop {
        match accept() {
            Ok(connection) => return connection,
            Err(_) => thread::sleep(ACCEPT_RETRY),
        }
    }
}

fn block_sigio() {
    // SAFETY: mask is a valid sigset_t, filled before use.
    unsafe {
        let mut mask: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&raw mut mask);
        libc::sigaddset(&raw mut mask, libc::SIGIO);
        libc::pthread_sigmask(libc::SIG_BLOCK, &raw const mask, std::ptr::null_mut());
    }
}

/// The ports `pontoon.ports=` on the kernel command line names.
fn published(cmdline: &str) -> Vec<u16> {
    cmdline
        .split_whitespace()
        .filter_map(|arg| arg.strip_prefix(PORTS_ARG)?.strip_prefix('='))
        .flat_map(|list| list.split(','))
        .filter_map(|port| port.parse().ok())
        .collect()
}

fn serve(stream: Stream, allowed: &[u16]) {
    let mut port = [0u8; 2];
    if stream
        .read_exact_within(&mut port, REQUEST_TIMEOUT)
        .is_err()
    {
        return;
    }
    let port = u16::from_be_bytes(port);
    // Any host user can connect over vsock; only what the VM publishes is relayed.
    let tcp = allowed.contains(&port).then(|| connect(port)).flatten();
    let Some(tcp) = tcp else {
        let _ = (&stream).write_all(&[FORWARD_REFUSED]);
        return;
    };
    if (&stream).write_all(&[FORWARD_OK]).is_ok() {
        relay(tcp, stream);
    }
}

/// Connect to `port` on the guest's IPv4 loopback, else its IPv6 one.
fn connect(port: u16) -> Option<TcpStream> {
    [
        SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        SocketAddr::from((Ipv6Addr::LOCALHOST, port)),
    ]
    .iter()
    .find_map(|addr| TcpStream::connect_timeout(addr, CONNECT_TIMEOUT).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_listed_ports_are_published() {
        assert_eq!(
            published("console=ttyS0 pontoon.ports=3000,3001 quiet"),
            [3000, 3001]
        );
        assert!(published("console=ttyS0 pontoon.portsx=1 xpontoon.ports=2").is_empty());
        assert_eq!(published("pontoon.ports=80,x,70000,443"), [80, 443]);
    }

    #[test]
    fn forwarding_goes_on_after_an_accept_fails() {
        let mut results = vec![
            Ok(7),
            Err(io::Error::from_raw_os_error(libc::ECONNABORTED)),
            Err(io::Error::from_raw_os_error(libc::EMFILE)),
        ];
        // INVARIANT: the third result is Ok, so no fourth is asked for.
        assert_eq!(next_connection(|| results.pop().unwrap()), 7);
        assert!(results.is_empty());
    }
}
