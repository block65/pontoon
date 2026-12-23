//! vsock streams and the byte relay between one and a TCP connection, for
//! published ports (`ports:`); compiled into both the agent and the host
//! (the host crate includes this file).

// REASON: each side uses its own half; the agent never connects, the host never listens.
#![allow(dead_code)]

use std::io::{self, Read, Write};
use std::mem::size_of;
use std::net::{Shutdown, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::thread;

/// A connected vsock stream.
#[derive(Debug)]
pub struct Stream(OwnedFd);

/// A listening vsock socket.
#[derive(Debug)]
pub struct Listener(OwnedFd);

fn socket() -> io::Result<OwnedFd> {
    // SAFETY: socket has no memory preconditions.
    let fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd was just returned by socket and nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn address(cid: u32, port: u32) -> libc::sockaddr_vm {
    // SAFETY: sockaddr_vm is plain data, for which all zeroes is a valid value.
    let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
    // REASON: AF_VSOCK (40) fits sa_family_t.
    #[allow(clippy::cast_possible_truncation)]
    {
        addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
    }
    addr.svm_cid = cid;
    addr.svm_port = port;
    addr
}

// REASON: sockaddr_vm is 16 bytes, far below socklen_t's range.
#[allow(clippy::cast_possible_truncation)]
const ADDR_LEN: libc::socklen_t = size_of::<libc::sockaddr_vm>() as libc::socklen_t;

impl Stream {
    /// Connect to `port` of the guest or host `cid`.
    ///
    /// # Errors
    /// No vsock, or nothing listening there.
    pub fn connect(cid: u32, port: u32) -> io::Result<Self> {
        let fd = socket()?;
        let addr = address(cid, port);
        // SAFETY: addr is a valid sockaddr_vm of ADDR_LEN bytes.
        let rc = unsafe {
            libc::connect(
                fd.as_raw_fd(),
                (&raw const addr).cast::<libc::sockaddr>(),
                ADDR_LEN,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(fd))
    }

    /// Stop sending; the peer reads end of file.
    ///
    /// # Errors
    /// The socket is not connected.
    pub fn shutdown_write(&self) -> io::Result<()> {
        // SAFETY: shutdown on a socket this value owns.
        if unsafe { libc::shutdown(self.0.as_raw_fd(), libc::SHUT_WR) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Fill `buf`, giving up once `timeout` has passed.
    ///
    /// # Errors
    /// The peer closes first, the time runs out, or the socket fails.
    pub fn read_exact_within(
        &self,
        buf: &mut [u8],
        timeout: std::time::Duration,
    ) -> io::Result<()> {
        let deadline = std::time::Instant::now() + timeout;
        let mut filled = 0;
        while filled < buf.len() {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            let mut pfd = libc::pollfd {
                fd: self.0.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let ms = libc::c_int::try_from(left.as_millis()).unwrap_or(libc::c_int::MAX);
            // SAFETY: one valid pollfd, length 1.
            match unsafe { libc::poll(&raw mut pfd, 1, ms) } {
                0 => return Err(io::ErrorKind::TimedOut.into()),
                n if n < 0 => {
                    let error = io::Error::last_os_error();
                    if error.kind() != io::ErrorKind::Interrupted {
                        return Err(error);
                    }
                }
                _ => match (&*self).read(&mut buf[filled..])? {
                    0 => return Err(io::ErrorKind::UnexpectedEof.into()),
                    n => filled += n,
                },
            }
        }
        Ok(())
    }

    fn try_clone(&self) -> io::Result<Self> {
        Ok(Self(self.0.try_clone()?))
    }
}

impl Read for &Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        // SAFETY: buf is valid for writes of its length.
        let n = unsafe {
            libc::read(
                self.0.as_raw_fd(),
                buf.as_mut_ptr().cast::<libc::c_void>(),
                buf.len(),
            )
        };
        usize::try_from(n).map_err(|_| io::Error::last_os_error())
    }
}

impl Write for &Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        // SAFETY: buf is valid for reads of its length; MSG_NOSIGNAL keeps a
        // gone peer an EPIPE, not a SIGPIPE.
        let n = unsafe {
            libc::send(
                self.0.as_raw_fd(),
                buf.as_ptr().cast::<libc::c_void>(),
                buf.len(),
                libc::MSG_NOSIGNAL,
            )
        };
        usize::try_from(n).map_err(|_| io::Error::last_os_error())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Listener {
    /// Listen on `port` for connections from any CID.
    ///
    /// # Errors
    /// No vsock device, or the port is taken.
    pub fn bind(port: u32) -> io::Result<Self> {
        let fd = socket()?;
        let addr = address(libc::VMADDR_CID_ANY, port);
        // SAFETY: addr is a valid sockaddr_vm of ADDR_LEN bytes.
        let rc = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&raw const addr).cast::<libc::sockaddr>(),
                ADDR_LEN,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: listen on a socket this function owns.
        if unsafe { libc::listen(fd.as_raw_fd(), 64) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(fd))
    }

    /// The next connection, and the CID it came from.
    ///
    /// # Errors
    /// The socket fails.
    pub fn accept(&self) -> io::Result<(Stream, u32)> {
        loop {
            let mut addr = address(0, 0);
            let mut len = ADDR_LEN;
            // SAFETY: addr is a writable sockaddr_vm of len bytes.
            let fd = unsafe {
                libc::accept4(
                    self.0.as_raw_fd(),
                    (&raw mut addr).cast::<libc::sockaddr>(),
                    &raw mut len,
                    libc::SOCK_CLOEXEC,
                )
            };
            if fd >= 0 {
                // SAFETY: fd was just returned by accept4 and nothing else owns it.
                return Ok((Stream(unsafe { OwnedFd::from_raw_fd(fd) }), addr.svm_cid));
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }
}

/// Copy bytes between `tcp` and `vsock` both ways until both sides have
/// finished sending, passing each side's end of file on as a half-close.
pub fn relay(tcp: TcpStream, vsock: Stream) {
    let (Ok(tcp_out), Ok(vsock_in)) = (tcp.try_clone(), vsock.try_clone()) else {
        return;
    };
    // A thread that cannot start drops the connection; thread::spawn would
    // panic, and the agent aborts on a panic.
    let Ok(upstream) = thread::Builder::new().spawn(move || {
        let _ = io::copy(&mut &tcp, &mut &vsock);
        let _ = vsock.shutdown_write();
    }) else {
        return;
    };
    let _ = io::copy(&mut &vsock_in, &mut &tcp_out);
    let _ = tcp_out.shutdown(Shutdown::Write);
    let _ = upstream.join();
}
