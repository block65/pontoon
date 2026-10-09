//! The virtio-serial port the host reaches the agent through.

use std::ffi::CString;
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::Instant;

/// The `name=` pontoon gives the port's virtserialport device.
const PORT_NAME: &str = "pontoon.agent";

/// Poll one fd for `events`, for at most `timeout_ms` (-1 waits forever). Returns its revents.
pub fn poll_one(
    fd: RawFd,
    events: libc::c_short,
    timeout_ms: libc::c_int,
) -> io::Result<libc::c_short> {
    let mut pfd = libc::pollfd {
        fd,
        events,
        revents: 0,
    };
    // SAFETY: one valid pollfd, length 1.
    let ready = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
    match ready {
        -1 => {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                Ok(0)
            } else {
                Err(err)
            }
        }
        _ => Ok(pfd.revents),
    }
}

/// Milliseconds until `deadline`, rounded up so a poll does not wake early and spin.
pub fn ms_until(deadline: Instant) -> libc::c_int {
    let remaining = deadline.saturating_duration_since(Instant::now());
    remaining
        .as_millis()
        .saturating_add(1)
        .min(libc::c_int::MAX as u128) as libc::c_int
}

/// Read into `buf` from a non-blocking fd: `Ok(None)` when nothing is ready.
pub fn read_fd(fd: RawFd, buf: &mut [u8]) -> io::Result<Option<usize>> {
    // SAFETY: buf is valid for writes of buf.len() bytes.
    let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
    if n >= 0 {
        return Ok(Some(n as usize));
    }
    let err = io::Error::last_os_error();
    match err.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => Ok(None),
        _ => Err(err),
    }
}

/// The host closed its end, or the port failed.
#[derive(Debug)]
pub struct Hangup;

pub struct Port {
    fd: OwnedFd,
    /// SIGIO, which the port raises when the host connects or disconnects.
    sigio: OwnedFd,
}

impl Port {
    /// The /dev node of the port named `pontoon.agent`, if the VM has one.
    pub fn find() -> Option<String> {
        for entry in fs::read_dir("/sys/class/virtio-ports").ok()?.flatten() {
            let name = fs::read_to_string(entry.path().join("name")).unwrap_or_default();
            if name.trim_end() == PORT_NAME {
                return Some(format!("/dev/{}", entry.file_name().to_string_lossy()));
            }
        }
        None
    }

    pub fn open(path: &str) -> io::Result<Self> {
        let c_path =
            CString::new(path).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        // SAFETY: valid NUL-terminated path; the returned fd is checked before use.
        let raw = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: raw is a freshly opened fd nothing else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };

        // SAFETY: a zeroed sigset_t is valid input to sigemptyset, which initialises it.
        let mut mask: libc::sigset_t = unsafe { std::mem::zeroed() };
        // SAFETY: mask is a valid sigset_t; SIGIO is blocked so it queues for the signalfd instead of killing us.
        let sig_raw = unsafe {
            libc::sigemptyset(&mut mask);
            libc::sigaddset(&mut mask, libc::SIGIO);
            libc::sigprocmask(libc::SIG_BLOCK, &mask, std::ptr::null_mut());
            libc::signalfd(-1, &mask, libc::SFD_CLOEXEC | libc::SFD_NONBLOCK)
        };
        if sig_raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: sig_raw is a freshly created fd nothing else owns.
        let sigio = unsafe { OwnedFd::from_raw_fd(sig_raw) };

        // SAFETY: fcntl on an fd we own; O_ASYNC makes the port signal connection changes.
        let async_ok = unsafe {
            libc::fcntl(fd.as_raw_fd(), libc::F_SETOWN, libc::getpid()) == 0
                && libc::fcntl(
                    fd.as_raw_fd(),
                    libc::F_SETFL,
                    libc::O_NONBLOCK | libc::O_ASYNC,
                ) == 0
        };
        if !async_ok {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { fd, sigio })
    }

    pub fn raw(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// Block until a host is connected. A port with no host polls as hung up,
    /// so this sleeps on SIGIO; the timeout only covers a signal the port never sent.
    pub fn wait_for_host(&self) -> io::Result<()> {
        loop {
            let revents = poll_one(self.raw(), libc::POLLIN, 0)?;
            if revents & libc::POLLHUP == 0 {
                return Ok(());
            }
            poll_one(self.sigio.as_raw_fd(), libc::POLLIN, 1000)?;
            let mut drain = [0u8; 256];
            while let Some(n) = read_fd(self.sigio.as_raw_fd(), &mut drain)? {
                if n == 0 {
                    break;
                }
            }
        }
    }

    /// Write all of `data`, giving up when the host hangs up or `deadline` passes.
    pub fn write_all(&self, mut data: &[u8], deadline: Instant) -> Result<(), Hangup> {
        while !data.is_empty() {
            let written = self.write_some(data)?;
            data = &data[written..];
            if data.is_empty() {
                break;
            }
            if Instant::now() >= deadline {
                return Err(Hangup);
            }
            let revents =
                poll_one(self.raw(), libc::POLLOUT, ms_until(deadline)).map_err(|_| Hangup)?;
            if revents & (libc::POLLHUP | libc::POLLERR) != 0 {
                return Err(Hangup);
            }
        }
        Ok(())
    }

    /// Write what the port takes now without blocking.
    pub fn write_some(&self, data: &[u8]) -> Result<usize, Hangup> {
        // SAFETY: data is valid for reads of data.len() bytes.
        let n = unsafe { libc::write(self.raw(), data.as_ptr().cast(), data.len()) };
        if n >= 0 {
            return Ok(n as usize);
        }
        match io::Error::last_os_error().kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => Ok(0),
            _ => Err(Hangup),
        }
    }
}
