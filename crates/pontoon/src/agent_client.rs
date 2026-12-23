//! Host side of the guest exec agent protocol (crates/pontoon-agent/src/proto.rs).
//!
//! Every byte from the guest is treated as hostile: frame sizes and the bytes
//! searched for the greeting are bounded, every read has a deadline, and output
//! goes to a caller-supplied sink, which decides what to keep.

use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, anyhow, bail};

use crate::agent_proto::{
    EXIT, EXIT_CODE, EXIT_FAILED, EXIT_SIGNAL, EXIT_TIMEOUT, ExecRequest, HELLO, MAX_REPLY,
    MAX_REQUEST, REPLY_KINDS, STDERR, STDOUT, VERSION, push_frame, take_frame_of,
};
use crate::random;
use crate::term::printable_bytes;

/// A reconnect can deliver what an earlier connection left queued before the
/// greeting; at most this much is skipped looking for it.
pub const HELLO_SCAN_MAX: usize = 256 * 1024;
const RECV_BYTES: usize = 64 * 1024;
const NONCE_BYTES: usize = 16;

/// Which of the command's outputs a chunk came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stream {
    /// The command's standard output.
    Stdout,
    /// The command's standard error.
    Stderr,
}

/// Where a command's output goes as it arrives.
pub trait OutputSink {
    /// Take one chunk of output.
    ///
    /// # Errors
    /// The output cannot be delivered; the exec is abandoned.
    fn add(&mut self, stream: Stream, data: &[u8]) -> io::Result<()>;
}

/// Output nobody reads, for a command judged by its status alone.
#[derive(Debug, Clone, Copy, Default)]
pub struct Discard;

impl OutputSink for Discard {
    fn add(&mut self, _stream: Stream, _data: &[u8]) -> io::Result<()> {
        Ok(())
    }
}

/// How a command ended, as the agent reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentExit {
    /// It exited with this status.
    Code(i32),
    /// A signal killed it.
    Signal(i32),
    /// The agent killed it at its timeout.
    Timeout,
    /// It never ran; the agent's reason, made printable.
    Failed(String),
}

impl AgentExit {
    fn parse(payload: &[u8]) -> Result<Self> {
        let Some((head, message)) = payload.split_at_checked(5) else {
            bail!("agent sent a short exit frame");
        };
        let value = i32::from_be_bytes([head[1], head[2], head[3], head[4]]);
        Ok(match head[0] {
            EXIT_CODE => Self::Code(value),
            EXIT_SIGNAL => Self::Signal(value),
            EXIT_TIMEOUT => Self::Timeout,
            EXIT_FAILED => Self::Failed(printable_bytes(message)),
            other => bail!("agent sent an exit of unknown kind {other}"),
        })
    }

    /// The status a shell would give: the exit code, or 128+N for signal N.
    /// `None` when the command did not run to an exit.
    #[must_use]
    pub fn status(&self) -> Option<i32> {
        match self {
            Self::Code(code) => Some(*code),
            Self::Signal(signal) => Some(signal.saturating_add(128)),
            Self::Timeout | Self::Failed(_) => None,
        }
    }
}

/// Output kept to a head and a tail, both streams in arrival order, counting what falls between.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CappedOutput {
    head_cap: usize,
    tail_cap: usize,
    head: Vec<u8>,
    tail: Vec<u8>,
    dropped: usize,
}

impl CappedOutput {
    /// Keep the first `head_cap` and last `tail_cap` bytes.
    #[must_use]
    pub fn new(head_cap: usize, tail_cap: usize) -> Self {
        Self {
            head_cap,
            tail_cap,
            ..Self::default()
        }
    }

    /// Bytes received but not kept.
    #[must_use]
    pub fn dropped(&self) -> usize {
        self.dropped
    }

    /// What was kept, with a marker line where bytes were dropped.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        let mut out = self.head.clone();
        if self.dropped > 0 {
            out.extend_from_slice(
                format!("\n[pontoon: {} bytes of output truncated]\n", self.dropped).as_bytes(),
            );
        }
        out.extend_from_slice(&self.tail);
        out
    }
}

impl OutputSink for CappedOutput {
    fn add(&mut self, _stream: Stream, data: &[u8]) -> io::Result<()> {
        let room = self
            .head_cap
            .saturating_sub(self.head.len())
            .min(data.len());
        let (head, rest) = data.split_at(room);
        self.head.extend_from_slice(head);
        self.tail.extend_from_slice(rest);
        let excess = self.tail.len().saturating_sub(self.tail_cap);
        if excess > 0 {
            self.tail.drain(..excess);
            self.dropped += excess;
        }
        Ok(())
    }
}

/// Connect to a Unix socket, giving up after `timeout` when its listener's backlog is full.
fn connect_unix(path: &Path, timeout: Duration) -> io::Result<UnixStream> {
    let bytes = path.as_os_str().as_bytes();
    // SAFETY: sockaddr_un is plain data; all zeroes is a valid value.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.len() >= addr.sun_path.len() || bytes.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a usable socket path",
        ));
    }
    addr.sun_family = libc::sa_family_t::try_from(libc::AF_UNIX)
        .map_err(|_| io::Error::from(io::ErrorKind::Unsupported))?;
    for (dst, src) in addr.sun_path.iter_mut().zip(bytes) {
        *dst = libc::c_char::from_ne_bytes([*src]);
    }
    // SAFETY: socket has no memory preconditions.
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd is a new descriptor this function owns.
    let stream = UnixStream::from(unsafe { OwnedFd::from_raw_fd(fd) });
    // SO_SNDTIMEO also bounds a Unix connect waiting for room in the backlog.
    stream.set_write_timeout(Some(timeout))?;
    let len = std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1;
    let len =
        libc::socklen_t::try_from(len).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    loop {
        // SAFETY: addr is a valid sockaddr_un and len does not exceed its size.
        let rc = unsafe { libc::connect(stream.as_raw_fd(), (&raw const addr).cast(), len) };
        if rc == 0 {
            return Ok(stream);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// Why a read returned nothing.
enum RecvError {
    Deadline,
    Closed,
    Io(io::Error),
}

impl RecvError {
    fn describe(self) -> String {
        match self {
            Self::Deadline => "deadline passed".to_owned(),
            Self::Closed => "agent closed the connection".to_owned(),
            Self::Io(error) => error.to_string(),
        }
    }
}

/// One exec on one connection to a VM's agent port.
#[derive(Debug)]
pub struct AgentConnection {
    stream: UnixStream,
    buf: Vec<u8>,
    chunk: Vec<u8>,
}

impl AgentConnection {
    /// Connect to the agent port at `path`.
    ///
    /// # Errors
    /// Nothing listens there, or the connect does not complete within `timeout`.
    pub fn connect(path: &Path, timeout: Duration) -> Result<Self> {
        let stream = connect_unix(path, timeout)
            .with_context(|| format!("cannot connect to {}", path.display()))?;
        Ok(Self {
            stream,
            buf: Vec::new(),
            chunk: vec![0; RECV_BYTES],
        })
    }

    /// Read what has arrived into `self.chunk`, waiting no later than `deadline`.
    fn recv(&mut self, deadline: Instant) -> Result<usize, RecvError> {
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(RecvError::Deadline);
            }
            self.stream
                .set_read_timeout(Some(remaining))
                .map_err(RecvError::Io)?;
            match self.stream.read(&mut self.chunk) {
                Ok(0) => return Err(RecvError::Closed),
                Ok(read) => return Ok(read),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) => {}
                Err(error) => return Err(RecvError::Io(error)),
            }
        }
    }

    /// Greet the agent and wait for its echo of a fresh nonce, skipping anything queued before it.
    ///
    /// # Errors
    /// No agent answers within `timeout`; nothing has been sent that could run a command.
    pub fn hello(&mut self, timeout: Duration) -> Result<()> {
        let mut nonce = [0_u8; NONCE_BYTES];
        random::fill(&mut nonce).context("cannot make a greeting nonce")?;
        let mut greeting = Vec::new();
        push_frame(&mut greeting, HELLO, &nonce);
        let mut expected = Vec::new();
        push_frame(&mut expected, HELLO, &[VERSION, &nonce].concat());
        let deadline = Instant::now() + timeout;
        self.stream
            .write_all(&greeting)
            .context("cannot greet the agent")?;
        let mut scanned = 0;
        let mut window: Vec<u8> = Vec::new();
        loop {
            let read = self.recv(deadline).map_err(|error| match error {
                RecvError::Deadline => {
                    anyhow!("agent did not answer within {}s", timeout.as_secs_f64())
                }
                other => anyhow!("agent did not answer: {}", other.describe()),
            })?;
            scanned += read;
            window.extend_from_slice(&self.chunk[..read]);
            if let Some(at) = window
                .windows(expected.len())
                .position(|candidate| candidate == expected)
            {
                self.buf = window.split_off(at + expected.len());
                return Ok(());
            }
            if scanned > HELLO_SCAN_MAX {
                bail!("no agent greeting in the first {scanned} bytes the port sent");
            }
            let keep = expected.len() - 1;
            if window.len() > keep {
                window.drain(..window.len() - keep);
            }
        }
    }

    /// Send `request` and stream its output into `out` until its EXIT frame or `deadline`.
    ///
    /// # Errors
    /// The request is too large, the connection fails, the agent breaks the
    /// protocol, `out` refuses output, or no EXIT arrives by `deadline`.
    pub fn run(
        &mut self,
        request: &ExecRequest,
        out: &mut dyn OutputSink,
        deadline: Instant,
    ) -> Result<AgentExit> {
        let allowed = deadline.saturating_duration_since(Instant::now());
        let payload = request.encode();
        if payload.len() > MAX_REQUEST {
            bail!(
                "command too long for the agent ({} bytes, max {MAX_REQUEST})",
                payload.len()
            );
        }
        let mut frame = Vec::with_capacity(payload.len() + 5);
        push_frame(&mut frame, crate::agent_proto::EXEC, &payload);
        self.stream
            .write_all(&frame)
            .context("cannot send the command to the agent")?;
        loop {
            match take_frame_of(&mut self.buf, REPLY_KINDS, MAX_REPLY) {
                Some(Ok((EXIT, payload))) => return AgentExit::parse(&payload),
                Some(Ok((kind, payload))) => {
                    let stream = if kind == STDERR {
                        Stream::Stderr
                    } else {
                        debug_assert_eq!(kind, STDOUT);
                        Stream::Stdout
                    };
                    out.add(stream, &payload).context("cannot write output")?;
                }
                Some(Err(bad)) => bail!(
                    "agent sent a malformed frame (kind {}, {} bytes)",
                    bad.kind,
                    bad.len
                ),
                None => match self.recv(deadline) {
                    Ok(read) => self.buf.extend_from_slice(&self.chunk[..read]),
                    Err(RecvError::Deadline) => {
                        bail!("agent did not report within {}s", allowed.as_secs())
                    }
                    Err(other) => bail!("{}", other.describe()),
                },
            }
        }
    }
}
