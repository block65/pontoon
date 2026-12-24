//! Per-NIC captures: `pontoon __capture`, one process per VM with captures,
//! started by the VM's launch and gone when its QEMU is.
//!
//! QEMU's own `filter-dump` stamps each frame with its virtual clock, which
//! under KVM is the host's `CLOCK_MONOTONIC`: it stands still while the host
//! sleeps or the VM is paused, so the stamps fall behind the wall clock by
//! every suspend and a pcap can no longer be read against logs or another
//! VM's capture. So each captured NIC has a `filter-dump` whose file is a
//! named pipe the launch makes and holds the reading end of for this process,
//! which replaces the stamp of each record with the host's wall-clock time as
//! it arrives and hands it to a thread that writes the pcap. `filter-dump`
//! writes the pipe with a blocking `writev` from QEMU's main loop, so a reader
//! that falls behind stops the VM's network, and its other devices, until it
//! catches up. A disk can hold a write up for seconds, so the reader never
//! waits for one: records queue in memory up to [`QUEUE_MAX`], and past that
//! they are left out of the pcap and counted in the VM's log.
//!
//! Not `filter-mirror` down a socket chardev: every chardev QEMU opens is
//! non-blocking, and when a write gets `EAGAIN` the mirror's coroutine sleeps
//! holding the chardev's `chr_write_lock` while the main thread polls the main
//! `AioContext` for it. A frame the guest sends in that window (the virtio-net
//! TX bottom half runs in that context) mirrors from a second coroutine, which
//! blocks the main thread on the same mutex, and the sleeping coroutine's timer
//! can then never fire (QEMU 11.1, `net/filter-mirror.c`, `chardev/char.c`;
//! upstream 2158fa1be7 and 6113829680). Evidence and backtraces are in
//! `docs/design/qemu-filter-mirror-deadlock.md`.

use std::ffi::{CString, OsString};
use std::fs::{File, OpenOptions};
use std::io::{self, Read as _, Write};
use std::os::fd::{AsRawFd, FromRawFd as _, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, ExitCode};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result, anyhow, bail};

use crate::paths::give_to_owner;
use crate::project::Project;
use crate::spawn::{RunAs, SELF_EXE, spawn};

/// The hidden command a capture runs as: `pontoon __capture FD PCAP SNAPLEN...`,
/// one triple per captured interface.
pub const COMMAND: &str = "__capture";

/// Most of a frame kept when the attachment gives no snaplen: `filter-dump`'s default.
pub const DEFAULT_SNAPLEN: u32 = 65536;

/// How long QEMU has to open every capture pipe. It opens them, and writes
/// each one's pcap header, while its arguments are set up, before the guest
/// runs; one that never does did not start.
const OPEN_TIMEOUT: Duration = Duration::from_mins(1);

/// What the pipe holds before QEMU's writes block: the most an unprivileged
/// process may ask for (`fs.pipe-max-size`).
const PIPE_SIZE: libc::c_int = 1 << 20;

/// Most bytes of records that wait for one pcap's disk: about 9 s of a
/// 200 Mbit/s stream of 1300-byte datagrams at a `snaplen` of 128, in and out.
/// The writer holds at most as much again while it writes it.
const QUEUE_MAX: usize = 64 << 20;
/// What an idle queue keeps allocated.
const QUEUE_KEPT: usize = 1 << 20;

/// A dumped frame longer than this is not a frame: the stream is out of step.
const FRAME_MAX: usize = 1 << 20;
/// What one read from QEMU takes at most.
const READ_MAX: usize = 65536;

/// Classic pcap: microsecond stamps, written little-endian as the e2e readers expect.
const PCAP_MAGIC: u32 = 0xa1b2_c3d4;
const LINKTYPE_ETHERNET: u32 = 1;
/// The global header `filter-dump` writes once, and the header of each of its records.
const DUMP_HEADER: usize = 24;
const RECORD_HEADER: usize = 16;

/// The name of the pipe QEMU dumps interface `iface`'s frames to, in the VM's runtime directory.
#[must_use]
pub fn pipe_name(iface: usize) -> String {
    format!("cap{iface}.pipe")
}

/// The name of the pcap of `net`'s frames, in the VM's state directory.
#[must_use]
pub fn pcap_name(net: &str) -> String {
    format!("{net}.pcap")
}

/// One captured interface: the pipe's reading end, the pcap, and the snaplen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// The descriptor of the pipe's reading end, as the launch passed it.
    pub fd: RawFd,
    /// The pcap to write.
    pub pcap: PathBuf,
    /// Most of each frame kept: what QEMU's `filter-dump` was told as `maxlen`.
    pub snaplen: u32,
}

/// What a capture is started with.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Options {
    /// The interfaces captured.
    pub targets: Vec<Target>,
}

impl Options {
    /// The arguments after the program: what [`Options::parse`] reads back.
    #[must_use]
    pub fn args(&self) -> Vec<String> {
        let mut args = vec![COMMAND.to_owned()];
        for target in &self.targets {
            args.push(target.fd.to_string());
            args.push(target.pcap.display().to_string());
            args.push(target.snaplen.to_string());
        }
        args
    }

    /// The options in `args`, those after [`COMMAND`].
    ///
    /// # Errors
    /// Arguments that are not as [`Options::args`] writes them.
    pub fn parse(args: &[OsString]) -> Result<Self> {
        let usage = || anyhow!("{COMMAND}: usage: FD PCAP SNAPLEN...");
        if args.is_empty() || !args.len().is_multiple_of(3) {
            return Err(usage());
        }
        let targets = args
            .chunks(3)
            .map(|triple| {
                let fd = triple[0].to_str().and_then(|fd| fd.parse().ok());
                let snaplen = triple[2].to_str().and_then(|len| len.parse().ok());
                let (Some(fd), Some(snaplen)) = (fd, snaplen) else {
                    return Err(usage());
                };
                if snaplen == 0 {
                    return Err(usage());
                }
                Ok(Target {
                    fd,
                    pcap: PathBuf::from(&triple[1]),
                    snaplen,
                })
            })
            .collect::<Result<_>>()?;
        Ok(Self { targets })
    }
}

/// Make the capture pipes of `vm`'s captured interfaces and start the
/// process that reads them into pcaps, its output in `log`; `None` when the
/// VM captures nothing. QEMU opens the pipes for writing as it starts, which
/// waits for a reader, so this runs first; pontoon's own ends close here, and
/// the process ends when QEMU closes its ends.
///
/// # Errors
/// No runtime or state directory, a pipe that cannot be made, or a process
/// that cannot be started.
pub fn start(
    project: &Project,
    vm: &str,
    log: &File,
    run_as: &RunAs,
    owner: Option<(u32, u32)>,
) -> Result<Option<Child>> {
    let svc = project
        .compose
        .services
        .get(vm)
        .and_then(crate::yaml::Node::as_map)
        .ok_or_else(|| anyhow!("unknown VM {}", crate::yaml::repr_str(vm)))?;
    let captured: Vec<(usize, &str, u32)> = crate::qemu::captures(svc).collect();
    if captured.is_empty() {
        return Ok(None);
    }
    let dir = project.vm_dir(vm)?;
    let state = project.vm_state_dir(vm)?;
    let mut readers = Vec::new();
    let mut targets = Vec::new();
    for (iface, net, snaplen) in captured {
        let path = dir.join(pipe_name(iface));
        let reader = make_pipe(&path)?;
        give_to_owner(&path, owner)?;
        targets.push(Target {
            fd: reader.as_raw_fd(),
            pcap: state.join(pcap_name(net)),
            snaplen,
        });
        readers.push(reader);
    }
    let mut argv = vec![SELF_EXE.to_owned()];
    argv.extend(Options { targets }.args());
    let pass = readers.iter().map(AsRawFd::as_raw_fd).collect();
    let child = spawn(&argv, log, pass, run_as)?;
    drop(readers);
    Ok(Some(child))
}

/// Make a named pipe at `path`, replacing whatever is there, that QEMU alone
/// may open, and open its reading end: without a writer yet, so without
/// blocking.
fn make_pipe(path: &Path) -> Result<OwnedFd> {
    use std::os::unix::fs::PermissionsExt as _;
    if std::fs::symlink_metadata(path).is_ok() {
        std::fs::remove_file(path).with_context(|| format!("cannot remove {}", path.display()))?;
    }
    let name = CString::new(path.as_os_str().as_bytes())
        .with_context(|| format!("cannot name {}", path.display()))?;
    // SAFETY: name is a NUL-terminated string that outlives the call.
    if unsafe { libc::mkfifo(name.as_ptr(), 0o600) } < 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("cannot make {}", path.display()));
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).with_context(|| {
        format!(
            "cannot make {} private: {}",
            path.display(),
            io::Error::last_os_error()
        )
    })?;
    let reader = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)
        .with_context(|| format!("cannot open {}", path.display()))?;
    Ok(OwnedFd::from(reader))
}

/// `pontoon __capture`: write each interface's frames until its QEMU closes its pipe.
pub fn main(args: &[OsString]) -> ExitCode {
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("capture: {error:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[OsString]) -> Result<()> {
    let options = Options::parse(args)?;
    // An installed pontoon may carry CAP_NET_ADMIN in its file; a capture needs none.
    crate::switch::drop_capabilities();
    let mut streams = Vec::new();
    for target in options.targets {
        // SAFETY: the launch passed this descriptor, numbered in argv, and
        // nothing else in this process owns it.
        let pipe = unsafe { File::from_raw_fd(target.fd) };
        let kind = pipe
            .metadata()
            .with_context(|| format!("descriptor {} is not open", target.fd))?
            .file_type();
        if !std::os::unix::fs::FileTypeExt::is_fifo(&kind) {
            bail!("descriptor {} is not a pipe", target.fd);
        }
        // Best effort: a smaller pipe only holds QEMU up sooner.
        // SAFETY: fcntl on a descriptor this process holds.
        unsafe { libc::fcntl(pipe.as_raw_fd(), libc::F_SETPIPE_SZ, PIPE_SIZE) };
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .custom_flags(libc::O_NOFOLLOW)
            .mode(0o644)
            .open(&target.pcap)
            .with_context(|| format!("cannot create {}", target.pcap.display()))?;
        let pcap = Pcap::new(file, target.pcap, target.snaplen)?;
        streams.push(Stream {
            pipe,
            buffer: vec![0; READ_MAX],
            pending: Vec::new(),
            opened: false,
            pcap,
        });
    }
    let deadline = Instant::now() + OPEN_TIMEOUT;
    while !streams.is_empty() {
        let mut fds: Vec<libc::pollfd> = streams
            .iter()
            .map(|stream| libc::pollfd {
                fd: stream.pipe.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            })
            .collect();
        // A pipe no writer has opened yet reports nothing, not even a hangup.
        let timeout = if streams.iter().all(|stream| stream.opened) {
            -1
        } else {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                bail!(
                    "QEMU did not open the capture pipes within {}s",
                    OPEN_TIMEOUT.as_secs()
                );
            }
            i32::try_from(remaining.as_millis()).unwrap_or(i32::MAX)
        };
        poll(&mut fds, timeout)?;
        let mut closed = Vec::new();
        for (index, fd) in fds.iter().enumerate() {
            if fd.revents == 0 {
                continue;
            }
            if !streams[index].pump()? {
                closed.push(index);
            }
        }
        for index in closed.into_iter().rev() {
            let stream = streams.swap_remove(index);
            stream.pcap.close();
        }
    }
    Ok(())
}

/// `poll(2)` on `fds`, through interruptions.
fn poll(fds: &mut [libc::pollfd], timeout_ms: i32) -> Result<()> {
    loop {
        let count = libc::nfds_t::try_from(fds.len()).context("too many pipes")?;
        // SAFETY: fds is a valid array of its length for the call's duration.
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), count, timeout_ms) };
        if rc >= 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            bail!("cannot poll the capture pipes: {error}");
        }
    }
}

/// One interface's pipe from QEMU and the pcap its frames go to.
struct Stream {
    pipe: File,
    /// What one read takes at most.
    buffer: Vec<u8>,
    /// Bytes read but not yet a whole record.
    pending: Vec<u8>,
    /// QEMU has opened the pipe and its pcap header has been read.
    opened: bool,
    pcap: Pcap,
}

impl Stream {
    /// Read what QEMU has written and write the frames in it. `false` once
    /// QEMU has closed the pipe.
    fn pump(&mut self) -> Result<bool> {
        let read = match self.pipe.read(&mut self.buffer) {
            Ok(0) => return Ok(false),
            Ok(read) => read,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) =>
            {
                return Ok(true);
            }
            Err(error) => bail!("cannot read {}'s frames: {error}", self.pcap.path.display()),
        };
        self.pending.extend_from_slice(&self.buffer[..read]);
        if !self.opened {
            if self.pending.len() < DUMP_HEADER {
                return Ok(true);
            }
            if u32_ne(&self.pending, 0) != PCAP_MAGIC {
                bail!(
                    "{}: QEMU's dump does not start with a pcap header",
                    self.pcap.path.display()
                );
            }
            self.pending.drain(..DUMP_HEADER);
            self.opened = true;
        }
        let now = SystemTime::now();
        let consumed = drain(&self.pending, self.pcap.snaplen, |frame, length| {
            self.pcap.record(now, frame, length);
        })?;
        self.pending.drain(..consumed);
        Ok(true)
    }
}

/// Give `frame` each whole record in `bytes`, as `filter-dump` writes them
/// after its pcap header: the frame as kept, cut to `snaplen`, and the
/// length it had on the wire. Returns how many bytes those records took.
///
/// # Errors
/// A record that cannot be a frame: the stream is out of step.
fn drain(bytes: &[u8], snaplen: u32, mut frame: impl FnMut(&[u8], u32)) -> Result<usize> {
    let mut at = 0;
    while bytes.len() - at >= RECORD_HEADER {
        let caplen = u32_ne(bytes, at + 8);
        let length = u32_ne(bytes, at + 12);
        if caplen > snaplen || caplen > length || length as usize > FRAME_MAX {
            bail!(
                "a dumped record of {length} bytes with {caplen} kept, over {snaplen}: the stream is out of step"
            );
        }
        let caplen = caplen as usize;
        if bytes.len() - at < RECORD_HEADER + caplen {
            break;
        }
        frame(
            &bytes[at + RECORD_HEADER..at + RECORD_HEADER + caplen],
            length,
        );
        at += RECORD_HEADER + caplen;
    }
    Ok(at)
}

/// A field of QEMU's dump, which it writes in its own byte order.
fn u32_ne(bytes: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

/// The records that wait for a pcap's disk.
#[derive(Default)]
struct Waiting {
    records: Vec<u8>,
    frames: u64,
    /// Frames left out since the writer last took the queue.
    dropped: u64,
    /// No more records come.
    closed: bool,
    /// The pcap cannot be written: what comes is discarded.
    failed: bool,
}

impl Waiting {
    /// Queue `record`, or count it as dropped when that would take the queue
    /// past `limit` bytes.
    fn push(&mut self, record: &[u8], limit: usize) {
        if self.failed {
            return;
        }
        if self.records.len() + record.len() > limit {
            self.dropped += 1;
            return;
        }
        self.records.extend_from_slice(record);
        self.frames += 1;
    }
}

/// What the thread reading QEMU's pipes shares with a pcap's writer.
#[derive(Default)]
struct Queue {
    waiting: Mutex<Waiting>,
    ready: Condvar,
}

impl Queue {
    fn lock(&self) -> MutexGuard<'_, Waiting> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Write what is queued to `out` until the queue is closed and empty.
    fn write_to(&self, mut out: impl Write, path: &Path) {
        let mut records = Vec::new();
        let (mut written, mut lost) = (0_u64, 0_u64);
        loop {
            let mut waiting = self.lock();
            while waiting.records.is_empty() && waiting.dropped == 0 && !waiting.closed {
                waiting = self
                    .ready
                    .wait(waiting)
                    .unwrap_or_else(PoisonError::into_inner);
            }
            std::mem::swap(&mut records, &mut waiting.records);
            let frames = std::mem::take(&mut waiting.frames);
            let dropped = std::mem::take(&mut waiting.dropped);
            let closed = waiting.closed;
            drop(waiting);

            if dropped > 0 {
                lost += dropped;
                eprintln!(
                    "capture: {} is missing {dropped} frames: the disk fell behind",
                    path.display()
                );
            }
            if let Err(error) = out.write_all(&records) {
                eprintln!(
                    "capture: cannot write {}: {error}; its remaining frames are dropped",
                    path.display()
                );
                let mut waiting = self.lock();
                waiting.failed = true;
                waiting.records = Vec::new();
                return;
            }
            written += frames;
            records.clear();
            records.shrink_to(QUEUE_KEPT);
            if closed {
                eprintln!(
                    "capture: {} closed with {written} frames, {lost} missing",
                    path.display()
                );
                return;
            }
        }
    }
}

/// A pcap being written, by a thread of its own.
struct Pcap {
    path: PathBuf,
    snaplen: u32,
    queue: Arc<Queue>,
    writer: JoinHandle<()>,
}

impl Pcap {
    fn new(mut out: impl Write + Send + 'static, path: PathBuf, snaplen: u32) -> Result<Self> {
        let mut header = Vec::with_capacity(DUMP_HEADER);
        header.extend(PCAP_MAGIC.to_le_bytes());
        header.extend(2_u16.to_le_bytes());
        header.extend(4_u16.to_le_bytes());
        header.extend(0_i32.to_le_bytes());
        header.extend(0_u32.to_le_bytes());
        header.extend(snaplen.to_le_bytes());
        header.extend(LINKTYPE_ETHERNET.to_le_bytes());
        out.write_all(&header)
            .with_context(|| format!("cannot write {}", path.display()))?;
        let queue = Arc::new(Queue::default());
        let writer = std::thread::Builder::new()
            .name("pcap".to_owned())
            .spawn({
                let queue = Arc::clone(&queue);
                let path = path.clone();
                move || queue.write_to(out, &path)
            })
            .with_context(|| format!("cannot start writing {}", path.display()))?;
        Ok(Self {
            path,
            snaplen,
            queue,
            writer,
        })
    }

    /// Queue `frame`, the kept part of a frame `length` bytes long, stamped `at`.
    fn record(&self, at: SystemTime, frame: &[u8], length: u32) {
        let record = pcap_record(at, frame, length, self.snaplen);
        self.queue.lock().push(&record, QUEUE_MAX);
        self.queue.ready.notify_one();
    }

    /// Write out what is queued and end the pcap.
    fn close(self) {
        self.queue.lock().closed = true;
        self.queue.ready.notify_one();
        if self.writer.join().is_err() {
            eprintln!("capture: the writer of {} panicked", self.path.display());
        }
    }
}

/// A pcap record of `frame`, the kept part of a frame `length` bytes long,
/// cut to `snaplen` and stamped `at`.
fn pcap_record(at: SystemTime, frame: &[u8], length: u32, snaplen: u32) -> Vec<u8> {
    let since_epoch = at.duration_since(UNIX_EPOCH).unwrap_or_default();
    let caplen = u32::try_from(frame.len()).unwrap_or(u32::MAX).min(snaplen);
    let mut record = Vec::with_capacity(RECORD_HEADER + caplen as usize);
    record.extend(
        u32::try_from(since_epoch.as_secs())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    record.extend(since_epoch.subsec_micros().to_le_bytes());
    record.extend(caplen.to_le_bytes());
    record.extend(length.to_le_bytes());
    record.extend(&frame[..caplen as usize]);
    record
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A record as filter-dump writes it: its stamp, the kept bytes, the frame's length.
    fn dumped(kept: &[u8], length: u32) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend(1_i32.to_ne_bytes());
        out.extend(2_i32.to_ne_bytes());
        out.extend(u32::try_from(kept.len()).expect("fits").to_ne_bytes());
        out.extend(length.to_ne_bytes());
        out.extend(kept);
        out
    }

    #[test]
    fn options_round_trip_through_their_arguments() {
        let options = Options {
            targets: vec![
                Target {
                    fd: 5,
                    pcap: PathBuf::from("/state/vm/lan.pcap"),
                    snaplen: DEFAULT_SNAPLEN,
                },
                Target {
                    fd: 7,
                    pcap: PathBuf::from("/state/vm/wan.pcap"),
                    snaplen: 96,
                },
            ],
        };
        let args: Vec<OsString> = options.args()[1..].iter().map(OsString::from).collect();
        assert_eq!(Options::parse(&args).unwrap(), options);
        for bad in [
            vec![],
            vec!["5", "x.pcap"],
            vec!["five", "x.pcap", "96"],
            vec!["5", "x.pcap", "0"],
        ] {
            let args: Vec<OsString> = bad.into_iter().map(OsString::from).collect();
            assert!(Options::parse(&args).is_err(), "{args:?}");
        }
    }

    #[test]
    fn records_are_drained_whole_with_their_wire_length() {
        let mut stream = dumped(b"first", 5);
        stream.extend(dumped(&[0x5a; 8], 200));
        let split = stream.len() - 3;
        let mut frames = Vec::new();
        let consumed = drain(&stream[..split], 8, |frame, length| {
            frames.push((frame.to_vec(), length));
        })
        .unwrap();
        assert_eq!(frames, vec![(b"first".to_vec(), 5)]);
        assert_eq!(consumed, RECORD_HEADER + 5);
        let consumed = drain(&stream[consumed..], 8, |frame, length| {
            frames.push((frame.to_vec(), length));
        })
        .unwrap();
        assert_eq!(frames, vec![(b"first".to_vec(), 5), (vec![0x5a; 8], 200)]);
        assert_eq!(consumed, RECORD_HEADER + 8);
        // More kept than the snaplen, or than the frame, is not a record.
        assert!(drain(&dumped(&[0; 9], 9), 8, |_, _| {}).is_err());
        assert!(drain(&dumped(&[0; 4], 3), 8, |_, _| {}).is_err());
    }

    #[test]
    fn frames_are_written_stamped_and_cut_to_the_snaplen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("x.pcap");
        let pcap = Pcap::new(File::create(&path).unwrap(), path.clone(), 4).unwrap();
        let at = UNIX_EPOCH + Duration::new(1_700_000_000, 250_000_000);
        pcap.record(at, b"abcdef", 6);
        pcap.record(at, b"ab", 2);
        pcap.close();
        let out = std::fs::read(&path).unwrap();
        assert_eq!(&out[..4], &[0xd4, 0xc3, 0xb2, 0xa1]);
        assert_eq!(&out[16..20], &4_u32.to_le_bytes());
        assert_eq!(&out[20..24], &1_u32.to_le_bytes());
        let first = &out[24..];
        assert_eq!(&first[..4], &1_700_000_000_u32.to_le_bytes());
        assert_eq!(&first[4..8], &250_000_u32.to_le_bytes());
        assert_eq!(&first[8..12], &4_u32.to_le_bytes());
        assert_eq!(&first[12..16], &6_u32.to_le_bytes());
        assert_eq!(&first[16..20], b"abcd");
        let second = &first[20..];
        assert_eq!(&second[8..12], &2_u32.to_le_bytes());
        assert_eq!(&second[12..16], &2_u32.to_le_bytes());
        assert_eq!(&second[16..], b"ab");
    }

    #[test]
    fn a_full_queue_drops_whole_records_and_counts_them() {
        let mut waiting = Waiting::default();
        for record in [b"aaaa".as_slice(), b"bbbb", b"cccc", b"dd"] {
            waiting.push(record, 10);
        }
        assert_eq!(waiting.records, b"aaaabbbbdd");
        assert_eq!((waiting.frames, waiting.dropped), (3, 1));
    }

    #[test]
    fn a_pcap_that_cannot_be_written_discards_what_comes() {
        /// Takes the pcap's header and nothing after it.
        struct Full(bool);
        impl Write for Full {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                if std::mem::replace(&mut self.0, true) {
                    return Err(io::ErrorKind::StorageFull.into());
                }
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let pcap = Pcap::new(Full(false), PathBuf::from("x.pcap"), 64).unwrap();
        pcap.record(SystemTime::now(), b"one", 3);
        let deadline = Instant::now() + Duration::from_secs(5);
        while !pcap.queue.lock().failed {
            assert!(Instant::now() < deadline, "the failure was not recorded");
            std::thread::sleep(Duration::from_millis(5));
        }
        pcap.record(SystemTime::now(), b"two", 3);
        assert_eq!(pcap.queue.lock().records, b"");
        pcap.close();
    }
}
