//! Reading a VM's logs in bounded memory.
//!
//! A VM's log holds its console output for as long as it has run, so nothing
//! here holds more than a fixed window of it, however much the guest printed.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write as _};
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

/// Most a log tail request reads.
pub const LOG_TAIL_MAX_BYTES: u64 = 64 * 1024;
/// Most a log scan holds at once.
pub const LOG_SCAN_CHUNK_BYTES: usize = 64 * 1024;

/// The last whole lines of a log, read from its final [`LOG_TAIL_MAX_BYTES`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tail {
    /// The lines, each with the line ending it was written with (the last may have none).
    pub lines: Vec<Vec<u8>>,
    /// Whether the window left out lines that would have been taken.
    pub truncated: bool,
    /// The file's size when read: where following it continues.
    pub end: u64,
}

impl Tail {
    /// Read the last `count` lines of an open log.
    ///
    /// # Errors
    /// The file cannot be read.
    pub fn read(file: &mut File, count: usize) -> io::Result<Self> {
        let end = file.seek(SeekFrom::End(0))?;
        if count == 0 {
            return Ok(Self {
                end,
                ..Self::default()
            });
        }
        // One byte before the window tells whether its first line is whole.
        let start = end.saturating_sub(LOG_TAIL_MAX_BYTES + 1);
        file.seek(SeekFrom::Start(start))?;
        let mut data = Vec::new();
        file.take(end - start).read_to_end(&mut data)?;
        let whole = if start == 0 {
            &data[..]
        } else {
            match data.iter().position(|&b| b == b'\n') {
                Some(cut) => &data[cut + 1..],
                None => data.get(1..).unwrap_or_default(),
            }
        };
        let mut lines = split_lines(whole);
        let kept = lines.len().saturating_sub(count);
        lines.drain(..kept);
        Ok(Self {
            truncated: start > 0 && lines.len() < count,
            lines: lines.into_iter().map(<[u8]>::to_vec).collect(),
            end,
        })
    }

    /// The lines as text, CR and CRLF line endings made LF, with a marker line first when the window cut them short.
    #[must_use]
    pub fn text(&self) -> String {
        let joined: Vec<u8> = self.lines.concat();
        let mut text = normalize_newlines(&String::from_utf8_lossy(&joined));
        if self.truncated {
            text.insert_str(
                0,
                &format!(
                    "[pontoon: earlier lines omitted, log tail limited to {LOG_TAIL_MAX_BYTES} bytes]\n"
                ),
            );
        }
        text
    }
}

/// How the first line of a console log begins when the console's earlier
/// output was moved aside to [`aside`] while the VM ran ([`crate::consolelog`]).
pub const CONTINUED: &[u8] = b"[pontoon: the console's earlier ";

/// Where a log's earlier output is kept: `path` with `.1` appended.
#[must_use]
pub fn aside(path: &Path) -> PathBuf {
    let mut aside = path.as_os_str().to_owned();
    aside.push(".1");
    PathBuf::from(aside)
}

/// Append `entry` to the log at `path`, which only its user can read, first
/// moving the log to its [`aside`], replacing what was there, once it holds
/// `max` bytes. So the two take at most twice `max` and an entry on disk.
///
/// Any number of processes may append to one log: each holds an exclusive
/// lock on the file while it writes or moves it, and one that waited on a
/// file moved meanwhile starts over on the new one. So no entry is written
/// to a log already moved aside, and no log is moved aside twice.
///
/// # Errors
/// The log cannot be opened, locked, moved or written.
pub fn append_rotating(path: &Path, entry: &[u8], max: u64) -> io::Result<()> {
    loop {
        let mut file = OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .open(path)?;
        // SAFETY: flock on a descriptor this function owns.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        let open = file.metadata()?;
        let current = std::fs::metadata(path)
            .is_ok_and(|named| named.ino() == open.ino() && named.dev() == open.dev());
        if !current {
            continue;
        }
        if open.len() < max {
            return file.write_all(entry);
        }
        std::fs::rename(path, aside(path))?;
    }
}

/// The last `count` lines of the log at `path`, as [`Tail::text`] gives them.
/// A log that starts with the [`CONTINUED`] line and holds fewer lines than
/// asked for is preceded by the rest from its [`aside`].
///
/// # Errors
/// The file cannot be opened or read.
pub fn read_log_tail(path: &Path, count: usize) -> io::Result<String> {
    let tail = Tail::read(&mut File::open(path)?, count)?;
    let short = count.saturating_sub(tail.lines.len());
    let continued = !tail.truncated
        && tail
            .lines
            .first()
            .is_some_and(|line| line.starts_with(CONTINUED));
    if short > 0
        && continued
        && let Ok(mut earlier) = File::open(aside(path))
    {
        return Ok(Tail::read(&mut earlier, short)?.text() + &tail.text());
    }
    Ok(tail.text())
}

/// `data` split after each LF, CR or CRLF, the endings kept.
#[must_use]
pub fn split_lines(data: &[u8]) -> Vec<&[u8]> {
    let mut lines = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i < data.len() {
        match data[i] {
            b'\n' => {
                lines.push(&data[start..=i]);
                start = i + 1;
            }
            b'\r' => {
                let end = if data.get(i + 1) == Some(&b'\n') {
                    i + 1
                } else {
                    i
                };
                lines.push(&data[start..=end]);
                i = end;
                start = end + 1;
            }
            _ => {}
        }
        i += 1;
    }
    if start < data.len() {
        lines.push(&data[start..]);
    }
    lines
}

fn normalize_newlines(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\r', "\n")
}

/// Read `reader` to its end in fixed chunks, looking for `token`.
///
/// `carry` is the tail of what an earlier call read, so a token split across
/// calls is still found; it is updated for the next call.
///
/// # Errors
/// The reader fails.
pub fn scan_log(reader: &mut impl Read, token: &[u8], carry: &mut Vec<u8>) -> io::Result<bool> {
    let keep = token.len().saturating_sub(1);
    let mut chunk = vec![0_u8; LOG_SCAN_CHUNK_BYTES];
    loop {
        let read = match reader.read(&mut chunk) {
            Ok(0) => return Ok(false),
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        carry.extend_from_slice(&chunk[..read]);
        if token.is_empty() || carry.windows(token.len()).any(|window| window == token) {
            carry.clear();
            return Ok(true);
        }
        let drop = carry.len().saturating_sub(keep);
        carry.drain(..drop);
    }
}

/// As [`scan_log`] for several tokens: the index in `tokens` of the first one
/// found in what `reader` has gained, if any. Tokens must not be empty.
///
/// # Errors
/// Reading fails.
pub fn scan_log_any(
    reader: &mut impl Read,
    tokens: &[&[u8]],
    carry: &mut Vec<u8>,
) -> io::Result<Option<usize>> {
    let keep = tokens
        .iter()
        .map(|token| token.len().saturating_sub(1))
        .max()
        .unwrap_or(0);
    let mut chunk = vec![0_u8; LOG_SCAN_CHUNK_BYTES];
    loop {
        let read = match reader.read(&mut chunk) {
            Ok(0) => return Ok(None),
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        carry.extend_from_slice(&chunk[..read]);
        if let Some(found) = tokens.iter().position(|token| {
            !token.is_empty() && carry.windows(token.len()).any(|window| window == *token)
        }) {
            carry.clear();
            return Ok(Some(found));
        }
        let drop = carry.len().saturating_sub(keep);
        carry.drain(..drop);
    }
}

/// Whether `token` appears anywhere in the log, holding one chunk at a time.
///
/// The whole log is scanned rather than its tail: a token printed early can be
/// followed by any amount of later output.
#[must_use]
pub fn log_contains(path: &Path, token: &[u8]) -> bool {
    File::open(path)
        .and_then(|mut file| scan_log(&mut file, token, &mut Vec::new()))
        .unwrap_or(false)
}
