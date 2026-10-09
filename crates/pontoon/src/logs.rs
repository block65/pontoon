//! `pontoon logs`: one VM's console log, or several followed and interleaved.
//!
//! Guest output reaches the host's terminal only through [`printable`].

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::unix::fs::MetadataExt as _;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Result, bail};

use crate::logfile::{Tail, read_log_tail, split_lines};
use crate::project::Project;
use crate::term::{Colour, printable, printable_bytes};

/// How often followed logs are polled for more output.
const POLL: Duration = Duration::from_millis(100);
/// Most of an unfinished line held before it is shown anyway.
const MAX_PENDING_LINE: usize = 64 * 1024;
/// Most read from a log at once.
const READ_CHUNK: usize = 16 * 1024;

/// Whether an error is the reader of our output going away.
#[must_use]
pub fn is_broken_pipe(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<io::Error>()
        .is_some_and(|error| error.kind() == io::ErrorKind::BrokenPipe)
}

/// Write one VM's last `lines` lines to `out`, or with several VMs (every VM when
/// none is named) follow their logs, interleaved and prefixed, until interrupted.
///
/// # Errors
/// An unknown VM, no state directory, no log at all to follow, or `out` failing.
pub fn logs(
    project: &Project,
    vms: &[String],
    lines: usize,
    out: &mut impl Write,
    status: &mut impl Write,
) -> Result<()> {
    let targets = project.resolve_vm_names(vms)?;
    if let [vm] = vms {
        let path = project.vm_log(vm)?;
        if !path.exists() {
            writeln!(status, "no log found for {vm} at {}", path.display())?;
            return Ok(());
        }
        out.write_all(printable(&read_log_tail(&path, lines)?).as_bytes())?;
        out.flush()?;
        return Ok(());
    }

    let mut followed = Vec::new();
    for vm in &targets {
        followed.push(Followed::new(vm, project.vm_log(vm)?));
    }
    let audit = project.audit_log()?;
    if vms.is_empty() && audit.exists() {
        followed.push(Followed::new("mcp", audit));
    }
    if !followed.iter().any(|log| log.path.exists()) {
        bail!("no logs found — are VMs running?");
    }
    let width = followed
        .iter()
        .map(|log| log.label.chars().count())
        .max()
        .unwrap_or(0);
    for log in &mut followed {
        let padded = format!("[{:<width$}]", log.label);
        log.prefix = if log.label == "mcp" {
            Colour::Warn.paint(&padded)
        } else {
            Colour::Hi.paint(&padded)
        };
    }
    loop {
        for log in &mut followed {
            log.poll(lines, out)?;
        }
        out.flush()?;
        std::thread::sleep(POLL);
    }
}

/// One log being followed.
struct Followed {
    label: String,
    path: PathBuf,
    prefix: String,
    file: Option<File>,
    /// Output after the last complete line.
    pending: Vec<u8>,
}

impl Followed {
    fn new(label: &str, path: PathBuf) -> Self {
        Self {
            label: label.to_owned(),
            path,
            prefix: String::new(),
            file: None,
            pending: Vec::new(),
        }
    }

    fn write_line(&self, line: &[u8], out: &mut impl Write) -> io::Result<()> {
        let line = line.strip_suffix(b"\n").unwrap_or(line);
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        writeln!(out, "{} {}", self.prefix, printable_bytes(line))
    }

    /// Show what was written since the last poll; on first sight of the file, its last `lines` lines first.
    fn poll(&mut self, lines: usize, out: &mut impl Write) -> Result<()> {
        if self.file.is_none() {
            let Ok(mut file) = File::open(&self.path) else {
                return Ok(());
            };
            let tail = Tail::read(&mut file, lines)?;
            for line in &tail.lines {
                if line.ends_with(b"\n") || line.ends_with(b"\r") {
                    self.write_line(line, out)?;
                } else {
                    self.pending.clone_from(line);
                }
            }
            self.file = Some(file);
        }
        let mut chunk = vec![0_u8; READ_CHUNK];
        loop {
            let Some(file) = self.file.as_mut() else {
                return Ok(());
            };
            let read = file.read(&mut chunk)?;
            if read == 0 {
                return self.reopen_if_replaced(out);
            }
            self.take_output(&chunk[..read], out)?;
        }
    }

    /// A relaunch moves the log aside and starts a new one: follow that.
    fn reopen_if_replaced(&mut self, out: &mut impl Write) -> Result<()> {
        let replaced = match (
            std::fs::metadata(&self.path),
            self.file.as_ref().map(File::metadata),
        ) {
            (Ok(now), Some(Ok(open))) => now.ino() != open.ino() || now.dev() != open.dev(),
            _ => false,
        };
        if replaced && let Ok(file) = File::open(&self.path) {
            self.flush_pending(out)?;
            self.file = Some(file);
        }
        Ok(())
    }

    fn take_output(&mut self, chunk: &[u8], out: &mut impl Write) -> Result<()> {
        self.pending.extend_from_slice(chunk);
        let pending = std::mem::take(&mut self.pending);
        let mut parts = split_lines(&pending);
        // A trailing CR may be the first half of a CRLF still to come.
        if let Some(last) = parts.last()
            && !last.ends_with(b"\n")
        {
            self.pending = parts.pop().unwrap_or_default().to_vec();
        }
        for line in parts {
            self.write_line(line, out)?;
        }
        if self.pending.len() > MAX_PENDING_LINE {
            self.flush_pending(out)?;
        }
        Ok(())
    }

    fn flush_pending(&mut self, out: &mut impl Write) -> io::Result<()> {
        if !self.pending.is_empty() {
            let line = std::mem::take(&mut self.pending);
            self.write_line(&line, out)?;
        }
        Ok(())
    }
}
