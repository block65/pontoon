//! `pontoon logs`: one VM's console log, or several followed and interleaved.
//!
//! Guest output reaches the host's terminal only through [`printable`].

use std::fs::File;
use std::io::{self, Read, Seek as _, Write};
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
                if self.rewind_if_emptied(out)? {
                    continue;
                }
                return self.reopen_if_replaced(out);
            }
            self.take_output(&chunk[..read], out)?;
        }
    }

    /// A log that cannot be moved aside is emptied where it is and written
    /// from its start: when the log is shorter than what was read of it,
    /// read it from its start again. Whether it was.
    fn rewind_if_emptied(&mut self, out: &mut impl Write) -> Result<bool> {
        let Some(file) = self.file.as_mut() else {
            return Ok(false);
        };
        if file.metadata()?.len() >= file.stream_position()? {
            return Ok(false);
        }
        file.rewind()?;
        self.flush_pending(out)?;
        Ok(true)
    }

    /// A relaunch moves the log aside and starts a new one: follow that, after
    /// what the old one gained before it was moved.
    fn reopen_if_replaced(&mut self, out: &mut impl Write) -> Result<()> {
        let replaced = match (
            std::fs::metadata(&self.path),
            self.file.as_ref().map(File::metadata),
        ) {
            (Ok(now), Some(Ok(open))) => now.ino() != open.ino() || now.dev() != open.dev(),
            _ => false,
        };
        if replaced && let Ok(replacement) = File::open(&self.path) {
            // Nothing writes the old log once its replacement exists, so this reads its last.
            let mut rest = Vec::new();
            if let Some(file) = self.file.as_mut() {
                file.read_to_end(&mut rest)?;
            }
            self.take_output(&rest, out)?;
            self.flush_pending(out)?;
            self.file = Some(replacement);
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

#[cfg(test)]
mod tests {
    use std::fs::{self, OpenOptions};

    use super::*;

    /// A log being followed, already read to its end, and what following it has shown.
    struct Following {
        _dir: tempfile::TempDir,
        log: Followed,
        shown: Vec<u8>,
    }

    impl Following {
        fn of(text: &str) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("console.log");
            fs::write(&path, text).unwrap();
            let mut following = Self {
                _dir: dir,
                log: Followed::new("vm", path),
                shown: Vec::new(),
            };
            following.poll();
            following
        }

        fn poll(&mut self) {
            self.log.poll(10, &mut self.shown).unwrap();
        }

        fn append(&self, text: &str) {
            let mut file = OpenOptions::new()
                .append(true)
                .open(&self.log.path)
                .unwrap();
            file.write_all(text.as_bytes()).unwrap();
        }

        fn shown(&self) -> String {
            String::from_utf8(self.shown.clone()).unwrap()
        }
    }

    #[test]
    fn following_shows_what_a_log_gained_just_before_it_was_replaced() {
        let mut following = Following::of("one\n");
        // Between the read that found the old log's end and the look for a
        // replacement, the old log gains a line and is moved aside.
        following.append("two\nthr");
        fs::rename(
            &following.log.path,
            following.log.path.with_extension("log.1"),
        )
        .unwrap();
        fs::write(&following.log.path, "four\n").unwrap();
        following
            .log
            .reopen_if_replaced(&mut following.shown)
            .unwrap();
        following.poll();
        assert_eq!(following.shown(), " one\n two\n thr\n four\n");
    }

    #[test]
    fn following_starts_again_when_the_log_is_emptied_in_place() {
        let mut following = Following::of("one\ntwo\nthree\n");
        fs::write(&following.log.path, "new\n").unwrap();
        following.poll();
        following.append("more\n");
        following.poll();
        assert_eq!(following.shown(), " one\n two\n three\n new\n more\n");
    }
}
