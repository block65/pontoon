//! The console log: `pontoon __console-log`, one process per VM, started by
//! the VM's launch and gone when its QEMU is.
//!
//! QEMU's serial chardev writes everything the guest prints to its `logfile`
//! with no limit, so a guest that prints without end would fill the host's
//! disk. The logfile is instead the write end of a pipe, which the launch
//! passes QEMU as an `-add-fd` set, and this process holds the read end: it
//! writes what arrives to `console.log` and moves that to `console.log.1`
//! whenever it reaches [`MAX_BYTES`], so a VM's console takes at most twice
//! that on disk. QEMU alone holds the write end, so the pipe ends when QEMU
//! does, however it ends.
//!
//! QEMU writes the pipe with a blocking `write`, so a reader that falls behind
//! holds QEMU up until it catches up. A reader that is gone fails QEMU's
//! writes, which it drops (it ignores `SIGPIPE`), and the console itself goes
//! on working.

use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::{self, Read as _, Seek as _, Write as _};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd, RawFd};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Child, ExitCode};

use anyhow::{Context as _, Result, anyhow, bail};

use crate::logfile::{CONTINUED, aside, scan_log};
use crate::project::Project;
use crate::ps::BOOT_TOKEN;
use crate::runtime::CONSOLE_LOG;
use crate::spawn::{RunAs, SELF_EXE, spawn};

/// The hidden command the console log runs as: `pontoon __console-log FD LOG`.
pub const COMMAND: &str = "__console-log";

/// The most `console.log` grows to before it is moved to `console.log.1`.
pub const MAX_BYTES: u64 = 16 << 20;

/// What one read from QEMU takes at most.
const READ_MAX: usize = 65536;

/// What the console log is started with.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Options {
    /// The descriptor of the pipe's read end, as the launch passed it.
    pub fd: RawFd,
    /// The log to write.
    pub log: PathBuf,
}

impl Options {
    /// The arguments after the program: what [`Options::parse`] reads back.
    #[must_use]
    pub fn args(&self) -> Vec<String> {
        vec![
            COMMAND.to_owned(),
            self.fd.to_string(),
            self.log.display().to_string(),
        ]
    }

    /// The options in `args`, those after [`COMMAND`].
    ///
    /// # Errors
    /// Arguments that are not as [`Options::args`] writes them.
    pub fn parse(args: &[OsString]) -> Result<Self> {
        let usage = || anyhow!("{COMMAND}: usage: FD LOG");
        let [fd, log] = args else {
            return Err(usage());
        };
        let fd = fd
            .to_str()
            .and_then(|fd| fd.parse().ok())
            .ok_or_else(usage)?;
        Ok(Self {
            fd,
            log: PathBuf::from(log),
        })
    }
}

/// The console log pipe: its read end, for [`start`], and its write end, for
/// QEMU. Both are close-on-exec, so each reaches only the process it is passed to.
///
/// # Errors
/// The pipe cannot be made.
pub fn pipe() -> Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0; 2];
    // SAFETY: fds is a valid array of two descriptors for pipe2 to fill in.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error()).context("cannot make the console log pipe");
    }
    // SAFETY: pipe2 succeeded, so both are open descriptors this process alone owns.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

/// Start the process that reads `reader`, the read end of `vm`'s console log
/// pipe, into its console log, its output in `log`. pontoon's own copy of the
/// read end closes here.
///
/// # Errors
/// No state directory, or a process that cannot be started.
pub fn start(
    project: &Project,
    vm: &str,
    reader: OwnedFd,
    log: &File,
    run_as: &RunAs,
) -> Result<Child> {
    let options = Options {
        fd: reader.as_raw_fd(),
        log: project.vm_state_dir(vm)?.join(CONSOLE_LOG),
    };
    let mut argv = vec![SELF_EXE.to_owned()];
    argv.extend(options.args());
    let child = spawn(&argv, log, vec![reader.as_raw_fd()], run_as);
    drop(reader);
    child
}

/// `pontoon __console-log`: write the console to its log until QEMU closes the pipe.
pub fn main(args: &[OsString]) -> ExitCode {
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("console-log: {error:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[OsString]) -> Result<()> {
    let options = Options::parse(args)?;
    // An installed pontoon may carry CAP_NET_ADMIN in its file; the console log needs none.
    crate::switch::drop_capabilities();
    // SAFETY: the launch passed this descriptor, numbered in argv, and nothing
    // else in this process owns it.
    let mut pipe = unsafe { File::from_raw_fd(options.fd) };
    let kind = pipe
        .metadata()
        .with_context(|| format!("descriptor {} is not open", options.fd))?
        .file_type();
    if !std::os::unix::fs::FileTypeExt::is_fifo(&kind) {
        bail!("descriptor {} is not a pipe", options.fd);
    }
    // A log that cannot be made leaves the pipe drained all the same, so
    // QEMU's writes neither block nor fail.
    let mut log = Log::create(options.log)
        .inspect_err(|error| eprintln!("console-log: {error:#}; console output is dropped"))
        .ok();
    let mut buffer = vec![0; READ_MAX];
    loop {
        match pipe.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(read) => {
                if let Some(log) = &mut log {
                    log.write(&buffer[..read]);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => bail!("cannot read the console: {error}"),
        }
    }
}

/// The console log being written, moved aside each time it reaches [`MAX_BYTES`].
struct Log {
    path: PathBuf,
    file: File,
    written: u64,
    /// A write has failed and none has succeeded since: the failure has been reported.
    failing: bool,
    /// `path` no longer names `file`: a later launch of the VM moved it aside
    /// and started a log of its own. This log is then only written up to
    /// [`MAX_BYTES`], and never moved again.
    superseded: bool,
    /// The guest has printed the boot token, which each log started after it repeats.
    booted: bool,
    /// The end of what was looked through for the boot token, which may hold the start of it.
    carry: Vec<u8>,
}

impl Log {
    fn create(path: PathBuf) -> Result<Self> {
        let file = open(&path).with_context(|| format!("cannot create {}", path.display()))?;
        Ok(Self {
            path,
            file,
            written: 0,
            failing: false,
            superseded: false,
            booted: false,
            carry: Vec::new(),
        })
    }

    /// Write `bytes`, first moving the log aside when they would take it past
    /// [`MAX_BYTES`].
    fn write(&mut self, bytes: &[u8]) {
        if !self.booted {
            let mut unread = bytes;
            self.booted = scan_log(&mut unread, BOOT_TOKEN, &mut self.carry).unwrap_or(false);
        }
        if self.written > 0 && self.written + bytes.len() as u64 > MAX_BYTES {
            if !self.superseded && !self.names_file() {
                self.superseded = true;
            }
            if self.superseded {
                return;
            }
            self.rotate();
        }
        self.put(bytes);
    }

    /// Whether `path` still names the file being written.
    fn names_file(&self) -> bool {
        match (std::fs::symlink_metadata(&self.path), self.file.metadata()) {
            (Ok(named), Ok(open)) => named.ino() == open.ino() && named.dev() == open.dev(),
            _ => false,
        }
    }

    /// Write `bytes` to the log as it is. A failure is reported once and the
    /// bytes dropped; the next write tries again.
    fn put(&mut self, bytes: &[u8]) {
        match self.file.write_all(bytes) {
            Ok(()) => {
                if self.failing {
                    eprintln!("console-log: writing {} again", self.path.display());
                    self.failing = false;
                }
            }
            Err(error) => {
                if !self.failing {
                    eprintln!(
                        "console-log: cannot write {}: {error}; console output is dropped until a write succeeds",
                        self.path.display()
                    );
                    self.failing = true;
                }
            }
        }
        self.written += bytes.len() as u64;
    }

    /// Move the log to `*.1`, replacing what was there, and start a new one.
    /// When that cannot be done, empty the log instead, so it stays bounded.
    /// The new log's first line says so, and carries the boot token once the
    /// guest has printed it, for `ps` and `up`, which look for it in the log.
    fn rotate(&mut self) {
        let aside = aside(&self.path);
        let earlier = match self.move_aside(&aside) {
            Ok(()) => format!("are in {}", aside.display()),
            Err(error) => {
                eprintln!(
                    "console-log: cannot move {} aside: {error:#}; emptying it instead",
                    self.path.display()
                );
                if let Err(error) = self.file.set_len(0).and_then(|()| self.file.rewind()) {
                    eprintln!("console-log: cannot empty {}: {error}", self.path.display());
                }
                "were dropped".to_owned()
            }
        };
        self.written = 0;
        let mut header = format!(
            "{}{MAX_BYTES} bytes {earlier}",
            String::from_utf8_lossy(CONTINUED)
        );
        if self.booted {
            header.push_str("; it printed ");
            header.push_str(&String::from_utf8_lossy(BOOT_TOKEN));
        }
        header.push_str("]\r\n");
        self.put(header.as_bytes());
    }

    /// Rename the log to `aside` and open a new one at its path. A new log
    /// that cannot be opened puts the old one back, to be emptied in place.
    fn move_aside(&mut self, aside: &Path) -> Result<()> {
        std::fs::rename(&self.path, aside)?;
        match open(&self.path) {
            Ok(file) => {
                self.file = file;
                Ok(())
            }
            Err(error) => {
                std::fs::rename(aside, &self.path).with_context(|| {
                    format!("cannot open a new log ({error}), nor put the old one back")
                })?;
                Err(error).context("cannot open a new log")
            }
        }
    }
}

/// Open the log at `path` for writing, new and empty.
fn open(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_round_trip_through_their_arguments() {
        let options = Options {
            fd: 5,
            log: PathBuf::from("/state/vm/console.log"),
        };
        let args: Vec<OsString> = options.args()[1..].iter().map(OsString::from).collect();
        assert_eq!(Options::parse(&args).unwrap(), options);
        for bad in [vec![], vec!["5"], vec!["five", "l"], vec!["5", "l", "x"]] {
            let args: Vec<OsString> = bad.into_iter().map(OsString::from).collect();
            assert!(Options::parse(&args).is_err(), "{args:?}");
        }
    }

    #[test]
    fn the_log_moves_aside_before_it_would_pass_its_limit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("console.log");
        let aside = dir.path().join("console.log.1");
        let mut log = Log::create(path.clone()).unwrap();
        let chunk = vec![b'x'; usize::try_from(MAX_BYTES / 2).unwrap()];
        log.write(&chunk);
        log.write(&chunk);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), MAX_BYTES);
        assert!(!aside.exists());
        log.write(b"next\n");
        assert_eq!(std::fs::metadata(&aside).unwrap().len(), MAX_BYTES);
        let text = String::from_utf8(std::fs::read(&path).unwrap()).unwrap();
        let (header, rest) = text.split_once("\r\n").unwrap();
        assert!(
            header.starts_with("[pontoon: the console's earlier"),
            "{header}"
        );
        assert!(!header.contains("BOOT_COMPLETE"), "{header}");
        assert_eq!(rest, "next\n");
        // One write larger than the limit still lands whole, in a log of its own.
        let large = vec![b'y'; usize::try_from(MAX_BYTES + 1).unwrap()];
        log.write(&large);
        assert!(std::fs::read(&aside).unwrap().ends_with(b"next\n"));
        assert!(std::fs::metadata(&path).unwrap().len() > MAX_BYTES);
    }

    #[test]
    fn a_boot_token_split_across_writes_is_carried_into_later_logs() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("console.log");
        let mut log = Log::create(path.clone()).unwrap();
        log.write(b"init: BOOT_COMP");
        log.write(b"LETE_V2\r\n");
        assert!(crate::logfile::log_contains(&path, BOOT_TOKEN));
        let chunk = vec![b'x'; usize::try_from(MAX_BYTES).unwrap()];
        log.write(&chunk);
        log.write(&chunk);
        // The guest's own line is two logs back, gone; each header since says it was printed.
        assert!(!crate::logfile::log_contains(
            &dir.path().join("console.log.1"),
            b"init: BOOT"
        ));
        assert!(crate::logfile::log_contains(&path, BOOT_TOKEN));
    }

    #[test]
    fn a_log_that_cannot_move_aside_is_emptied_from_its_start() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("console.log");
        let mut log = Log::create(path.clone()).unwrap();
        // A directory where the log would move to makes the rename fail.
        std::fs::create_dir(dir.path().join("console.log.1")).unwrap();
        std::fs::write(dir.path().join("console.log.1").join("keep"), b"").unwrap();
        log.write(&vec![b'x'; usize::try_from(MAX_BYTES).unwrap()]);
        log.write(b"next\n");
        let text = String::from_utf8(std::fs::read(&path).unwrap()).unwrap();
        assert!(
            text.starts_with("[pontoon: the console's earlier"),
            "{text}"
        );
        assert!(text.contains("were dropped"), "{text}");
        assert!(text.ends_with("]\r\nnext\n"), "{text}");
    }

    #[test]
    fn a_log_a_later_launch_moved_aside_is_never_moved_again() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("console.log");
        let aside = dir.path().join("console.log.1");
        let mut log = Log::create(path.clone()).unwrap();
        log.write(&vec![b'x'; usize::try_from(MAX_BYTES).unwrap()]);
        // As a relaunch does: the old log aside, a new boot's log in its place.
        std::fs::rename(&path, &aside).unwrap();
        std::fs::write(&path, b"new boot\n").unwrap();
        log.write(b"old boot's last words\n");
        assert_eq!(std::fs::read(&path).unwrap(), b"new boot\n");
        assert_eq!(std::fs::metadata(&aside).unwrap().len(), MAX_BYTES);
    }
}
