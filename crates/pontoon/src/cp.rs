//! `pontoon cp`: copy one file between the host and a VM through the VM's 9p share.
//!
//! The file is staged in the share under a fresh `.pontoon-cp-<16 hex>` name,
//! which the guest side copies to or from with `cp` run by its exec agent.
//! The staged entry is removed afterwards whatever happened.

use std::ffi::{OsStr, OsString};
use std::io::{self, Write as _};
use std::os::fd::AsRawFd as _;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};

use crate::agent_client::CappedOutput;
use crate::environ::Environ;
use crate::guest::{
    Command, EXEC_OUTPUT_HEAD_BYTES, EXEC_OUTPUT_TAIL_BYTES, EXEC_TIMEOUT_S, Guest, Timeouts,
};
use crate::paths::{resolve, sudo_ids};
use crate::project::Project;
use crate::shell::quote;
use crate::term::printable;
use crate::yaml::py_repr_str;
use crate::{random, share};

const USAGE: &str = "\
usage: pontoon cp SRC DEST

Copy a file between the host and a VM. Exactly one of SRC and DEST is VM:PATH;
a DEST that is a directory receives the file under its own name.
";

/// Where the guest sees its share.
const GUEST_SHARE: &[u8] = b"/mnt/share/";

/// One copy, by direction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transfer {
    /// A host file into the guest.
    Into {
        /// The host file.
        src: PathBuf,
        /// The guest path or directory.
        dest: Vec<u8>,
    },
    /// A guest file out to the host.
    OutOf {
        /// The guest file.
        src: Vec<u8>,
        /// The host path or directory.
        dest: PathBuf,
    },
}

/// Split `VM:PATH` into the VM and the path; a word with no VM before a colon is a host path.
///
/// # Errors
/// The part before the colon names no VM of the project.
pub fn endpoint<'a>(project: &Project, arg: &'a OsStr) -> Result<(Option<&'a str>, &'a [u8])> {
    let bytes = arg.as_bytes();
    let Some(colon) = bytes.iter().position(|&byte| byte == b':') else {
        return Ok((None, bytes));
    };
    let (vm, path) = (&bytes[..colon], &bytes[colon + 1..]);
    if vm.is_empty() || vm.contains(&b'/') {
        return Ok((None, bytes));
    }
    match std::str::from_utf8(vm) {
        Ok(vm) if project.compose.service_index(vm).is_some() => Ok((Some(vm), path)),
        _ => bail!("unknown VM {}", py_repr_str(&String::from_utf8_lossy(vm))),
    }
}

/// The last component of `path`, ignoring trailing slashes.
fn basename(path: &[u8]) -> &[u8] {
    let end = path
        .iter()
        .rposition(|&byte| byte != b'/')
        .map_or(0, |at| at + 1);
    let trimmed = &path[..end];
    trimmed
        .iter()
        .rposition(|&byte| byte == b'/')
        .map_or(trimmed, |at| &trimmed[at + 1..])
}

/// Run `transfer` through `guest`'s share; `owner` owns what the host stages there.
///
/// # Errors
/// The source is unreadable, the guest's `cp` fails or cannot run, the guest
/// leaves something other than a regular file, or the destination cannot be written.
pub fn copy(
    guest: &Guest,
    transfer: &Transfer,
    owner: Option<(u32, u32)>,
    timeouts: &Timeouts,
) -> Result<()> {
    let name = format!(
        ".pontoon-cp-{}",
        random::hex::<8>().context("cannot name the staged file")?
    );
    let staged = guest.share_dir().join(&name);
    let result = copy_staged(guest, transfer, owner, timeouts, name.as_bytes(), &staged);
    let cleaned =
        share::remove_entry(&staged).with_context(|| format!("cannot remove {}", staged.display()));
    result.and(cleaned)
}

fn copy_staged(
    guest: &Guest,
    transfer: &Transfer,
    owner: Option<(u32, u32)>,
    timeouts: &Timeouts,
    name: &[u8],
    staged: &Path,
) -> Result<()> {
    let in_guest = [GUEST_SHARE, name].concat();
    let line = match transfer {
        Transfer::Into { src, dest } => {
            let mode = share::copy_into(src, staged, owner)?;
            let file_name = basename(src.as_os_str().as_bytes());
            [
                b"d=".as_slice(),
                &quote(dest),
                b"; if [ -d \"$d\" ]; then d=\"$d\"/",
                &quote(file_name),
                b"; fi; cp ",
                &in_guest,
                b" \"$d\" && chmod ",
                format!("{mode:o}").as_bytes(),
                b" \"$d\"",
            ]
            .concat()
        }
        Transfer::OutOf { src, .. } => [b"cp ".as_slice(), &quote(src), b" ", &in_guest].concat(),
    };
    let command = Command {
        line: &line,
        user: b"root",
        timeout: Duration::from_secs(u64::from(EXEC_TIMEOUT_S)),
    };
    let mut output = CappedOutput::new(EXEC_OUTPUT_HEAD_BYTES, EXEC_OUTPUT_TAIL_BYTES);
    let status = guest.exec(&command, &mut output, timeouts)?;
    if status != 0 {
        let shown = printable(output.bytes().trim_ascii());
        bail!(
            "cp in {} exited {status}: {}",
            guest.name,
            String::from_utf8_lossy(&shown)
        );
    }
    if let Transfer::OutOf { src, dest } = transfer {
        let dest = if dest.is_dir() {
            dest.join(OsStr::from_bytes(basename(src)))
        } else {
            dest.clone()
        };
        share::copy_from(staged, &dest)?;
    }
    Ok(())
}

fn run(project: &Project, src: &OsStr, dest: &OsStr) -> Result<()> {
    let (src_vm, src_path) = endpoint(project, src)?;
    let (dest_vm, dest_path) = endpoint(project, dest)?;
    let (vm, transfer) = match (src_vm, dest_vm) {
        (None, Some(vm)) => (
            vm,
            Transfer::Into {
                src: resolve(Path::new(OsStr::from_bytes(src_path))),
                dest: dest_path.to_vec(),
            },
        ),
        (Some(vm), None) => (
            vm,
            Transfer::OutOf {
                src: src_path.to_vec(),
                dest: PathBuf::from(OsStr::from_bytes(dest_path)),
            },
        ),
        _ => bail!("exactly one of SRC and DEST must be VM:PATH"),
    };
    let guest = Guest::of(project, vm)?;
    if !qemu_running(project, &guest) {
        bail!("{vm} is not running");
    }
    copy(
        &guest,
        &transfer,
        sudo_ids(&Environ::from_process()),
        &Timeouts::default(),
    )
}

// INVARIANT: lock types and whence values are small constants that fit flock's c_short fields.
#[allow(clippy::cast_possible_truncation)]
const fn short(value: libc::c_int) -> libc::c_short {
    value as libc::c_short
}

/// Pid of the process holding a POSIX write lock on `path`, as QEMU holds its pidfile's.
fn lock_holder(path: &Path) -> Option<i32> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    // SAFETY: flock is plain data; all zeroes is a valid value.
    let mut query: libc::flock = unsafe { std::mem::zeroed() };
    query.l_type = short(libc::F_WRLCK);
    query.l_whence = short(libc::SEEK_SET);
    // SAFETY: F_GETLK reads and writes the flock passed to it.
    let rc = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETLK, &raw mut query) };
    (rc == 0 && query.l_type != short(libc::F_UNLCK) && query.l_pid > 0).then_some(query.l_pid)
}

/// Whether the VM's QEMU runs: its pidfile is locked by a process whose `-name` is this project's VM.
fn qemu_running(project: &Project, guest: &Guest) -> bool {
    let Some(pid) = lock_holder(&guest.dir.join("pid")) else {
        return false;
    };
    let Ok(cmdline) = std::fs::read(format!("/proc/{pid}/cmdline")) else {
        return false;
    };
    let argv: Vec<&[u8]> = cmdline.split(|&byte| byte == 0).collect();
    let Some(value) = argv
        .iter()
        .position(|arg| *arg == b"-name")
        .and_then(|at| argv.get(at + 1))
    else {
        return false;
    };
    let name = value
        .split(|&byte| byte == b',')
        .find_map(|opt| opt.strip_prefix(b"guest="))
        .unwrap_or_else(|| value.split(|&byte| byte == b',').next().unwrap_or_default());
    name == format!("pontoon.{}.{}", project.name, guest.name).as_bytes()
}

/// Run `pontoon cp` with the words after `cp`, loading the project with `load`.
#[must_use]
pub fn main(rest: &[OsString], load: impl FnOnce() -> Result<Project>) -> ExitCode {
    let (src, dest) = match rest {
        [flag] if flag == "-h" || flag == "--help" => {
            let mut stdout = io::stdout().lock();
            return match stdout.write_all(USAGE.as_bytes()) {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => ExitCode::FAILURE,
            };
        }
        [src, dest] if !src.as_bytes().starts_with(b"-") && !dest.as_bytes().starts_with(b"-") => {
            (src, dest)
        }
        _ => {
            eprint!("{USAGE}");
            eprintln!("error: expected SRC and DEST");
            return ExitCode::from(crate::cli::USAGE_ERROR);
        }
    };
    match load().and_then(|project| run(&project, src, dest)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            for line in format!("{error:#}").lines() {
                eprintln!("error: {line}");
            }
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basename_ignores_trailing_slashes() {
        assert_eq!(basename(b"/etc/hosts"), b"hosts");
        assert_eq!(basename(b"/var/log/"), b"log");
        assert_eq!(basename(b"file"), b"file");
        assert_eq!(basename(b"/"), b"");
    }
}
