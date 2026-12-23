//! VM state, read from the filesystem and /proc.
//!
//! Nothing is recorded about a VM beyond what its own directory holds:
//!
//! ```text
//! running      QEMU holds the lock on <vmdir>/pid and its /proc cmdline carries this VM's -name
//! exited       <vmdir> exists but nothing holds that lock
//! not created  no <vmdir>
//! ```
//!
//! The kernel drops the lock when QEMU dies however it dies, so a reused pid
//! or a pidfile left behind by SIGKILL can never pass for a running VM.

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use crate::paths::resolve;

/// The QEMU binary pontoon runs.
pub const QEMU: &str = "qemu-system-x86_64";

/// The `-name` a VM's QEMU runs with, which identifies it in /proc.
#[must_use]
pub fn qemu_name(project: &str, vm: &str) -> String {
    format!("pontoon.{project}.{vm}")
}

/// What a VM is doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmState {
    /// Its QEMU runs, with this pid.
    Running(i32),
    /// Its runtime directory exists but no QEMU of it runs.
    Exited,
    /// It has no runtime directory.
    NotCreated,
}

/// Pid of the process holding a POSIX write lock on `path`, or `None`.
///
/// QEMU takes its pidfile lock with `lockf(F_TLOCK)`, a POSIX record lock on
/// the whole file. `F_GETLK` asks the kernel who holds it without taking it,
/// so a QEMU starting at that moment never finds its pidfile locked by pontoon.
/// An open file description lock reports no pid (-1) and counts as no holder.
#[must_use]
pub fn lock_holder(path: &Path) -> Option<i32> {
    let path = CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: path is a valid NUL-terminated string; open has no other preconditions.
    let fd = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        return None;
    }
    // SAFETY: flock is plain data, for which all zeroes is a valid value.
    let mut query: libc::flock = unsafe { std::mem::zeroed() };
    // REASON: the F_* and SEEK_* constants are small and fit l_type's and l_whence's c_short.
    #[allow(clippy::cast_possible_truncation)]
    {
        query.l_type = libc::F_WRLCK as libc::c_short;
        query.l_whence = libc::SEEK_SET as libc::c_short;
    }
    // SAFETY: fd is open and query is a valid flock that F_GETLK fills in.
    let rc = unsafe { libc::fcntl(fd, libc::F_GETLK, &raw mut query) };
    // SAFETY: fd was opened above and is closed once.
    unsafe { libc::close(fd) };
    (rc == 0 && i32::from(query.l_type) != libc::F_UNLCK && query.l_pid > 0).then_some(query.l_pid)
}

/// A process's argv from /proc; empty when it has gone or cannot be read.
#[must_use]
pub fn proc_cmdline(pid: i32) -> Vec<String> {
    std::fs::read(format!("/proc/{pid}/cmdline")).map_or_default(|raw| {
        raw.split(|&b| b == 0)
            .filter(|arg| !arg.is_empty())
            .map(|arg| String::from_utf8_lossy(arg).into_owned())
            .collect()
    })
}

/// The guest name a QEMU argv was given with `-name`.
#[must_use]
pub fn qemu_name_of(argv: &[String]) -> Option<&str> {
    let at = argv
        .iter()
        .take(argv.len().saturating_sub(1))
        .position(|arg| arg == "-name")?;
    let value = argv[at + 1].as_str();
    Some(
        value
            .split(',')
            .find_map(|opt| opt.strip_prefix("guest="))
            .unwrap_or_else(|| value.split(',').next().unwrap_or_default()),
    )
}

/// The `-pidfile` a QEMU argv was given.
#[must_use]
pub fn qemu_pidfile_of(argv: &[String]) -> Option<&Path> {
    let at = argv
        .iter()
        .take(argv.len().saturating_sub(1))
        .position(|arg| arg == "-pidfile")?;
    Some(Path::new(&argv[at + 1]))
}

/// The pid of the QEMU running as `project`'s `vm`: the holder of the lock on
/// `pidfile`, confirmed by its `-name` in /proc.
#[must_use]
pub fn named_holder(pidfile: &Path, project: &str, vm: &str) -> Option<i32> {
    let pid = lock_holder(pidfile)?;
    (qemu_name_of(&proc_cmdline(pid)) == Some(qemu_name(project, vm).as_str())).then_some(pid)
}

/// The owner of a process, from /proc.
#[must_use]
pub fn proc_uid(pid: i32) -> Option<u32> {
    std::fs::metadata(format!("/proc/{pid}"))
        .ok()
        .map(|meta| meta.uid())
}

/// pid → argv of every QEMU on the host, whichever project or pontoon version started it.
#[must_use]
pub fn qemu_processes() -> Vec<(i32, Vec<String>)> {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    entries
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse::<i32>().ok())
        .filter_map(|pid| {
            let argv = proc_cmdline(pid);
            let program = argv.first()?;
            (Path::new(program).file_name()? == QEMU).then_some((pid, argv))
        })
        .collect()
}

/// A QEMU whose `-name` places it in a project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedQemu {
    /// Its pid.
    pub pid: i32,
    /// The VM its `-name` gives after the project's.
    pub vm: String,
    /// The project runtime directory its `-pidfile`, `<run_dir>/<vm>/pid`,
    /// places it in; `None` when it has no such argument.
    pub run_dir: Option<PathBuf>,
}

impl NamedQemu {
    /// Whether this QEMU was started in `run_dir`, as written or as either resolves.
    ///
    /// Two projects of one name in different runtime directories (another
    /// `XDG_RUNTIME_DIR`) carry the same `-name`; only the pidfile argument
    /// tells whose QEMU this is, and it stays in argv after the directory has gone.
    #[must_use]
    pub fn started_in(&self, run_dir: &Path) -> bool {
        self.run_dir
            .as_deref()
            .is_some_and(|own| own == run_dir || resolve(own) == resolve(run_dir))
    }
}

/// The project and VM a QEMU argv's `-name` gives it, when pontoon named it.
#[must_use]
pub fn project_vm_of(argv: &[String]) -> Option<(&str, &str)> {
    qemu_name_of(argv)?
        .strip_prefix("pontoon.")?
        .split_once('.')
}

/// The runtime directory a QEMU argv's `-pidfile` places `vm` in.
#[must_use]
pub fn qemu_run_dir_of(argv: &[String], vm: &str) -> Option<PathBuf> {
    let pidfile = qemu_pidfile_of(argv)?;
    let vm_dir = pidfile.parent()?;
    if pidfile.file_name()? != "pid" || vm_dir.file_name()? != vm {
        return None;
    }
    vm_dir.parent().map(Path::to_path_buf)
}

/// Every QEMU of `uid` on the host whose `-name` places it in a project named `project`.
///
/// Found from /proc alone, so it includes a QEMU whose runtime directory was
/// removed under it (a session ending removes /run/user/<uid>).
#[must_use]
pub fn named_qemus(project: &str, uid: u32) -> Vec<NamedQemu> {
    let prefix = qemu_name(project, "");
    qemu_processes()
        .into_iter()
        .filter_map(|(pid, argv)| {
            let vm = qemu_name_of(&argv)?.strip_prefix(&prefix)?.to_owned();
            let run_dir = qemu_run_dir_of(&argv, &vm);
            (proc_uid(pid) == Some(uid)).then_some(NamedQemu { pid, vm, run_dir })
        })
        .collect()
}

/// Whether `pid` is a process that has not exited; a zombie awaiting its parent has.
#[must_use]
pub fn process_running(pid: i32) -> bool {
    let Ok(stat) = std::fs::read(format!("/proc/{pid}/stat")) else {
        return false;
    };
    let Some(close) = stat.iter().rposition(|&b| b == b')') else {
        return false;
    };
    !matches!(stat.get(close + 2), None | Some(b'Z' | b'X'))
}
