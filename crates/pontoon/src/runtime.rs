//! A project's files on the host, and which of its VMs run.

use std::cell::RefCell;
use std::fs::File;
use std::io::Write;
use std::marker::PhantomData;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, anyhow, bail};

use crate::paths::{OWNER_LINK, ensure_dir, give_to_owner, resolve, sudo_ids};
use crate::project::Project;
use crate::vmstate::{VmState, named_holder, named_qemus};
use crate::yaml::repr_str;

/// The guest's console output since the VM's last launch, in its state directory.
pub const CONSOLE_LOG: &str = "console.log";
/// QEMU's own stdout and stderr since the VM's last launch, in its state directory.
pub const QEMU_LOG: &str = "qemu.log";

thread_local! {
    /// The lock files of the projects this thread holds locked.
    static LOCKED: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
}

/// A project held for one command that launches, stops or removes its VMs,
/// so that no other pontoon does so meanwhile; released when dropped.
///
/// The lock is an exclusive `flock` on `<project>.lock` beside the project's
/// runtime directory, which `down` removes. The kernel releases it when the
/// process ends, however it ends. The descriptor is close-on-exec, so no
/// QEMU or helper started under the lock keeps it held.
#[derive(Debug)]
pub struct ProjectLock {
    /// The lock file, when this is the thread's first hold on the project.
    held: Option<(File, PathBuf)>,
    /// Released by the thread that took it, whose record of it this clears.
    _thread: PhantomData<*const ()>,
}

impl Drop for ProjectLock {
    fn drop(&mut self) {
        if let Some((_, path)) = &self.held {
            LOCKED.with_borrow_mut(|locked| locked.retain(|held| held != path));
        }
    }
}

/// Another project of this user with VMs running.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtherProject {
    /// Its name: its runtime directory's.
    pub name: String,
    /// The compose file that owns it, else its runtime directory.
    pub owner: String,
    /// How many of its VMs run.
    pub running: usize,
}

impl Project {
    /// The project's runtime directory: one subdirectory per VM, removed by `down`.
    ///
    /// # Errors
    /// The user has no runtime directory.
    pub fn run_dir(&self) -> Result<&Path> {
        self.run_dir.as_deref().map_err(|error| anyhow!("{error}"))
    }

    /// The project's state directory: logs, captures and volumes, kept after `down`.
    ///
    /// # Errors
    /// The user has no home or state directory.
    pub fn state_dir(&self) -> Result<&Path> {
        self.state_dir
            .as_deref()
            .map_err(|error| anyhow!("{error}"))
    }

    /// A VM's runtime directory. It exists from the VM's first launch until `down`.
    ///
    /// # Errors
    /// As [`Project::run_dir`].
    pub fn vm_dir(&self, vm: &str) -> Result<PathBuf> {
        Ok(self.run_dir()?.join(vm))
    }

    /// A VM's state directory: its logs and captures.
    ///
    /// # Errors
    /// As [`Project::state_dir`].
    pub fn vm_state_dir(&self, vm: &str) -> Result<PathBuf> {
        Ok(self.state_dir()?.join(vm))
    }

    /// The VM's guest console log.
    ///
    /// # Errors
    /// As [`Project::state_dir`].
    pub fn vm_log(&self, vm: &str) -> Result<PathBuf> {
        Ok(self.vm_state_dir(vm)?.join(CONSOLE_LOG))
    }

    /// QEMU's own stdout and stderr since the VM's last launch.
    ///
    /// # Errors
    /// As [`Project::state_dir`].
    pub fn qemu_log(&self, vm: &str) -> Result<PathBuf> {
        Ok(self.vm_state_dir(vm)?.join(QEMU_LOG))
    }

    /// QEMU's `-pidfile`. QEMU holds a POSIX write lock on it for as long as it runs.
    ///
    /// # Errors
    /// As [`Project::run_dir`].
    pub fn pid_file(&self, vm: &str) -> Result<PathBuf> {
        Ok(self.vm_dir(vm)?.join("pid"))
    }

    /// Take the project's lock for command `verb`, first waiting, with one
    /// line to `status`, for another pontoon that holds it. A thread that
    /// already holds the project takes it again at once.
    ///
    /// # Errors
    /// No runtime directory, the lock file cannot be made, or `status` cannot be written.
    pub fn lock(&self, verb: &str, status: &mut impl Write) -> Result<ProjectLock> {
        let run_dir = self.run_dir()?;
        let root = run_dir
            .parent()
            .with_context(|| format!("{} has no parent directory", run_dir.display()))?;
        let path = root.join(format!("{}.lock", self.name));
        if LOCKED.with_borrow(|locked| locked.contains(&path)) {
            return Ok(ProjectLock {
                held: None,
                _thread: PhantomData,
            });
        }
        let owner = sudo_ids(&crate::environ::Environ::from_process());
        ensure_dir(root, owner)?;
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .custom_flags(libc::O_NOFOLLOW)
            .mode(0o600)
            .open(&path)
            .with_context(|| format!("cannot open {}", path.display()))?;
        give_to_owner(&path, owner)?;
        if !flock(&file, libc::LOCK_EX | libc::LOCK_NB)
            .with_context(|| format!("cannot lock {}", path.display()))?
        {
            writeln!(
                status,
                "{verb}: waiting for another pontoon to finish with project {}...",
                self.name
            )?;
            flock(&file, libc::LOCK_EX)
                .with_context(|| format!("cannot lock {}", path.display()))?;
        }
        LOCKED.with_borrow_mut(|locked| locked.push(path.clone()));
        Ok(ProjectLock {
            held: Some((file, path)),
            _thread: PhantomData,
        })
    }

    /// Create the project's runtime directory and name this compose file as its owner.
    ///
    /// # Errors
    /// The directory or the owner link cannot be made.
    pub fn claim(&self, owner: Option<(u32, u32)>) -> Result<()> {
        let run_dir = self.run_dir()?;
        ensure_dir(run_dir, owner)?;
        if project_owner(run_dir).is_some_and(|path| self.owns(Path::new(&path))) {
            return Ok(());
        }
        let link = run_dir.join(OWNER_LINK);
        let tmp = run_dir.join(format!("{OWNER_LINK}.{}", std::process::id()));
        let _ = std::fs::remove_file(&tmp);
        std::os::unix::fs::symlink(&self.compose.path, &tmp)
            .map_err(|error| anyhow!("cannot create {}: {error}", tmp.display()))?;
        give_to_owner(&tmp, owner)?;
        std::fs::rename(&tmp, &link)
            .map_err(|error| anyhow!("cannot create {}: {error}", link.display()))
    }

    /// The MCP server's audit log.
    ///
    /// # Errors
    /// As [`Project::state_dir`].
    pub fn audit_log(&self) -> Result<PathBuf> {
        Ok(self.state_dir()?.join("mcp-audit.log"))
    }

    /// Whether the VM's QEMU runs, has exited, or was never launched.
    ///
    /// # Errors
    /// As [`Project::run_dir`].
    pub fn vm_state(&self, vm: &str) -> Result<VmState> {
        let dir = self.vm_dir(vm)?;
        Ok(match named_holder(&dir.join("pid"), &self.name, vm) {
            Some(pid) => VmState::Running(pid),
            None if dir.is_dir() => VmState::Exited,
            None => VmState::NotCreated,
        })
    }

    /// vm → pid for each of `vms` whose QEMU runs, in the order given.
    ///
    /// # Errors
    /// As [`Project::run_dir`].
    pub fn running_vms(&self, vms: &[String]) -> Result<Vec<(String, i32)>> {
        let mut running = Vec::new();
        for vm in vms {
            if let VmState::Running(pid) = self.vm_state(vm)? {
                running.push((vm.clone(), pid));
            }
        }
        Ok(running)
    }

    /// vm → pid for every QEMU of user `uid` started in this project's
    /// runtime directory, sorted. One named as this project's but started in
    /// another runtime directory, or with no pidfile argument to say where,
    /// is another's and is left out.
    fn started_here(&self, uid: u32) -> Vec<(String, i32)> {
        let Ok(run_dir) = self.run_dir() else {
            return Vec::new();
        };
        let mut here: Vec<(String, i32)> = named_qemus(&self.name, uid)
            .into_iter()
            .filter(|qemu| qemu.started_in(run_dir))
            .map(|qemu| (qemu.vm, qemu.pid))
            .collect();
        here.sort();
        here
    }

    /// vm → pid for this project's QEMUs of user `uid` that hold no pidfile lock in its runtime directory.
    ///
    /// These outlived their runtime directory: a session ending removes
    /// /run/user/<uid> while its QEMUs keep running.
    #[must_use]
    pub fn orphaned_vms(&self, uid: u32) -> Vec<(String, i32)> {
        let all: Vec<String> = self.compose.service_names().map(str::to_owned).collect();
        let own: Vec<i32> = self
            .running_vms(&all)
            .unwrap_or_default()
            .into_iter()
            .map(|(_, pid)| pid)
            .collect();
        self.started_here(uid)
            .into_iter()
            .filter(|(vm, pid)| !own.contains(pid) && self.compose.service_index(vm).is_some())
            .collect()
    }

    /// vm → pid for this project's QEMUs of user `uid` whose VM the topology
    /// no longer has: a service renamed or removed while its VM ran.
    #[must_use]
    pub fn former_vms(&self, uid: u32) -> Vec<(String, i32)> {
        self.started_here(uid)
            .into_iter()
            .filter(|(vm, _)| self.compose.service_index(vm).is_none())
            .collect()
    }

    /// Every other project of this user with VMs running, found in the runtime root.
    #[must_use]
    pub fn other_projects(&self) -> Vec<OtherProject> {
        let Some(root) = self.run_dir().ok().and_then(Path::parent) else {
            return Vec::new();
        };
        let Ok(entries) = std::fs::read_dir(root) else {
            return Vec::new();
        };
        let mut names: Vec<String> = entries
            .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
            .collect();
        names.sort();
        names
            .into_iter()
            .filter(|name| *name != self.name)
            .filter_map(|name| {
                let dir = root.join(&name);
                let running = project_running(&name, &dir).len();
                (running > 0).then(|| OtherProject {
                    owner: project_owner(&dir).unwrap_or_else(|| dir.display().to_string()),
                    name,
                    running,
                })
            })
            .collect()
    }

    /// Refuse to act on a project whose running VMs another compose file owns under the same name.
    ///
    /// Compose treats equal names as one project; for VMs that would let `down`
    /// in one directory stop another directory's range.
    ///
    /// # Errors
    /// Another compose file owns the project and some of its VMs run.
    pub fn check_claim(&self) -> Result<()> {
        let Ok(run_dir) = self.run_dir() else {
            return Ok(());
        };
        let Some(owner) = project_owner(run_dir) else {
            return Ok(());
        };
        if owner.is_empty() || self.owns(Path::new(&owner)) {
            return Ok(());
        }
        let live = project_running(&self.name, run_dir).len();
        if live > 0 {
            bail!(
                "project {} is in use by {owner} ({live} VMs running) — pass -p with another name",
                repr_str(&self.name)
            );
        }
        Ok(())
    }

    /// Whether `owner`, a runtime directory's recorded compose file, is this
    /// project's: the same path, or one resolving to the same file, as when
    /// `config.yml` became a symlink into a dotfiles checkout while VMs ran.
    fn owns(&self, owner: &Path) -> bool {
        owner == self.compose.path || resolve(owner) == resolve(&self.compose.path)
    }

    /// The VMs a command names, or every VM when it names none.
    ///
    /// # Errors
    /// A name that is not a service.
    pub fn resolve_vm_names(&self, names: &[String]) -> Result<Vec<String>> {
        if names.is_empty() {
            return Ok(self.compose.service_names().map(str::to_owned).collect());
        }
        if let Some(unknown) = names
            .iter()
            .find(|name| self.compose.service_index(name).is_none())
        {
            bail!("unknown VM {}", repr_str(unknown));
        }
        Ok(names.to_vec())
    }
}

/// `flock(2)` on `file`, again after a signal interrupts it. Returns whether
/// the lock was taken: `false` only when `operation` asks not to wait and
/// another open of the file holds it.
fn flock(file: &File, operation: libc::c_int) -> std::io::Result<bool> {
    loop {
        // SAFETY: flock on a descriptor this function borrows open.
        if unsafe { libc::flock(file.as_raw_fd(), operation) } == 0 {
            return Ok(true);
        }
        let error = std::io::Error::last_os_error();
        match error.kind() {
            std::io::ErrorKind::Interrupted => {}
            std::io::ErrorKind::WouldBlock => return Ok(false),
            _ => return Err(error),
        }
    }
}

/// The compose file a project runtime directory belongs to.
#[must_use]
pub fn project_owner(run_dir: &Path) -> Option<String> {
    std::fs::read_link(run_dir.join(OWNER_LINK))
        .ok()
        .map(|target| target.to_string_lossy().into_owned())
}

/// vm → pid for each VM directory under `run_dir` whose QEMU runs as `project`'s VM of that name.
#[must_use]
pub fn project_running(project: &str, run_dir: &Path) -> Vec<(String, i32)> {
    let Ok(entries) = std::fs::read_dir(run_dir) else {
        return Vec::new();
    };
    let mut vms: Vec<String> = entries
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .collect();
    vms.sort();
    vms.into_iter()
        .filter_map(|vm| {
            let pid = named_holder(&run_dir.join(&vm).join("pid"), project, &vm)?;
            Some((vm, pid))
        })
        .collect()
}
