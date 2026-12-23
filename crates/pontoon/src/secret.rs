//! Secrets the host's profile grants, handed to each VM that asks for them at every launch.
//!
//! Before anything is stopped or launched, each secret a launching VM asks for
//! is read from its source into the VM's runtime directory; at launch it moves
//! into the VM's share, where the stdlib init copies it to `/run/secrets/<name>`,
//! a root-only ramfs, and deletes the staged copy. The staged copies live on
//! tmpfs in pages locked against swap and kept out of core dumps, and are wiped
//! and removed once the VM has booted. No value, nor where one is kept, is ever
//! printed, and none is put in an argv.

use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::{DirBuilderExt as _, FileExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command as Process, Stdio};

use anyhow::{Context as _, Result, bail, ensure};

use crate::global::{Grants, Source};
use crate::lifecycle::remove_tree;
use crate::paths::{ensure_dir, give_to_owner};
use crate::project::Project;

/// Largest secret delivered, in bytes, less one.
const LIMIT: usize = 64 * 1024;

/// The directory in a VM's share its init takes secrets from.
pub const SHARE_DIR: &str = ".pontoon-secrets";

/// The attribute every keychain lookup carries, which no configuration can change.
const APPLICATION: [&str; 2] = ["application", "pontoon"];

/// The directory in a VM's runtime directory, beside its share, where its
/// secrets are read before its launch, out of reach of a guest still running.
const STAGING_DIR: &str = ".secrets";

/// The secrets read for one VM's launch, wiped and removed on drop.
pub struct Delivery {
    vm: String,
    dir: PathBuf,
    staged: Vec<Staged>,
}

impl Delivery {
    /// Read the secrets `vm` asks for into `vm_dir`, outside its share, so a
    /// source that cannot be read is found before anything is stopped or launched.
    /// Returns `None` when it asks for none.
    ///
    /// # Errors
    /// A secret is not granted, the directory is not on tmpfs, memory cannot be
    /// locked, or a source cannot be read: a keychain item missing, a file
    /// unreadable, a variable unset, or a value empty or too large.
    pub fn prepare(
        project: &Project,
        vm: &str,
        vm_dir: &Path,
        owner: Option<(u32, u32)>,
    ) -> Result<Option<Self>> {
        let names: Vec<&str> = project.compose.service_secrets(vm).collect();
        if names.is_empty() {
            return Ok(None);
        }
        let grants = project.grants()?;
        check_granted(grants, vm, &names)?;
        ensure_dir(vm_dir, owner)?;
        require_tmpfs(vm_dir)?;
        let dir = vm_dir.join(STAGING_DIR);
        remove_tree(&dir)?;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .with_context(|| format!("cannot create {}", dir.display()))?;
        give_to_owner(&dir, owner)?;
        let mut delivery = Self {
            vm: vm.to_owned(),
            dir,
            staged: Vec::new(),
        };
        for name in names {
            let grant = grants.require(name)?;
            let mut staged = Staged::new(&delivery.dir.join(name), owner)?;
            staged.fill(&grant.source).with_context(|| {
                format!(
                    "secret {name} for {vm}, from {} source {}",
                    grant.source.kind(),
                    grant.secret
                )
            })?;
            delivery.staged.push(staged);
        }
        Ok(Some(delivery))
    }

    /// Move the secrets into the VM's share, `share`, for its init to take up.
    ///
    /// # Errors
    /// The move fails.
    pub fn deliver(&mut self, share: &Path) -> Result<()> {
        let dir = share.join(SHARE_DIR);
        remove_tree(&dir)?;
        std::fs::rename(&self.dir, &dir)
            .with_context(|| format!("cannot move secrets into {}", dir.display()))?;
        for staged in &mut self.staged {
            if let Some(name) = staged.path.file_name() {
                staged.path = dir.join(name);
            }
        }
        self.dir = dir;
        Ok(())
    }

    /// Once the VM has booted: check its init took up every secret, then wipe them.
    ///
    /// # Errors
    /// A staged secret is still in the share, so the guest never got it.
    pub fn finish(self) -> Result<()> {
        let left = self.staged.iter().any(|staged| staged.path.exists());
        if left {
            bail!(
                "{}: the guest's init did not take up its secrets from /mnt/share/{SHARE_DIR}; \
                 `pontoon build` rebuilds an initrd made before secrets were supported, and a \
                 project's own init.sh must copy them to /run/secrets as the stdlib init does",
                self.vm
            );
        }
        Ok(())
    }
}

impl Drop for Delivery {
    fn drop(&mut self) {
        self.staged.clear();
        let _ = std::fs::remove_dir(&self.dir);
    }
}

/// One secret read from its source into a private file on tmpfs, held in
/// locked, undumpable memory, and wiped and removed when dropped.
pub struct StagedSecret {
    _staged: Staged,
}

impl StagedSecret {
    /// Read `source` into a new file at `path`, whose directory must be on tmpfs.
    ///
    /// # Errors
    /// The directory is not on tmpfs, the file cannot be made, memory cannot be
    /// locked, or the source cannot be read or is empty or too large.
    pub fn read(path: &Path, source: &Source, owner: Option<(u32, u32)>) -> Result<Self> {
        if let Some(dir) = path.parent() {
            require_tmpfs(dir)?;
        }
        let mut staged = Staged::new(path, owner)?;
        staged.fill(source)?;
        Ok(Self { _staged: staged })
    }
}

/// Refuse to launch `vm` unless the selected profile grants every secret it asks for.
///
/// # Errors
/// The first name not granted.
pub fn check_granted(grants: &Grants, vm: &str, names: &[&str]) -> Result<()> {
    for name in names {
        grants.require(name).with_context(|| vm.to_owned())?;
    }
    Ok(())
}

/// Refuse a directory on anything but tmpfs, where a staged secret would reach a disk.
fn require_tmpfs(dir: &Path) -> Result<()> {
    let directory = File::open(dir).context("cannot open the VM runtime directory")?;
    // SAFETY: statfs is plain data, filled in by fstatfs below.
    let mut filesystem: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: the descriptor is live and the output pointer is valid.
    ensure!(
        unsafe { libc::fstatfs(directory.as_raw_fd(), &raw mut filesystem) } == 0,
        "cannot inspect the VM runtime directory's filesystem"
    );
    // f_type is signed on glibc and unsigned on musl; the magic fits either.
    #[allow(clippy::cast_sign_loss, clippy::unnecessary_cast)]
    let tmpfs = filesystem.f_type as u64 == libc::TMPFS_MAGIC as u64;
    ensure!(
        tmpfs,
        "secrets need the VM runtime directory on tmpfs, as the login session's XDG_RUNTIME_DIR is; {} is not",
        dir.display()
    );
    Ok(())
}

/// One secret's staged copy: a tmpfs file mapped into undumpable memory, each
/// page locked before a byte is written to it. Locking only the pages used
/// keeps several secrets within the default 64 KiB `RLIMIT_MEMLOCK`.
struct Staged {
    file: File,
    path: PathBuf,
    memory: *mut u8,
    used: usize,
    locked: usize,
}

impl Staged {
    fn new(path: &Path, owner: Option<(u32, u32)>) -> Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .with_context(|| format!("cannot create {}", path.display()))?;
        let mut staged = Self {
            file,
            path: path.to_owned(),
            memory: std::ptr::null_mut(),
            used: 0,
            locked: 0,
        };
        // QEMU runs as the owner under sudo, and reads the share as them.
        if let Some((uid, gid)) = owner {
            std::os::unix::fs::fchown(&staged.file, Some(uid), Some(gid))
                .with_context(|| format!("cannot hand {} to uid {uid}", path.display()))?;
        }
        staged.file.set_len(LIMIT as u64)?;
        // SAFETY: map the live writable file, sized to LIMIT above.
        let memory = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                LIMIT,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                staged.file.as_raw_fd(),
                0,
            )
        };
        ensure!(
            memory != libc::MAP_FAILED,
            "cannot map secret staging memory"
        );
        staged.memory = memory.cast();
        // SAFETY: the same live mapping; keep secret-bearing pages out of core dumps.
        ensure!(
            unsafe { libc::madvise(memory, LIMIT, libc::MADV_DONTDUMP) } == 0,
            "cannot exclude secret staging memory from core dumps"
        );
        Ok(staged)
    }

    /// Read the secret from `source` into the mapping, then trim the file to it.
    fn fill(&mut self, source: &Source) -> Result<()> {
        match source {
            Source::Keychain(attributes) => self.lookup(attributes)?,
            Source::File(path) => {
                // The path checked against writable mounts at launch, links
                // resolved then, and no link followed now.
                let mut file = std::fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(crate::paths::resolve(path))
                    .context("cannot open its file")?;
                self.read_from(&mut file).context("cannot read its file")?;
            }
            Source::Environment(variable) => {
                let value =
                    std::env::var_os(variable).context("its environment variable is not set")?;
                self.read_from(&mut std::os::unix::ffi::OsStrExt::as_bytes(
                    value.as_os_str(),
                ))?;
            }
        }
        ensure!(self.used > 0, "the secret is empty");
        self.file.set_len(self.used as u64)?;
        Ok(())
    }

    /// Look up a Secret Service item by `attributes` and `application=pontoon`.
    fn lookup(&mut self, attributes: &[(String, String)]) -> Result<()> {
        let mut child = Process::new("secret-tool")
            .arg("lookup")
            .args(APPLICATION)
            .args(attributes.iter().flat_map(|(key, value)| [key, value]))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .context("cannot start secret-tool; install a Secret Service client (libsecret)")?;
        let result = (|| -> Result<()> {
            let mut stdout = child
                .stdout
                .take()
                .context("missing keychain output pipe")?;
            self.read_from(&mut stdout)?;
            ensure!(
                child.wait()?.success(),
                "no keychain item matches, or the keychain is locked"
            );
            Ok(())
        })();
        if result.is_err() {
            let _ = child.kill();
            let _ = child.wait();
        }
        result
    }

    /// Copy everything `reader` gives into the mapping, as written.
    fn read_from(&mut self, reader: &mut impl Read) -> Result<()> {
        while self.used < LIMIT {
            if self.used == self.locked {
                self.lock_next_page()?;
            }
            // SAFETY: the mapping is writable, and self.used..self.locked is locked within it.
            let remaining = unsafe {
                std::slice::from_raw_parts_mut(self.memory.add(self.used), self.locked - self.used)
            };
            let count = reader.read(remaining)?;
            if count == 0 {
                return Ok(());
            }
            self.used += count;
        }
        bail!("the secret is larger than {} bytes", LIMIT - 1)
    }

    /// Lock the next page of the mapping, before anything is written to it.
    fn lock_next_page(&mut self) -> Result<()> {
        // SAFETY: sysconf has no preconditions.
        let page = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) })
            .ok()
            .filter(|page| *page > 0 && LIMIT.is_multiple_of(*page))
            .unwrap_or(LIMIT);
        // SAFETY: self.locked is page-aligned and below LIMIT, so the page lies in the mapping.
        ensure!(
            unsafe { libc::mlock(self.memory.add(self.locked).cast(), page) } == 0,
            "cannot lock secret staging memory: {}; raise the locked-memory limit (ulimit -l)",
            std::io::Error::last_os_error()
        );
        self.locked += page;
        Ok(())
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        // Zeroed through the descriptor, never the mapping: a guest with the
        // file in its share can truncate it at any moment, and touching a
        // mapped page past the end of its file is a SIGBUS. The write lands
        // in the pages the mapping shares, wherever the file now ends.
        let wiped = self.file.write_all_at(&vec![0; self.used.min(LIMIT)], 0);
        if !self.memory.is_null() {
            // SAFETY: this is our mapping; unmapping also releases its lock.
            unsafe { libc::munmap(self.memory.cast(), LIMIT) };
        }
        // Its pages go back to the kernel now, not when the last holder of the file closes it.
        let released = self.file.set_len(0);
        if wiped.is_err() && released.is_err() {
            // Neither a write nor a truncate took: the pages hold the secret
            // until the file's last descriptor closes, which this one is not
            // known to be.
            eprintln!("warning: a staged secret could not be wiped");
        }
        let _ = std::fs::remove_file(&self.path);
    }
}
