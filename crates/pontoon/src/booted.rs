//! What a VM's current QEMU booted, and the environment it booted with.
//!
//! Each launch records its initrd's and kernel's mtimes and its environment's
//! digest in the VM's runtime directory, so `up` can report a running VM whose
//! initrd or kernel was rebuilt or whose environment changed since it booted.

use std::fmt::Write as _;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::Path;

use anyhow::{Context as _, Result};

use crate::environment::{env_digest, render_guest_env};
use crate::initrd::initrd_path;
use crate::kernel::kernel_path;
use crate::project::Project;
use crate::share::remove_entry;
use crate::yaml::{Map, Node};

/// The record's name in the VM's runtime directory.
pub const BOOTED: &str = "booted";
/// The file the guest init sources from its share and then deletes. It
/// travels over 9p, not the kernel cmdline, because every host user can read
/// a process's cmdline and values may be secrets.
pub const GUEST_ENV: &str = ".pontoon-env";

/// A launch's record, as [`write`] made it; a field is `None` when it was `-` or is missing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Booted {
    /// The initrd's mtime in nanoseconds.
    pub initrd_mtime_ns: Option<String>,
    /// The kernel's mtime in nanoseconds.
    pub kernel_mtime_ns: Option<String>,
    /// The environment's digest.
    pub env: Option<String>,
}

impl Booted {
    /// The record at `path`; empty when there is none.
    #[must_use]
    pub fn read(path: &Path) -> Self {
        let text = std::fs::read_to_string(path).unwrap_or_default();
        let mut record = Self::default();
        for line in text.lines() {
            let (key, value) = line.split_once(' ').unwrap_or((line, ""));
            let value = (value != "-").then(|| value.to_owned());
            match key {
                "initrd_mtime_ns" => record.initrd_mtime_ns = value,
                "kernel_mtime_ns" => record.kernel_mtime_ns = value,
                "env" => record.env = value,
                _ => {}
            }
        }
        record
    }

    fn render(&self) -> String {
        let dash = |value: &Option<String>| value.clone().unwrap_or_else(|| "-".to_owned());
        format!(
            "initrd_mtime_ns {}\nkernel_mtime_ns {}\nenv {}\n",
            dash(&self.initrd_mtime_ns),
            dash(&self.kernel_mtime_ns),
            dash(&self.env)
        )
    }
}

/// The environment a service's VM sources at boot, rendered.
#[must_use]
pub fn guest_env(svc: &Map) -> String {
    let env = svc.get("environment").and_then(Node::as_map);
    render_guest_env(
        env.into_iter()
            .flat_map(Map::iter)
            .filter_map(|(key, value)| Some((key.as_str()?, value.as_str()?))),
    )
}

fn service<'a>(project: &'a Project, vm: &str) -> Option<&'a Map> {
    project.compose.services.get(vm).and_then(Node::as_map)
}

fn mtime_ns(path: &Path) -> Option<String> {
    std::fs::metadata(path).ok().map(|meta| {
        (i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec())).to_string()
    })
}

/// What launching `vm` now would boot. The environment's digest covers which
/// variables take which attachment outputs, not the values, which each launch
/// generates afresh.
#[must_use]
pub fn current(project: &Project, vm: &str) -> Booted {
    let mut env = service(project, vm).map(guest_env).unwrap_or_default();
    for output in project
        .compose
        .outputs
        .iter()
        .filter(|output| output.vm == vm)
    {
        let _ = writeln!(
            env,
            "# {}: attachment {} output {} {}",
            output.variable,
            output.attachment,
            output.output,
            output.binding.as_deref().unwrap_or("")
        );
    }
    Booted {
        initrd_mtime_ns: mtime_ns(&initrd_path(&project.compose, vm)),
        kernel_mtime_ns: mtime_ns(&kernel_path(&project.compose)),
        env: env_digest(&env),
    }
}

/// The record of what the VM's current QEMU booted.
///
/// # Errors
/// The project has no runtime directory.
pub fn recorded(project: &Project, vm: &str) -> Result<Booted> {
    Ok(Booted::read(&project.vm_dir(vm)?.join(BOOTED)))
}

/// Whether the VM's initrd was rebuilt since its QEMU booted it.
///
/// # Errors
/// The project has no runtime directory.
pub fn initrd_changed(project: &Project, vm: &str) -> Result<bool> {
    let now = current(project, vm).initrd_mtime_ns;
    Ok(now.is_some() && recorded(project, vm)?.initrd_mtime_ns != now)
}

/// Whether the VM's kernel was rebuilt since its QEMU booted it.
///
/// A record without the kernel, as a pontoon that predates it wrote, says
/// nothing about it and is not reported; a missing record already reports
/// the VM as rebuilt.
///
/// # Errors
/// The project has no runtime directory.
pub fn kernel_changed(project: &Project, vm: &str) -> Result<bool> {
    let then = recorded(project, vm)?.kernel_mtime_ns;
    let now = current(project, vm).kernel_mtime_ns;
    Ok(then.is_some() && now.is_some() && then != now)
}

/// Whether the VM's environment changed since its QEMU booted.
///
/// # Errors
/// The project has no runtime directory.
pub fn env_changed(project: &Project, vm: &str) -> Result<bool> {
    Ok(recorded(project, vm)?.env != current(project, vm).env)
}

/// Create `path` afresh with `contents`, readable by its owner only, never
/// following or reusing whatever the guest may have left there.
fn create_private(path: &Path, contents: &[u8], owner: Option<(u32, u32)>) -> Result<()> {
    remove_entry(path).with_context(|| format!("cannot clear {}", path.display()))?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("cannot create {}", path.display()))?;
    if let Some((uid, gid)) = owner {
        std::os::unix::fs::fchown(&file, Some(uid), Some(gid))
            .with_context(|| format!("cannot hand {} to uid {uid}", path.display()))?;
    }
    file.write_all(contents)
        .with_context(|| format!("cannot write {}", path.display()))
}

/// Record what this launch of `vm` boots.
///
/// # Errors
/// The record cannot be written.
pub fn write(project: &Project, vm: &str, owner: Option<(u32, u32)>) -> Result<()> {
    let record = current(project, vm).render();
    create_private(&project.vm_dir(vm)?.join(BOOTED), record.as_bytes(), owner)
}

/// Put the service's environment in its share, where its init reads it at boot.
///
/// Written fresh on every launch, so a value changed in pontoon.yml or a
/// dotenv file reaches the VM on its next start without a rebuild, and
/// anything the guest left at that name is discarded unread.
///
/// # Errors
/// The file cannot be cleared or written.
pub fn write_guest_env(project: &Project, vm: &str, owner: Option<(u32, u32)>) -> Result<()> {
    let path = project.vm_dir(vm)?.join("share").join(GUEST_ENV);
    let mut env = service(project, vm).map(guest_env).unwrap_or_default();
    let outputs = crate::attach::output_values(project, vm)?;
    env.push_str(&render_guest_env(
        outputs
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str())),
    ));
    if env.is_empty() {
        return remove_entry(&path).with_context(|| format!("cannot clear {}", path.display()));
    }
    create_private(&path, env.as_bytes(), owner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_record_reads_back_as_written_with_dashes_for_none() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(BOOTED);
        let record = Booted {
            initrd_mtime_ns: Some("1700000000123456789".to_owned()),
            kernel_mtime_ns: Some("1700000000987654321".to_owned()),
            env: None,
        };
        std::fs::write(&path, record.render()).unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "initrd_mtime_ns 1700000000123456789\nkernel_mtime_ns 1700000000987654321\nenv -\n"
        );
        assert_eq!(Booted::read(&path), record);
    }

    #[test]
    fn no_record_reads_as_empty() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(Booted::read(&dir.path().join(BOOTED)), Booted::default());
    }

    #[test]
    fn a_record_from_before_the_kernel_reads_without_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(BOOTED);
        std::fs::write(&path, "initrd_mtime_ns 1\nenv -\n").unwrap();
        assert_eq!(Booted::read(&path).kernel_mtime_ns, None);
    }
}
