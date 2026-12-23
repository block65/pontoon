//! `pontoon build-kernel`: build the guest kernel from its embedded Dockerfile.
//!
//! A project that does not name a kernel in `defaults.kernel` boots the one
//! in the user's cache, `$XDG_CACHE_HOME/pontoon/kernel/<key>/vmlinuz`, which
//! every such project shares. `<key>` digests the embedded build definition,
//! so a pontoon whose kernel definition changed boots a kernel built from it,
//! never one left by an earlier pontoon.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use anyhow::{Context, Result};

use crate::assets::{self, KERNEL_CONTEXT};
use crate::compose::Compose;
use crate::environ::Environ;
use crate::initrd::{BuildLock, TempDir, docker_build, local_output};
use crate::paths::cache_root;
use crate::yaml::Node;

/// The cache directory every key's kernel is kept under.
const KERNEL_DIR: &str = "kernel";

/// Where the project boots its kernel from: `defaults.kernel`, which loading
/// a project fills with [`default_kernel`] when it names none.
#[must_use]
pub fn kernel_path(compose: &Compose) -> PathBuf {
    // INVARIANT: Compose::load and Compose::global set defaults.kernel; an
    // empty path, never booted, fails the launch's existence check.
    compose
        .defaults
        .get("kernel")
        .and_then(Node::as_str)
        .map_or_else(PathBuf::new, PathBuf::from)
}

/// The (major, minor) version a bzImage at `path` says it is, from the
/// string its boot protocol header points at (`kernel_version`, at 0x20E,
/// offset by 0x200); None when it is no bzImage or names none.
#[must_use]
pub fn version(path: &std::path::Path) -> Option<(u32, u32)> {
    use std::io::{Read as _, Seek as _, SeekFrom};
    let mut file = std::fs::File::open(path).ok()?;
    let mut header = [0_u8; 0x210];
    file.read_exact(&mut header).ok()?;
    if &header[0x202..0x206] != b"HdrS" {
        return None;
    }
    let at = u64::from(u16::from_le_bytes([header[0x20E], header[0x20F]])) + 0x200;
    let mut text = [0_u8; 32];
    file.seek(SeekFrom::Start(at)).ok()?;
    file.read_exact(&mut text).ok()?;
    let text =
        std::str::from_utf8(&text[..text.iter().position(|&b| b == b' ' || b == 0)?]).ok()?;
    let mut parts = text.split(['.', '-', '+']);
    Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
}

/// The options a guest kernel finds its devices with: ACPI describes the
/// PCI Express bus every virtio device sits on, with MSI-X interrupts.
const DEVICE_OPTIONS: [&str; 5] = [
    "CONFIG_ACPI",
    "CONFIG_PCI",
    "CONFIG_PCI_MSI",
    "CONFIG_PCI_MMCONFIG",
    "CONFIG_VIRTIO_PCI",
];

/// The config kept beside the kernel at `vmlinuz`, as `<name>.config`.
fn config_path(vmlinuz: &Path) -> PathBuf {
    vmlinuz.with_file_name(format!(
        "{}.config",
        vmlinuz.file_name().unwrap_or_default().to_string_lossy()
    ))
}

/// The options the kernel at `vmlinuz` was built without and cannot find a
/// VM's devices for want of, by the config beside it; none when there is no
/// config to tell by.
#[must_use]
pub fn missing_options(vmlinuz: &Path) -> Vec<&'static str> {
    let Ok(config) = std::fs::read_to_string(config_path(vmlinuz)) else {
        return Vec::new();
    };
    DEVICE_OPTIONS
        .into_iter()
        .filter(|option| {
            !config
                .lines()
                .any(|line| line.strip_prefix(option) == Some("=y"))
        })
        .collect()
}

/// The digest of the embedded kernel build definition.
#[must_use]
pub fn definition_key() -> String {
    assets::digest(KERNEL_CONTEXT)
}

/// The directory the kernels of every definition are cached in.
///
/// # Errors
/// The user has no cache directory: no `XDG_CACHE_HOME` and no home.
pub fn cache_dir(env: &Environ) -> Result<PathBuf> {
    Ok(cache_root(env)?.join(KERNEL_DIR))
}

/// The kernel a project boots when `defaults.kernel` names none: this
/// definition's, in the user's cache.
///
/// # Errors
/// The user has no cache directory.
pub fn default_kernel(env: &Environ) -> Result<PathBuf> {
    Ok(cache_dir(env)?.join(definition_key()).join("vmlinuz"))
}

/// Build the kernel to [`kernel_path`], its config beside it as `<name>.config`.
///
/// An existing kernel is kept unless `rebuild`; when rebuilding, the old
/// kernel stays in place until the new one is built. Building the cached
/// default removes the cache's kernels of other definitions but the most
/// recently built one, so going back and forth between two pontoons (an
/// installed one and a development build) does not rebuild each time.
///
/// # Errors
/// The build fails or its output cannot be moved into place.
pub fn build_kernel(
    compose: &Compose,
    env: &Environ,
    rebuild: bool,
    status: &mut impl Write,
) -> Result<()> {
    let vmlinuz = kernel_path(compose);
    let dir = vmlinuz
        .parent()
        .context("the kernel path has no directory")?;
    let shared = default_kernel(env).is_ok_and(|default| default == vmlinuz);
    // The shared kernel's directory is locked while it is built into, so
    // another pontoon neither builds the same kernel beside this one nor
    // prunes the directory as an older definition's.
    let _lock = if shared && (rebuild || !vmlinuz.exists()) {
        std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
        Some(BuildLock::take(dir, "build-kernel", status)?)
    } else {
        None
    };
    if vmlinuz.exists() && !rebuild {
        writeln!(
            status,
            "build-kernel: using cached kernel {} (use --no-cache to rebuild)",
            vmlinuz.display()
        )?;
        return Ok(());
    }
    std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    writeln!(
        status,
        "build-kernel: building (a cold build compiles Linux and takes a while)..."
    )?;
    let work = TempDir::new(dir, ".build-kernel-")?;
    let context = work.path().join("context");
    let out = work.path().join("out");
    assets::materialise(KERNEL_CONTEXT, &context)?;
    docker_build(&[], &local_output(&out), &context).context("building the kernel")?;
    let config = config_path(&vmlinuz);
    for (built, dest) in [("kernel.config", &config), ("vmlinuz", &vmlinuz)] {
        std::fs::rename(out.join(built), dest)
            .with_context(|| format!("cannot move the built {built} to {}", dest.display()))?;
    }
    writeln!(status, "build-kernel: done → {}", vmlinuz.display())?;
    if shared {
        for removed in prune(dir)? {
            writeln!(
                status,
                "build-kernel: removed the kernel of an older definition, {}",
                removed.display()
            )?;
        }
    }
    Ok(())
}

/// Remove the kernel directories beside `current` but the most recently
/// built one and any a build is under way in; the directories removed.
fn prune(current: &Path) -> Result<Vec<PathBuf>> {
    let Some(cache) = current.parent() else {
        return Ok(Vec::new());
    };
    let mut others: Vec<(SystemTime, PathBuf)> = std::fs::read_dir(cache)
        .with_context(|| format!("cannot list {}", cache.display()))?
        .filter_map(|entry| {
            let path = entry.ok()?.path();
            if path == current || !path.is_dir() || BuildLock::held(&path) {
                return None;
            }
            let built = std::fs::metadata(path.join("vmlinuz"))
                .and_then(|meta| meta.modified())
                .unwrap_or(SystemTime::UNIX_EPOCH);
            Some((built, path))
        })
        .collect();
    others.sort_by_key(|(built, _)| std::cmp::Reverse(*built));
    let mut removed = Vec::new();
    for (_, path) in others.into_iter().skip(1) {
        std::fs::remove_dir_all(&path)
            .with_context(|| format!("cannot remove {}", path.display()))?;
        removed.push(path);
    }
    Ok(removed)
}
