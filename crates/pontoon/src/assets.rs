//! Files pontoon carries in its binary: the stdlib profile, the kernel's
//! Dockerfile, and the sources of the guest agent and the export proxy.

use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::Path;

use anyhow::{Context, Result};

/// One embedded file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Asset {
    /// Its path under `assets/` (the agent's under `agent/`), `/`-separated.
    pub path: &'static str,
    /// 0o644, or 0o755 when it is executable.
    pub mode: u32,
    /// Its contents.
    pub data: &'static [u8],
}

/// Every embedded file, sorted by path.
pub const ASSETS: &[Asset] = include!(concat!(env!("OUT_DIR"), "/assets.rs"));

/// The stdlib profile's guest init.
pub const STDLIB_INIT: &str = "profiles/stdlib/init.sh";
/// Where the stdlib layers are.
pub const STDLIB_LAYERS: &str = "profiles/stdlib/layers";
/// The kernel's Docker build context.
pub const KERNEL_CONTEXT: &str = "kernel";
/// The guest agent's Docker build context.
pub const AGENT_CONTEXT: &str = "agent";
/// The export proxy's Docker build context, built only for a VM whose layers need it.
pub const PROXY_CONTEXT: &str = "proxy";

/// The embedded file at `path`.
#[must_use]
pub fn get(path: &str) -> Option<&'static Asset> {
    ASSETS
        .binary_search_by(|asset| asset.path.cmp(path))
        .ok()
        .map(|index| &ASSETS[index])
}

/// The embedded files under the directory `dir`, each with its path relative to it.
pub fn under(dir: &str) -> impl Iterator<Item = (&'static str, &'static Asset)> {
    let prefix = format!("{dir}/");
    ASSETS
        .iter()
        .filter_map(move |asset| Some((asset.path.strip_prefix(&prefix)?, asset)))
}

impl Asset {
    /// Write this file to `dest` with its mode, making its parent directories 0755.
    ///
    /// # Errors
    /// `dest` cannot be created or written.
    pub fn write_to(&self, dest: &Path) -> Result<()> {
        if let Some(parent) = dest.parent() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o755)
                .create(parent)
                .with_context(|| format!("cannot create {}", parent.display()))?;
        }
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(self.mode)
            .open(dest)
            .with_context(|| format!("cannot create {}", dest.display()))?;
        file.write_all(self.data)
            .with_context(|| format!("cannot write {}", dest.display()))?;
        // The umask may have narrowed the mode; Docker's cache key includes it.
        set_mode(dest, self.mode)
    }
}

/// Set `path`'s permission bits.
///
/// # Errors
/// `path` cannot be changed.
pub fn set_mode(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .with_context(|| format!("cannot set the mode of {}", path.display()))
}

/// Write every embedded file under `dir` into `dest`, keeping its path relative to `dir` and its mode.
///
/// # Errors
/// A file cannot be written, or nothing is embedded under `dir`.
pub fn materialise(dir: &str, dest: &Path) -> Result<()> {
    let mut any = false;
    for (rel, asset) in under(dir) {
        asset.write_to(&dest.join(rel))?;
        any = true;
    }
    anyhow::ensure!(any, "nothing embedded under {dir}");
    Ok(())
}
