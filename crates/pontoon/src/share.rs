//! Moving files through a VM's 9p share without trusting what the guest left there.
//!
//! The guest can create anything in its share at any time, so the host never
//! follows a link there, never reads a FIFO or device there, and only creates
//! names that do not exist yet.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::Path;

use anyhow::{Context as _, Result, bail};

/// Remove whatever is at `path`, never following a link; a missing entry is fine.
///
/// # Errors
/// The entry exists and cannot be removed.
pub fn remove_entry(path: &Path) -> io::Result<()> {
    let result = match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => std::fs::remove_dir_all(path),
        Ok(_) => std::fs::remove_file(path),
        Err(error) => Err(error),
    };
    match result {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

/// Open a regular file for reading without following a final link and without blocking on a FIFO.
fn open_regular(path: &Path) -> io::Result<(File, u32)> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    Ok((file, meta.mode() & 0o777))
}

/// Copy the host file `src` to the new name `dest` in a share, owned by
/// `owner` when given (the sudo caller, whom QEMU runs as). Any entry already
/// at `dest` is removed first. Returns the file's permission bits.
///
/// # Errors
/// `src` is not a readable regular file, or `dest` cannot be created fresh.
pub fn copy_into(src: &Path, dest: &Path, owner: Option<(u32, u32)>) -> Result<u32> {
    remove_entry(dest).with_context(|| format!("cannot clear {}", dest.display()))?;
    let (mut input, mode) =
        open_regular(src).with_context(|| format!("cannot read {}", src.display()))?;
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(mode)
        .open(dest)
        .with_context(|| format!("cannot create {}", dest.display()))?;
    if let Some((uid, gid)) = owner {
        std::os::unix::fs::fchown(&output, Some(uid), Some(gid))
            .with_context(|| format!("cannot hand {} to uid {uid}", dest.display()))?;
    }
    io::copy(&mut input, &mut output)
        .with_context(|| format!("cannot copy {} into the share", src.display()))?;
    Ok(mode)
}

/// Copy the file the guest left at `src` in its share to `dest` on the host,
/// with the file's permission bits when `dest` is new.
///
/// # Errors
/// The guest left no regular file at `src` (a link, FIFO or directory is
/// refused, not followed or read), or `dest` cannot be written.
pub fn copy_from(src: &Path, dest: &Path) -> Result<()> {
    let (mut input, mode) = match open_regular(src) {
        Ok(opened) => opened,
        Err(error) if error.raw_os_error() == Some(libc::ELOOP) => {
            bail!("the guest left a symbolic link in the share, not a file; refusing it")
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            bail!("the guest left no file in the share")
        }
        Err(error) if error.kind() == io::ErrorKind::InvalidInput => {
            bail!("the guest did not leave a regular file in the share; refusing it")
        }
        Err(error) => {
            return Err(error).with_context(|| format!("cannot read {}", src.display()));
        }
    };
    let mut output = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(dest)
        .with_context(|| format!("cannot write {}", dest.display()))?;
    io::copy(&mut input, &mut output)
        .with_context(|| format!("cannot copy into {}", dest.display()))?;
    Ok(())
}
