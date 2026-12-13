//! A service's disk root (`root: disk`): its image as a read-only EROFS file
//! the VM reads through a virtio disk, rather than an initramfs unpacked into
//! guest RAM.
//!
//! `pontoon build` writes the image with `mkfs.erofs` in a Docker build, as it
//! builds everything else, so the host needs no tools of its own. Every VM of
//! the service opens the one file read-only, so the host's page cache holds
//! one copy of what they read, and each guest only reads in what it uses.
//! The VM boots a small initramfs of the guest agent alone (`/init`), which
//! puts an overlay over the image with its writable layer on the scratch disk,
//! binds the scratch disk's data where `scratch.target` says, and runs the
//! image's own init (`crates/pontoon-agent/src/root.rs`).

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};

use crate::compose::Compose;
use crate::yaml::{Map, Node};

/// The serial QEMU gives the image's disk, by which the guest finds it.
pub const SERIAL: &str = "pontoon-root";
/// The kernel argument naming where the scratch disk's data goes, in place of
/// [`crate::scratch::ARG`]: the boot initramfs mounts the disk, not the init.
pub const SCRATCH_ARG: &str = "root.scratch";
/// The service key, and its two values.
pub const KEY: &str = "root";
pub const DISK: &str = "disk";
pub const RAM: &str = "ram";

/// The Docker build that turns a rootfs tar into an EROFS image: a pinned
/// Debian release's erofs-utils, the tar bound rather than copied into a
/// layer, fixed time and UUID so the same tar makes the same image, and no
/// xattrs, which the initramfs path does not carry either.
const DOCKERFILE: &str = "\
# syntax=docker/dockerfile:1
FROM debian:trixie-slim AS mkfs
RUN apt-get update -qq \\
 && apt-get install -y -qq --no-install-recommends erofs-utils >/dev/null \\
 && rm -rf /var/lib/apt/lists/*
RUN --mount=type=bind,source=rootfs.tar,target=/rootfs.tar \\
    mkdir /out && mkfs.erofs --quiet -x-1 -T0 -U00000000-0000-0000-0000-000000000000 \\
      --tar=f /out/root.erofs /rootfs.tar
FROM scratch
COPY --from=mkfs /out/root.erofs /
";

/// Whether `svc` boots from a disk root.
#[must_use]
pub fn of(svc: &Map) -> bool {
    svc.get(KEY).and_then(Node::as_str) == Some(DISK)
}

/// The image `pontoon build` writes for a disk-root `vm`.
#[must_use]
pub fn image_path(compose: &Compose, vm: &str) -> PathBuf {
    crate::initrd::build_dir(compose).join(format!("root-{vm}.erofs"))
}

/// Where a build directory keeps its EROFS images, each named by the
/// SHA-256 of the rootfs tar it was made from; `root-<vm>.erofs` is a hard
/// link to one. Services whose builds are identical so share one file, on
/// disk and in the host's page cache, and an unchanged image is not made again.
const STORE: &str = "erofs";

/// Link `image` to the EROFS image of the rootfs tar `rootfs`, making it
/// first unless the build directory has one from an identical tar. The link
/// is renamed into place, so VMs running from the last image keep it; images
/// no service links to any more are removed.
///
/// # Errors
/// The tar cannot be read, the Docker build fails, or the image cannot be linked.
pub fn build_image(build_dir: &Path, rootfs: &Path, image: &Path) -> Result<()> {
    let store = build_dir.join(STORE);
    std::fs::create_dir_all(&store)
        .with_context(|| format!("cannot create {}", store.display()))?;
    let stored = store.join(format!("{}.erofs", sha256_hex(rootfs)?));
    if !stored.is_file() {
        let made = make_image(build_dir, rootfs)?;
        std::fs::rename(made.path().join("root.erofs"), &stored)
            .with_context(|| format!("the EROFS build left no image for {}", image.display()))?;
    }
    let mut partial = image.as_os_str().to_owned();
    partial.push(".partial");
    let partial = PathBuf::from(partial);
    let _ = std::fs::remove_file(&partial);
    if std::fs::hard_link(&stored, &partial).is_err() {
        std::fs::copy(&stored, &partial).with_context(|| {
            format!("cannot copy {} to {}", stored.display(), partial.display())
        })?;
    }
    std::fs::rename(&partial, image)
        .with_context(|| format!("cannot move {} into place", partial.display()))?;
    prune(&store);
    Ok(())
}

/// Run `mkfs.erofs` over the rootfs tar `rootfs` in a Docker build; the
/// image is `root.erofs` in the directory returned.
fn make_image(build_dir: &Path, rootfs: &Path) -> Result<crate::initrd::TempDir> {
    let work = crate::initrd::TempDir::new(build_dir, ".build-erofs-")?;
    let context = work.path().join("context");
    std::fs::create_dir(&context)
        .with_context(|| format!("cannot create {}", context.display()))?;
    std::fs::write(context.join("Dockerfile"), DOCKERFILE)?;
    let tar = context.join("rootfs.tar");
    if std::fs::hard_link(rootfs, &tar).is_err() {
        std::fs::copy(rootfs, &tar)
            .with_context(|| format!("cannot copy {} into the build", rootfs.display()))?;
    }
    let out = crate::initrd::TempDir::new(build_dir, ".erofs-out-")?;
    crate::initrd::docker_build(&["-q"], &crate::initrd::local_output(out.path()), &context)?;
    Ok(out)
}

/// The SHA-256 of the file at `path`, in hex.
fn sha256_hex(path: &Path) -> Result<String> {
    use sha2::Digest as _;
    let mut file =
        std::fs::File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
    let mut hasher = sha2::Sha256::new();
    let mut chunk = vec![0_u8; 1 << 20];
    loop {
        let read = std::io::Read::read(&mut file, &mut chunk)
            .with_context(|| format!("cannot read {}", path.display()))?;
        if read == 0 {
            break;
        }
        hasher.update(&chunk[..read]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .fold(String::with_capacity(64), |mut hex, byte| {
            use std::fmt::Write as _;
            let _ = write!(hex, "{byte:02x}");
            hex
        }))
}

/// Remove the images in `store` that no `root-<vm>.erofs` links to: their
/// only link is the store's own. A VM still running from one keeps it open.
fn prune(store: &Path) {
    use std::os::unix::fs::MetadataExt as _;
    let Ok(entries) = std::fs::read_dir(store) else {
        return;
    };
    for entry in entries.flatten() {
        if entry
            .metadata()
            .is_ok_and(|meta| meta.is_file() && meta.nlink() == 1)
        {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// Write the boot initramfs of a disk-root VM, the guest agent at `agent` as
/// its `/init`, gzip-compressed to `initrd` through a temporary file.
///
/// # Errors
/// The agent cannot be read, or the initramfs cannot be written.
pub fn write_boot_initrd(agent: &Path, initrd: &Path) -> Result<()> {
    let binary =
        std::fs::read(agent).with_context(|| format!("cannot read {}", agent.display()))?;
    let mut cpio = Vec::new();
    crate::newc::write_boot(&binary, &mut cpio)?;
    let mut partial = initrd.as_os_str().to_owned();
    partial.push(".partial");
    let partial = PathBuf::from(partial);
    let written = (|| -> Result<()> {
        let file = std::fs::File::create(&partial)
            .with_context(|| format!("cannot create {}", partial.display()))?;
        let mut gzip = std::process::Command::new("gzip")
            .arg("-1")
            .stdin(std::process::Stdio::piped())
            .stdout(file)
            .spawn()
            .context("cannot run gzip")?;
        let fed = gzip
            .stdin
            .take()
            .context("gzip has no stdin")
            .and_then(|mut stdin| Ok(std::io::Write::write_all(&mut stdin, &cpio)?));
        let status = gzip.wait().context("gzip")?;
        anyhow::ensure!(
            status.success(),
            "packing {}: gzip failed ({status})",
            initrd.display()
        );
        fed?;
        crate::initrd::pad_initrd(&partial)?;
        std::fs::rename(&partial, initrd)
            .with_context(|| format!("cannot move {} into place", partial.display()))
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&partial);
    }
    written
}
