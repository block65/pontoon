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

/// Write the EROFS image of the rootfs tar `rootfs` to `image`, through a
/// temporary file renamed into place, so VMs running from the last one keep it.
///
/// # Errors
/// The build context cannot be written, or the Docker build fails.
pub fn build_image(build_dir: &Path, rootfs: &Path, image: &Path) -> Result<()> {
    let work = crate::initrd::TempDir::new(build_dir, ".build-erofs-")?;
    let context = work.path().join("context");
    let out = work.path().join("out");
    std::fs::create_dir(&context)
        .with_context(|| format!("cannot create {}", context.display()))?;
    std::fs::write(context.join("Dockerfile"), DOCKERFILE)?;
    let tar = context.join("rootfs.tar");
    if std::fs::hard_link(rootfs, &tar).is_err() {
        std::fs::copy(rootfs, &tar)
            .with_context(|| format!("cannot copy {} into the build", rootfs.display()))?;
    }
    crate::initrd::docker_build(&["-q"], &crate::initrd::local_output(&out), &context)?;
    std::fs::rename(out.join("root.erofs"), image)
        .with_context(|| format!("the EROFS build left no image for {}", image.display()))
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
        std::fs::rename(&partial, initrd)
            .with_context(|| format!("cannot move {} into place", partial.display()))
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&partial);
    }
    written
}
