//! `pontoon build-kernel`: build the guest kernel from its embedded Dockerfile.

use std::io::Write;
use std::path::PathBuf;

use anyhow::{Context, Result};

use crate::assets::{self, KERNEL_CONTEXT};
use crate::compose::Compose;
use crate::initrd::{TempDir, build_dir, docker_build, local_output};
use crate::yaml::Node;

/// Where the project boots its kernel from: `defaults.kernel`, else `vm/build/vmlinuz` beside pontoon.yml.
#[must_use]
pub fn kernel_path(compose: &Compose) -> PathBuf {
    match compose.defaults.get("kernel").and_then(Node::as_str) {
        Some(kernel) if !kernel.is_empty() => PathBuf::from(kernel),
        _ => build_dir(compose).join("vmlinuz"),
    }
}

/// Build the kernel to [`kernel_path`], its config beside it as `<name>.config`.
///
/// An existing kernel is kept unless `rebuild`; when rebuilding, the old
/// kernel stays in place until the new one is built.
///
/// # Errors
/// The build fails or its output cannot be moved into place.
pub fn build_kernel(compose: &Compose, rebuild: bool, status: &mut impl Write) -> Result<()> {
    let vmlinuz = kernel_path(compose);
    if vmlinuz.exists() && !rebuild {
        writeln!(
            status,
            "build-kernel: using cached kernel {} (use --no-cache to rebuild)",
            vmlinuz.display()
        )?;
        return Ok(());
    }
    let dir = vmlinuz
        .parent()
        .context("the kernel path has no directory")?;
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
    let config = vmlinuz.with_file_name(format!(
        "{}.config",
        vmlinuz.file_name().unwrap_or_default().to_string_lossy()
    ));
    for (built, dest) in [("kernel.config", &config), ("vmlinuz", &vmlinuz)] {
        std::fs::rename(out.join(built), dest)
            .with_context(|| format!("cannot move the built {built} to {}", dest.display()))?;
    }
    writeln!(status, "build-kernel: done → {}", vmlinuz.display())?;
    Ok(())
}
