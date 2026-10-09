//! Embeds the files `pontoon build` and `build-kernel` put in Docker build contexts.
//!
//! The stdlib profile (init and layers), the kernel's Dockerfile and the guest
//! agent's source live beside the Python package; the binary carries them so
//! it needs nothing on disk. Modes are recorded as 0644 or 0755 only, so a
//! checkout's umask cannot change Docker's cache keys.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

/// Trees embedded whole, relative to the package directory.
const TREES: [&str; 3] = ["profiles/stdlib", "kernel", "agent/src"];
/// Single files embedded, relative to the package directory.
const FILES: [&str; 3] = ["agent/Cargo.toml", "agent/Cargo.lock", "agent/Dockerfile"];

fn walk(dir: &Path, found: &mut Vec<PathBuf>) {
    let entries =
        std::fs::read_dir(dir).unwrap_or_else(|error| panic!("{}: {error}", dir.display()));
    for entry in entries {
        let path = entry.expect("directory entry").path();
        if path.is_dir() {
            walk(&path, found);
        } else {
            found.push(path);
        }
    }
}

fn main() {
    use std::os::unix::fs::PermissionsExt as _;

    let manifest = std::env::var("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR");
    let package = Path::new(&manifest).join("../../pontoon");
    let mut files: Vec<PathBuf> = FILES.iter().map(|rel| package.join(rel)).collect();
    for tree in TREES {
        let dir = package.join(tree);
        println!("cargo::rerun-if-changed={}", dir.display());
        walk(&dir, &mut files);
    }
    let mut assets: Vec<(String, u32, PathBuf)> = files
        .into_iter()
        .map(|file| {
            println!("cargo::rerun-if-changed={}", file.display());
            let rel = file
                .strip_prefix(&package)
                .expect("under the package")
                .to_str()
                .expect("UTF-8 path")
                .to_owned();
            let mode = std::fs::metadata(&file)
                .unwrap_or_else(|error| panic!("{}: {error}", file.display()))
                .permissions()
                .mode();
            (rel, if mode & 0o111 == 0 { 0o644 } else { 0o755 }, file)
        })
        .collect();
    assets.sort();

    let mut out = String::from("&[\n");
    for (rel, mode, file) in &assets {
        writeln!(
            out,
            "    Asset {{ path: {rel:?}, mode: {mode:#o}, data: include_bytes!({:?}) }},",
            file.display().to_string()
        )
        .expect("String write");
    }
    out.push_str("]\n");
    let dest = Path::new(&std::env::var("OUT_DIR").expect("cargo sets OUT_DIR")).join("assets.rs");
    std::fs::write(dest, out).expect("write assets.rs");
}
