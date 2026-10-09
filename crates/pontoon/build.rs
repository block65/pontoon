//! Embeds the files `pontoon build` and `build-kernel` put in Docker build contexts.
//!
//! The stdlib profile (init and layers) and the kernel's Dockerfile live in
//! `assets/`, the guest agent's source in its own crate; the binary carries
//! them so it needs nothing on disk. Modes are recorded as 0644 or 0755 only,
//! so a checkout's umask cannot change Docker's cache keys.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

/// Embedded files: (directory relative to this crate, asset path prefix, trees under it, single files in it).
const SOURCES: [(&str, &str, &[&str], &[&str]); 2] = [
    ("assets", "", &["profiles/stdlib", "kernel"], &[]),
    (
        "../pontoon-agent",
        "agent/",
        &["src"],
        &["Cargo.toml", "Cargo.lock", "Dockerfile"],
    ),
];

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
    let mut assets: Vec<(String, u32, PathBuf)> = Vec::new();
    for (dir, prefix, trees, singles) in SOURCES {
        let root = Path::new(&manifest).join(dir);
        let mut files: Vec<PathBuf> = singles.iter().map(|rel| root.join(rel)).collect();
        for tree in trees {
            let tree = root.join(tree);
            println!("cargo::rerun-if-changed={}", tree.display());
            walk(&tree, &mut files);
        }
        for file in files {
            println!("cargo::rerun-if-changed={}", file.display());
            let rel = file
                .strip_prefix(&root)
                .expect("under its root")
                .to_str()
                .expect("UTF-8 path");
            let mode = std::fs::metadata(&file)
                .unwrap_or_else(|error| panic!("{}: {error}", file.display()))
                .permissions()
                .mode();
            let mode = if mode & 0o111 == 0 { 0o644 } else { 0o755 };
            assets.push((format!("{prefix}{rel}"), mode, file));
        }
    }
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
