//! Embeds the files `pontoon build` and `build-kernel` put in Docker build contexts,
//! and the git commit the binary is built from.
//!
//! The stdlib profile (init and layers) and the kernel's Dockerfile live in
//! `assets/`, the guest agent's and the export proxy's sources in their own
//! crates; the binary carries them so it needs nothing on disk. Modes are recorded as 0644 or 0755 only,
//! so a checkout's umask cannot change Docker's cache keys.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

/// Embedded files: (directory relative to this crate, asset path prefix, trees under it, single files in it).
const SOURCES: [(&str, &str, &[&str], &[&str]); 3] = [
    ("assets", "", &["profiles/stdlib", "kernel"], &[]),
    (
        "../pontoon-agent",
        "agent/",
        &["src"],
        &["Cargo.toml", "Cargo.lock", "Dockerfile"],
    ),
    (
        "../pontoon-proxy",
        "proxy/",
        // Its protocol crate too, without what a build there leaves behind.
        &["src", "proto/src"],
        &["Cargo.toml", "Cargo.lock", "Dockerfile", "proto/Cargo.toml"],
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

/// Runs git in this crate's directory; `None` when git is missing, this is not a checkout, or it fails.
fn git(manifest: &str, args: &[&str]) -> Option<String> {
    let out = std::process::Command::new("git")
        .args(["-C", manifest, "--no-optional-locks"])
        .args(args)
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

/// Sets `PONTOON_VERSION` to the package version, with the commit when built from a checkout,
/// so two builds of one release can be told apart.
fn version(manifest: &str) {
    let package = std::env::var("CARGO_PKG_VERSION").expect("cargo sets CARGO_PKG_VERSION");
    let commit = git(manifest, &["rev-parse", "--short=12", "HEAD"]);
    let version = match &commit {
        Some(commit) => {
            let dirty = git(manifest, &["status", "--porcelain"]).is_some_and(|s| !s.is_empty());
            format!("{package} ({commit}{})", if dirty { "-dirty" } else { "" })
        }
        None => package,
    };
    println!("cargo::rustc-env=PONTOON_VERSION={version}");
    if commit.is_none() {
        return;
    }
    // A watched path that does not exist reruns this script on every build, so watch only what is there.
    let path = |args: &[&str]| {
        git(manifest, args)
            .map(PathBuf::from)
            .filter(|p| p.exists())
    };
    let watch = |path: Option<PathBuf>| {
        if let Some(path) = path {
            println!("cargo::rerun-if-changed={}", path.display());
        }
    };
    watch(path(&[
        "rev-parse",
        "--path-format=absolute",
        "--git-path",
        "HEAD",
    ]));
    watch(path(&[
        "rev-parse",
        "--path-format=absolute",
        "--git-path",
        "index",
    ]));
    watch(path(&[
        "rev-parse",
        "--path-format=absolute",
        "--git-path",
        "packed-refs",
    ]));
    if let Some(head) = git(manifest, &["symbolic-ref", "-q", "HEAD"]) {
        watch(path(&[
            "rev-parse",
            "--path-format=absolute",
            "--git-path",
            &head,
        ]));
    }
    // Unstaged edits leave the index alone, so the crate's own sources mark the tree dirty too.
    watch(Some(Path::new(manifest).join("src")));
}

fn main() {
    use std::os::unix::fs::PermissionsExt as _;

    let manifest = std::env::var("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR");
    version(&manifest);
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
