//! Scratch and volume disks as e2fsprogs reads them: `e2fsck` finds nothing
//! to fix, the root directory is the given owner's, and a volume's journal is
//! one e2fsprogs accepts. Skipped where the host has no e2fsprogs; pontoon
//! itself never needs it.

use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::process::Command;

use pontoon::scratch::{Kind, MAX_BYTES, MIN_BYTES, format};

fn tool(name: &str) -> Option<String> {
    ["/usr/sbin", "/sbin", "/usr/bin", "/bin"]
        .iter()
        .map(|dir| format!("{dir}/{name}"))
        .find(|path| Path::new(path).exists())
}

#[test]
fn e2fsck_finds_nothing_to_fix_at_any_size() {
    let (Some(e2fsck), Some(debugfs), Some(dumpe2fs)) =
        (tool("e2fsck"), tool("debugfs"), tool("dumpe2fs"))
    else {
        println!("skipped: no e2fsprogs on this host");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("scratch.img");
    // One group, a group and a sliver (dropped), several groups past the
    // backup at 3, and 30 GB: 240 groups, two descriptor blocks.
    let sizes = [MIN_BYTES, (128 << 20) + (400 << 10), 1_000 << 20, 30 << 30];
    for (kind, bytes) in [Kind::Scratch, Kind::Volume]
        .into_iter()
        .flat_map(|kind| sizes.map(|bytes| (kind, bytes)))
    {
        // A volume's image is never replaced: only made where none is.
        let _ = std::fs::remove_file(&path);
        format(&path, bytes, 1000, 1000, kind).unwrap();
        if kind == Kind::Volume {
            assert!(format(&path, bytes, 1000, 1000, kind).is_err());
        }
        let fsck = Command::new(&e2fsck)
            .args(["-fn"])
            .arg(&path)
            .output()
            .unwrap();
        assert!(
            fsck.status.success(),
            "{kind:?} {bytes} bytes: e2fsck exited {}:\n{}{}",
            fsck.status,
            String::from_utf8_lossy(&fsck.stdout),
            String::from_utf8_lossy(&fsck.stderr)
        );
        let stat = Command::new(&debugfs)
            .args(["-R", "stat /"])
            .arg(&path)
            .output()
            .unwrap();
        let stat = String::from_utf8_lossy(&stat.stdout);
        assert!(stat.contains("User:  1000   Group:  1000"), "{stat}");
        let header = Command::new(&dumpe2fs)
            .arg("-h")
            .arg(&path)
            .output()
            .unwrap();
        let header = String::from_utf8_lossy(&header.stdout);
        assert!(header.contains("dir_index"), "{kind:?} {bytes}: {header}");
        assert_eq!(
            header.contains("has_journal") && header.contains("Journal start:            0"),
            kind == Kind::Volume,
            "{kind:?} {bytes}: {header}"
        );
        // Sparse: a few MB at most are written whatever the size; the journal is a hole.
        let written = std::fs::metadata(&path).unwrap().blocks() * 512;
        assert!(written < 4 << 20, "{kind:?} {bytes} bytes wrote {written}");
    }
}

#[test]
fn sizes_outside_the_range_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("scratch.img");
    for bytes in [MIN_BYTES - 1, MAX_BYTES + 1] {
        let error = format(&path, bytes, 1000, 1000, Kind::Scratch).unwrap_err();
        assert!(error.to_string().contains("a pontoon disk is"), "{error}");
        assert!(!path.exists());
    }
}
