//! The guest root's tmpfs cap, and reading a kernel's version to know whether
//! it takes one.

use pontoon::doctor::root_cap_mb;
use pontoon::kernel::version;

#[test]
fn the_root_leaves_the_kernel_and_headroom_but_always_fits_the_image() {
    // 256m, a 40 MB image: 256 - 22 - 15 = 219.
    assert_eq!(root_cap_mb(256, Some(40.0)), 219);
    // 64m with a 40 MB image: the image and its margin win, up to what the kernel leaves.
    assert_eq!(root_cap_mb(64, Some(40.0)), 42);
    assert_eq!(root_cap_mb(64, Some(20.0)), 33);
    // Big VMs keep nearly all of it; an unknown image size still gets a cap.
    assert_eq!(root_cap_mb(8192, Some(75.0)), 8155);
    assert_eq!(root_cap_mb(64, None), 27);
}

/// A bzImage's first bytes: the boot protocol magic and a version string where its pointer says.
fn bzimage(text: &str) -> Vec<u8> {
    let mut image = vec![0_u8; 0x400];
    image[0x202..0x206].copy_from_slice(b"HdrS");
    image[0x20E..0x210].copy_from_slice(&0x100_u16.to_le_bytes());
    image[0x300..0x300 + text.len()].copy_from_slice(text.as_bytes());
    image
}

#[test]
fn a_kernel_says_its_version_in_its_boot_header() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vmlinuz");
    for (text, want) in [
        ("6.19.0 (root@buildkitsandbox) #1 SMP", Some((6, 19))),
        ("6.1.112-1-lts (builder) #1", Some((6, 1))),
        ("5.10.0+ (x)", Some((5, 10))),
        ("garbage", None),
    ] {
        std::fs::write(&path, bzimage(text)).unwrap();
        assert_eq!(version(&path), want, "{text}");
    }
    std::fs::write(&path, vec![0_u8; 0x400]).unwrap();
    assert_eq!(version(&path), None);
    assert_eq!(version(&dir.path().join("missing")), None);
}
