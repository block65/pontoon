//! A service's scratch disk: a sparse file formatted as an empty filesystem
//! by pontoon itself, so neither the host nor the guest image needs mkfs.
//!
//! The layout is ext2's revision 1 (`sparse_super`, `filetype`, `large_file`)
//! with the `extents` feature, which the guest kernel's ext4 driver mounts and
//! uses for every file it creates. It has no journal, which a disk thrown
//! away with its VM does not need, and no checksums: every group's bitmaps are
//! written, and its inode table is left a hole, which reads as zeroed inodes.
//! A 30 GB disk so takes about 1 MB of writes and of host space until used.
//!
//! The field offsets are ext4's on-disk format (`fs/ext4/ext4.h`).

use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::FileExt as _;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// The block size: 4 KiB, the kernel's page size.
const BLOCK: u64 = 4096;
/// Blocks in a group: as many as one block's bitmap covers.
const BLOCKS_PER_GROUP: u64 = BLOCK * 8;
/// One inode per 16 KiB, as mke2fs's default for a disk this size.
const INODES_PER_GROUP: u32 = 8192;
const INODE_SIZE: u64 = 256;
const INODE_TABLE_BLOCKS: u64 = INODES_PER_GROUP as u64 * INODE_SIZE / BLOCK;
const DESC_SIZE: u64 = 32;
const ROOT_INO: u32 = 2;
const LOST_FOUND_INO: u32 = 11;

/// The smallest disk pontoon formats, in bytes.
pub const MIN_BYTES: u64 = 64 << 20;
/// The largest: 32-bit block numbers at 4 KiB, less a group.
pub const MAX_BYTES: u64 = (u32::MAX as u64 - BLOCKS_PER_GROUP) * BLOCK;

/// The disk's file in the VM's state directory, which is on disk: the
/// runtime directory is usually a tmpfs.
pub const IMAGE: &str = "scratch.img";
/// The serial QEMU gives the disk, by which the guest finds it.
pub const SERIAL: &str = "pontoon-scratch";
/// The kernel argument naming where the guest mounts it.
pub const ARG: &str = "mount.scratch";
/// Who owns the disk's root: the `pontoon` user, uid and gid 1000 on every base.
pub const OWNER: u16 = 1000;

/// A service's scratch disk as validation normalised it: (bytes, guest target).
#[must_use]
pub fn of(svc: &crate::yaml::Map) -> Option<(u64, &str)> {
    let scratch = svc.get("scratch")?.as_map()?;
    let megabytes = crate::validate::parse_memory(scratch.get("size")?.as_str()?)?;
    Some((
        megabytes.checked_mul(1 << 20)?,
        scratch.get("target")?.as_str()?,
    ))
}

/// Remove a scratch disk at `path`, if there is one.
///
/// # Errors
/// It is there and cannot be removed.
pub fn remove(path: &Path) -> io::Result<()> {
    match std::fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// Whether group `group` holds a superblock and descriptor copy: 0, 1 and
/// each power of 3, 5 and 7 (`sparse_super`).
fn has_super(group: u64) -> bool {
    if group <= 1 {
        return true;
    }
    [3, 5, 7].iter().any(|&base| {
        let mut n = base;
        while n < group {
            n *= base;
        }
        n == group
    })
}

/// The geometry of a disk of `bytes`: (blocks, groups, descriptor blocks).
/// A last group too small for its own metadata and some data is dropped.
fn geometry(bytes: u64) -> (u64, u64, u64) {
    let mut blocks = bytes / BLOCK;
    loop {
        let groups = blocks.div_ceil(BLOCKS_PER_GROUP);
        let gdt = (groups * DESC_SIZE).div_ceil(BLOCK);
        let last = blocks - (groups - 1) * BLOCKS_PER_GROUP;
        let overhead = if has_super(groups - 1) { 1 + gdt } else { 0 } + 2 + INODE_TABLE_BLOCKS;
        if groups > 1 && last < overhead + 256 {
            blocks -= last;
            continue;
        }
        return (blocks, groups, gdt);
    }
}

fn put16(buf: &mut [u8], at: usize, value: u16) {
    buf[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn put32(buf: &mut [u8], at: usize, value: u32) {
    buf[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn set_bits(bitmap: &mut [u8], from: u64, to: u64) {
    for bit in from..to {
        bitmap[usize::try_from(bit / 8).unwrap_or_default()] |= 1 << (bit % 8);
    }
}

/// A directory entry: inode, record length, name length, type 2 (directory), name.
fn dirent(buf: &mut [u8], at: usize, inode: u32, rec_len: u16, name: &[u8]) {
    put32(buf, at, inode);
    put16(buf, at + 4, rec_len);
    buf[at + 6] = u8::try_from(name.len()).unwrap_or_default();
    buf[at + 7] = 2;
    buf[at + 8..at + 8 + name.len()].copy_from_slice(name);
}

/// A directory inode of one block at `block`.
fn dir_inode(mode: u16, uid: u16, gid: u16, links: u16, block: u64, now: u32) -> Vec<u8> {
    let mut inode = vec![0_u8; usize::try_from(INODE_SIZE).unwrap_or_default()];
    put16(&mut inode, 0, 0o040_000 | mode);
    put16(&mut inode, 2, uid);
    put32(&mut inode, 4, u32::try_from(BLOCK).unwrap_or_default());
    for at in [8, 12, 16] {
        put32(&mut inode, at, now);
    }
    put16(&mut inode, 24, gid);
    put16(&mut inode, 26, links);
    put32(
        &mut inode,
        28,
        u32::try_from(BLOCK / 512).unwrap_or_default(),
    );
    put32(&mut inode, 40, u32::try_from(block).unwrap_or_default());
    // i_extra_isize: the fixed fields past the first 128 bytes.
    put16(&mut inode, 128, 32);
    inode
}

/// Write an empty filesystem of about `bytes` to a new sparse file at `path`,
/// replacing any file there, with its root directory owned by `uid`:`gid`.
///
/// # Errors
/// `bytes` is outside [`MIN_BYTES`]..=[`MAX_BYTES`], or the file cannot be written.
pub fn format(path: &Path, bytes: u64, uid: u16, gid: u16) -> io::Result<()> {
    if !(MIN_BYTES..=MAX_BYTES).contains(&bytes) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("a scratch disk is {MIN_BYTES} to {MAX_BYTES} bytes, not {bytes}"),
        ));
    }
    let (blocks, groups, gdt) = geometry(bytes);
    let _ = std::fs::remove_file(path);
    let file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.set_len(blocks * BLOCK)?;
    let now = u32::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs()),
    )
    .unwrap_or(u32::MAX);
    write(&file, blocks, groups, gdt, uid, gid, now)?;
    file.sync_all()
}

/// Where group `group`'s block bitmap is: after its superblock and descriptors, if it has them.
fn bitmap_block(group: u64, gdt: u64) -> u64 {
    group * BLOCKS_PER_GROUP + if has_super(group) { 1 + gdt } else { 0 }
}

fn write(
    file: &File,
    blocks: u64,
    groups: u64,
    gdt: u64,
    uid: u16,
    gid: u16,
    now: u32,
) -> io::Result<()> {
    let block_len = usize::try_from(BLOCK).unwrap_or_default();
    let narrow = |value: u64| u32::try_from(value).unwrap_or(u32::MAX);
    let first_data = bitmap_block(0, gdt) + 2 + INODE_TABLE_BLOCKS;
    let (root_block, lost_found_block) = (first_data, first_data + 1);

    let mut descriptors = vec![0_u8; usize::try_from(gdt * BLOCK).unwrap_or_default()];
    let (mut free_blocks, mut free_inodes) = (0_u64, 0_u64);
    for group in 0..groups {
        let start = group * BLOCKS_PER_GROUP;
        let in_group = (blocks - start).min(BLOCKS_PER_GROUP);
        let bitmap = bitmap_block(group, gdt);
        let mut used = bitmap - start + 2 + INODE_TABLE_BLOCKS;
        let mut inodes_used = 0;
        if group == 0 {
            used += 2;
            inodes_used = u64::from(LOST_FOUND_INO);
        }
        let mut block_bitmap = vec![0_u8; block_len];
        set_bits(&mut block_bitmap, 0, used);
        set_bits(&mut block_bitmap, in_group, BLOCKS_PER_GROUP);
        let mut inode_bitmap = vec![0_u8; block_len];
        set_bits(&mut inode_bitmap, 0, inodes_used);
        set_bits(&mut inode_bitmap, u64::from(INODES_PER_GROUP), BLOCK * 8);
        file.write_all_at(&block_bitmap, bitmap * BLOCK)?;
        file.write_all_at(&inode_bitmap, (bitmap + 1) * BLOCK)?;

        let free_here = in_group - used;
        let free_inodes_here = u64::from(INODES_PER_GROUP) - inodes_used;
        free_blocks += free_here;
        free_inodes += free_inodes_here;
        let at = usize::try_from(group * DESC_SIZE).unwrap_or_default();
        put32(&mut descriptors, at, narrow(bitmap));
        put32(&mut descriptors, at + 4, narrow(bitmap + 1));
        put32(&mut descriptors, at + 8, narrow(bitmap + 2));
        put16(
            &mut descriptors,
            at + 12,
            u16::try_from(free_here).unwrap_or(u16::MAX),
        );
        put16(
            &mut descriptors,
            at + 14,
            u16::try_from(free_inodes_here).unwrap_or(u16::MAX),
        );
        put16(&mut descriptors, at + 16, if group == 0 { 2 } else { 0 });
    }

    let mut volume_id = [0_u8; 16];
    crate::random::fill(&mut volume_id)?;
    // A random (version 4) UUID.
    volume_id[6] = (volume_id[6] & 0x0f) | 0x40;
    volume_id[8] = (volume_id[8] & 0x3f) | 0x80;
    let mut sb = vec![0_u8; 1024];
    put32(&mut sb, 0, narrow(groups * u64::from(INODES_PER_GROUP)));
    put32(&mut sb, 4, narrow(blocks));
    put32(&mut sb, 12, narrow(free_blocks));
    put32(&mut sb, 16, narrow(free_inodes));
    put32(&mut sb, 24, 2); // log2(block size) - 10
    put32(&mut sb, 28, 2);
    put32(&mut sb, 32, narrow(BLOCKS_PER_GROUP));
    put32(&mut sb, 36, narrow(BLOCKS_PER_GROUP));
    put32(&mut sb, 40, INODES_PER_GROUP);
    put32(&mut sb, 48, now);
    put16(&mut sb, 54, u16::MAX); // no mount-count check
    put16(&mut sb, 56, 0xEF53);
    put16(&mut sb, 58, 1); // clean
    put16(&mut sb, 60, 1); // continue on errors
    put32(&mut sb, 64, now);
    put32(&mut sb, 76, 1); // dynamic revision
    put32(&mut sb, 84, LOST_FOUND_INO);
    put16(&mut sb, 88, u16::try_from(INODE_SIZE).unwrap_or_default());
    put32(&mut sb, 96, 0x2 | 0x40); // incompat: filetype, extents
    put32(&mut sb, 100, 0x1 | 0x2); // ro_compat: sparse_super, large_file
    sb[104..120].copy_from_slice(&volume_id);
    sb[120..127].copy_from_slice(b"scratch");
    put32(&mut sb, 0x108, now); // s_mkfs_time
    for group in (0..groups).filter(|&group| has_super(group)) {
        put16(&mut sb, 90, u16::try_from(group).unwrap_or(u16::MAX));
        let start = group * BLOCKS_PER_GROUP * BLOCK;
        // Group 0's superblock is 1 KiB in, past the boot sector; the others start their group.
        file.write_all_at(&sb, if group == 0 { 1024 } else { start })?;
        file.write_all_at(&descriptors, start + BLOCK)?;
    }

    let table = (bitmap_block(0, gdt) + 2) * BLOCK;
    let root = dir_inode(0o755, uid, gid, 3, root_block, now);
    let lost_found = dir_inode(0o700, 0, 0, 2, lost_found_block, now);
    file.write_all_at(&root, table + u64::from(ROOT_INO - 1) * INODE_SIZE)?;
    file.write_all_at(
        &lost_found,
        table + u64::from(LOST_FOUND_INO - 1) * INODE_SIZE,
    )?;

    let rest = u16::try_from(BLOCK).unwrap_or_default();
    let mut dir = vec![0_u8; block_len];
    dirent(&mut dir, 0, ROOT_INO, 12, b".");
    dirent(&mut dir, 12, ROOT_INO, 12, b"..");
    dirent(&mut dir, 24, LOST_FOUND_INO, rest - 24, b"lost+found");
    file.write_all_at(&dir, root_block * BLOCK)?;
    let mut dir = vec![0_u8; block_len];
    dirent(&mut dir, 0, LOST_FOUND_INO, 12, b".");
    dirent(&mut dir, 12, ROOT_INO, rest - 12, b"..");
    file.write_all_at(&dir, lost_found_block * BLOCK)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backups_sit_in_groups_0_1_and_powers_of_3_5_and_7() {
        let with: Vec<u64> = (0..60).filter(|&g| has_super(g)).collect();
        assert_eq!(with, [0, 1, 3, 5, 7, 9, 25, 27, 49]);
    }

    #[test]
    fn a_last_group_too_small_for_its_metadata_is_dropped() {
        let (blocks, groups, gdt) = geometry(MIN_BYTES);
        assert_eq!((blocks, groups, gdt), (16384, 1, 1));
        let (blocks, groups, _) = geometry(BLOCKS_PER_GROUP * BLOCK + 100 * BLOCK);
        assert_eq!((blocks, groups), (BLOCKS_PER_GROUP, 1));
        let (blocks, groups, gdt) = geometry(30 << 30);
        assert_eq!((blocks, groups, gdt), (7_864_320, 240, 2));
    }
}
