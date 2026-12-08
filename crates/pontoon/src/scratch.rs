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
//! A volume's disk, which outlives its VMs, takes a journal as well (an
//! inode of contiguous blocks in group 0, its jbd2 superblock marking it
//! empty), so a VM killed mid-write leaves a filesystem the kernel recovers
//! at the next mount. Directories past one block are indexed (`dir_index`).
//!
//! The field offsets are ext4's on-disk format (`fs/ext4/ext4.h`) and jbd2's
//! (`include/linux/jbd2.h`), whose fields are big-endian.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::{FileExt as _, OpenOptionsExt as _};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// The block size: 4 KiB, the kernel's page size.
const BLOCK: u64 = 4096;
/// Blocks in a group: as many as one block's bitmap covers.
const BLOCKS_PER_GROUP: u64 = BLOCK * 8;
/// One inode per 16 KiB, as mke2fs's default for a disk this size.
const INODES_PER_GROUP: u32 = 8192;
/// A volume's: one per 8 KiB, since a cache of small files runs out of
/// inodes, and fails with ENOSPC while df shows space, before blocks.
const VOLUME_INODES_PER_GROUP: u32 = 16_384;
const INODE_SIZE: u64 = 256;
const DESC_SIZE: u64 = 32;
const ROOT_INO: u32 = 2;
const JOURNAL_INO: u32 = 8;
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

/// The inode table's blocks in each group, for `inodes` a group.
fn table_blocks(inodes: u32) -> u64 {
    u64::from(inodes) * INODE_SIZE / BLOCK
}

/// The geometry of a disk of `bytes` with `inodes` a group: (blocks,
/// groups, descriptor blocks). A last group too small for its own metadata
/// and some data is dropped.
fn geometry(bytes: u64, inodes: u32) -> (u64, u64, u64) {
    let mut blocks = bytes / BLOCK;
    loop {
        let groups = blocks.div_ceil(BLOCKS_PER_GROUP);
        let gdt = (groups * DESC_SIZE).div_ceil(BLOCK);
        let last = blocks - (groups - 1) * BLOCKS_PER_GROUP;
        let overhead = if has_super(groups - 1) { 1 + gdt } else { 0 } + 2 + table_blocks(inodes);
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

/// What a formatted disk is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Thrown away with its VM: no journal.
    Scratch,
    /// Kept across boots: journaled.
    Volume,
}

/// The journal's blocks for a disk of `blocks`: mke2fs's defaults, capped at
/// 64 MiB, so it fits in group 0 after the metadata and root directories.
fn journal_blocks(blocks: u64) -> u64 {
    match blocks {
        0..32_768 => 1024,
        32_768..262_144 => 4096,
        262_144..524_288 => 8192,
        _ => 16_384,
    }
}

/// The length of the image [`format`] writes for `bytes` of `kind`: whole
/// blocks, less a last group too small to keep.
#[must_use]
pub fn image_len(bytes: u64, kind: Kind) -> u64 {
    geometry(bytes, inodes_per_group(kind)).0 * BLOCK
}

const fn inodes_per_group(kind: Kind) -> u32 {
    match kind {
        Kind::Scratch => INODES_PER_GROUP,
        Kind::Volume => VOLUME_INODES_PER_GROUP,
    }
}

/// Write scratch disk of about `bytes` at `path`, its root the `pontoon` user's.
///
/// # Errors
/// As [`format`].
pub fn format_scratch(path: &Path, bytes: u64) -> io::Result<()> {
    format(path, bytes, OWNER, OWNER, Kind::Scratch)
}

/// Write an empty filesystem of about `bytes` to a new sparse file at `path`,
/// replacing any file there, with its root directory owned by `uid`:`gid`.
///
/// # Errors
/// `bytes` is outside [`MIN_BYTES`]..=[`MAX_BYTES`], or the file cannot be written.
pub fn format(path: &Path, bytes: u64, uid: u16, gid: u16, kind: Kind) -> io::Result<()> {
    if !(MIN_BYTES..=MAX_BYTES).contains(&bytes) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("a pontoon disk is {MIN_BYTES} to {MAX_BYTES} bytes, not {bytes}"),
        ));
    }
    let inodes = inodes_per_group(kind);
    let (blocks, groups, gdt) = geometry(bytes, inodes);
    // A volume's image holds data: never replaced.
    if kind == Kind::Scratch {
        let _ = std::fs::remove_file(path);
    }
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.set_len(blocks * BLOCK)?;
    let now = u32::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs()),
    )
    .unwrap_or(u32::MAX);
    let journal = match kind {
        Kind::Scratch => 0,
        Kind::Volume => journal_blocks(blocks),
    };
    let geometry = Geometry {
        blocks,
        groups,
        gdt,
        inodes,
        journal,
    };
    write(&file, &geometry, uid, gid, now)?;
    file.sync_all()
}

/// A disk's layout: its blocks, groups and descriptor blocks, inodes a
/// group, and its journal's blocks, 0 for none.
struct Geometry {
    blocks: u64,
    groups: u64,
    gdt: u64,
    inodes: u32,
    journal: u64,
}

/// Where group `group`'s block bitmap is: after its superblock and descriptors, if it has them.
fn bitmap_block(group: u64, gdt: u64) -> u64 {
    group * BLOCKS_PER_GROUP + if has_super(group) { 1 + gdt } else { 0 }
}

/// A regular file's inode over `len` contiguous blocks from `start`, in one extent.
fn extent_inode(mode: u16, start: u64, len: u64, now: u32) -> Vec<u8> {
    let narrow = |value: u64| u32::try_from(value).unwrap_or(u32::MAX);
    let mut inode = vec![0_u8; usize::try_from(INODE_SIZE).unwrap_or_default()];
    put16(&mut inode, 0, 0o100_000 | mode);
    put32(&mut inode, 4, narrow(len * BLOCK));
    for at in [8, 12, 16] {
        put32(&mut inode, at, now);
    }
    put16(&mut inode, 26, 1);
    put32(&mut inode, 28, narrow(len * (BLOCK / 512)));
    put32(&mut inode, 32, 0x8_0000); // EXT4_EXTENTS_FL
    // i_block: the extent header (magic, entries, max, depth), then the extent
    // (first logical block, length, start's high 16 bits, its low 32).
    put16(&mut inode, 40, 0xF30A);
    put16(&mut inode, 42, 1);
    put16(&mut inode, 44, 4);
    put32(&mut inode, 52, 0);
    put16(&mut inode, 56, u16::try_from(len).unwrap_or(u16::MAX));
    put32(&mut inode, 60, narrow(start));
    put16(&mut inode, 128, 32);
    inode
}

/// The journal's jbd2 superblock, version 2, for a journal of `len` blocks
/// that nothing has written to: `s_start` 0 marks it empty, so the kernel
/// replays nothing and starts at sequence 1.
fn journal_superblock(len: u64, volume_id: &[u8; 16]) -> Vec<u8> {
    let mut jsb = vec![0_u8; usize::try_from(BLOCK).unwrap_or_default()];
    let mut be32 = |at: usize, value: u32| jsb[at..at + 4].copy_from_slice(&value.to_be_bytes());
    be32(0x00, 0xC03B_3998); // h_magic
    be32(0x04, 4); // h_blocktype: superblock v2
    be32(0x0C, u32::try_from(BLOCK).unwrap_or_default()); // s_blocksize
    be32(0x10, u32::try_from(len).unwrap_or(u32::MAX)); // s_maxlen
    be32(0x14, 1); // s_first: the log starts after this block
    be32(0x18, 1); // s_sequence
    be32(0x40, 1); // s_nr_users: this filesystem
    jsb[0x30..0x40].copy_from_slice(volume_id);
    jsb
}

/// Superblock `sb`'s features, label and directory hashing, for a disk with
/// a journal or without.
fn set_features(sb: &mut [u8], journaled: bool) -> io::Result<()> {
    // compat: dir_index, and has_journal with a journal.
    put32(sb, 92, 0x20 | if journaled { 0x4 } else { 0 });
    put32(sb, 96, 0x2 | 0x40); // incompat: filetype, extents
    put32(sb, 100, 0x1 | 0x2); // ro_compat: sparse_super, large_file
    let label: &[u8] = if journaled { b"volume" } else { b"scratch" };
    sb[120..120 + label.len()].copy_from_slice(label);
    sb[0xEC..0xFC].copy_from_slice(&random_uuid()?); // s_hash_seed, a UUID as mke2fs's
    sb[0xFC] = 1; // s_def_hash_version: half_md4, as mke2fs
    Ok(())
}

/// A random (version 4) UUID.
fn random_uuid() -> io::Result<[u8; 16]> {
    let mut uuid = [0_u8; 16];
    crate::random::fill(&mut uuid)?;
    uuid[6] = (uuid[6] & 0x0f) | 0x40;
    uuid[8] = (uuid[8] & 0x3f) | 0x80;
    Ok(uuid)
}

/// Point superblock `sb` at the journal, inode `journal_inode` of `len` blocks.
fn name_journal(sb: &mut [u8], journal_inode: &[u8], len: u64) {
    put32(sb, 0xE0, JOURNAL_INO); // s_journal_inum
    // s_jnl_blocks: a backup of the journal inode's i_block and size.
    sb[0xFD] = 1;
    sb[0x10C..0x10C + 60].copy_from_slice(&journal_inode[40..100]);
    put32(
        sb,
        0x10C + 64,
        u32::try_from(len * BLOCK).unwrap_or(u32::MAX),
    );
}

fn write(file: &File, geometry: &Geometry, uid: u16, gid: u16, now: u32) -> io::Result<()> {
    let &Geometry {
        blocks,
        groups,
        gdt,
        inodes,
        journal,
    } = geometry;
    let table_len = table_blocks(inodes);
    let block_len = usize::try_from(BLOCK).unwrap_or_default();
    let narrow = |value: u64| u32::try_from(value).unwrap_or(u32::MAX);
    let first_data = bitmap_block(0, gdt) + 2 + table_len;
    let (root_block, lost_found_block) = (first_data, first_data + 1);
    let journal_start = lost_found_block + 1;

    let mut descriptors = vec![0_u8; usize::try_from(gdt * BLOCK).unwrap_or_default()];
    let (mut free_blocks, mut free_inodes) = (0_u64, 0_u64);
    for group in 0..groups {
        let start = group * BLOCKS_PER_GROUP;
        let in_group = (blocks - start).min(BLOCKS_PER_GROUP);
        let bitmap = bitmap_block(group, gdt);
        let mut used = bitmap - start + 2 + table_len;
        let mut inodes_used = 0;
        if group == 0 {
            used += 2 + journal;
            inodes_used = u64::from(LOST_FOUND_INO);
        }
        let mut block_bitmap = vec![0_u8; block_len];
        set_bits(&mut block_bitmap, 0, used);
        set_bits(&mut block_bitmap, in_group, BLOCKS_PER_GROUP);
        let mut inode_bitmap = vec![0_u8; block_len];
        set_bits(&mut inode_bitmap, 0, inodes_used);
        set_bits(&mut inode_bitmap, u64::from(inodes), BLOCK * 8);
        file.write_all_at(&block_bitmap, bitmap * BLOCK)?;
        file.write_all_at(&inode_bitmap, (bitmap + 1) * BLOCK)?;

        let free_here = in_group - used;
        let free_inodes_here = u64::from(inodes) - inodes_used;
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

    let volume_id = random_uuid()?;
    let mut sb = vec![0_u8; 1024];
    put32(&mut sb, 0, narrow(groups * u64::from(inodes)));
    put32(&mut sb, 4, narrow(blocks));
    put32(&mut sb, 12, narrow(free_blocks));
    put32(&mut sb, 16, narrow(free_inodes));
    put32(&mut sb, 24, 2); // log2(block size) - 10
    put32(&mut sb, 28, 2);
    put32(&mut sb, 32, narrow(BLOCKS_PER_GROUP));
    put32(&mut sb, 36, narrow(BLOCKS_PER_GROUP));
    put32(&mut sb, 40, inodes);
    put32(&mut sb, 48, now);
    put16(&mut sb, 54, u16::MAX); // no mount-count check
    put16(&mut sb, 56, 0xEF53);
    put16(&mut sb, 58, 1); // clean
    // On errors: a volume, which nothing in the guest can fsck, goes
    // read-only; a scratch disk, gone at the next boot, continues.
    put16(&mut sb, 60, if journal > 0 { 2 } else { 1 });
    put32(&mut sb, 64, now);
    put32(&mut sb, 76, 1); // dynamic revision
    put32(&mut sb, 84, LOST_FOUND_INO);
    put16(&mut sb, 88, u16::try_from(INODE_SIZE).unwrap_or_default());
    sb[104..120].copy_from_slice(&volume_id);
    set_features(&mut sb, journal > 0)?;
    put32(&mut sb, 0x108, now); // s_mkfs_time
    let journal_inode = extent_inode(0o600, journal_start, journal, now);
    if journal > 0 {
        name_journal(&mut sb, &journal_inode, journal);
    }
    for group in (0..groups).filter(|&group| has_super(group)) {
        put16(&mut sb, 90, u16::try_from(group).unwrap_or(u16::MAX));
        let start = group * BLOCKS_PER_GROUP * BLOCK;
        // Group 0's superblock is 1 KiB in, past the boot sector; the others start their group.
        file.write_all_at(&sb, if group == 0 { 1024 } else { start })?;
        file.write_all_at(&descriptors, start + BLOCK)?;
    }

    let table = (bitmap_block(0, gdt) + 2) * BLOCK;
    let inode_at = |ino: u32| table + u64::from(ino - 1) * INODE_SIZE;
    let root = dir_inode(0o755, uid, gid, 3, root_block, now);
    let lost_found = dir_inode(0o700, 0, 0, 2, lost_found_block, now);
    file.write_all_at(&root, inode_at(ROOT_INO))?;
    file.write_all_at(&lost_found, inode_at(LOST_FOUND_INO))?;
    if journal > 0 {
        file.write_all_at(&journal_inode, inode_at(JOURNAL_INO))?;
        let jsb = journal_superblock(journal, &volume_id);
        file.write_all_at(&jsb, journal_start * BLOCK)?;
    }
    write_root_dirs(file, root_block, lost_found_block)
}

/// The root directory's block, holding `.`, `..` and `lost+found`, and lost+found's.
fn write_root_dirs(file: &File, root_block: u64, lost_found_block: u64) -> io::Result<()> {
    let block_len = usize::try_from(BLOCK).unwrap_or_default();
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
        let (blocks, groups, gdt) = geometry(MIN_BYTES, INODES_PER_GROUP);
        assert_eq!((blocks, groups, gdt), (16384, 1, 1));
        let (blocks, groups, _) =
            geometry(BLOCKS_PER_GROUP * BLOCK + 100 * BLOCK, INODES_PER_GROUP);
        assert_eq!((blocks, groups), (BLOCKS_PER_GROUP, 1));
        let (blocks, groups, gdt) = geometry(30 << 30, INODES_PER_GROUP);
        assert_eq!((blocks, groups, gdt), (7_864_320, 240, 2));
    }

    #[test]
    fn a_volume_has_a_journal_of_contiguous_blocks_marked_empty() {
        let dir = tempfile::tempdir().unwrap();
        let image = dir.path().join("disk.img");
        format(&image, 1 << 30, OWNER, OWNER, Kind::Volume).unwrap();
        let disk = std::fs::read(&image).unwrap();
        let le32 = |at: usize| u32::from_le_bytes(disk[at..at + 4].try_into().unwrap());
        let sb = 1024;
        assert_eq!(le32(sb + 92) & 0x4, 0x4, "has_journal");
        assert_eq!(le32(sb + 0xE0), JOURNAL_INO);
        // The journal inode's one extent, from the table in group 0.
        let table = usize::try_from(le32(4096 + 8)).unwrap() * 4096;
        let inode = table + usize::try_from(JOURNAL_INO - 1).unwrap() * 256;
        let len = u16::from_le_bytes(disk[inode + 56..inode + 58].try_into().unwrap());
        assert_eq!(u64::from(len), journal_blocks(262_144));
        let start = usize::try_from(le32(inode + 60)).unwrap() * 4096;
        let be32 = |at: usize| u32::from_be_bytes(disk[at..at + 4].try_into().unwrap());
        assert_eq!(be32(start), 0xC03B_3998);
        assert_eq!(be32(start + 0x10), u32::from(len));
        assert_eq!(be32(start + 0x1C), 0, "nothing to replay");
        assert_eq!(&disk[start + 0x30..start + 0x40], &disk[sb + 104..sb + 120]);
    }
}
