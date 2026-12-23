//! Repack a tar archive as a newc cpio, the format the kernel unpacks an initramfs from, keeping each entry's owner and mode.

use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom, Write};

use anyhow::{Context, Result, bail};

const BLOCK: u64 = 512;
type Header = [u8; 512];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    File,
    HardLink,
    Symlink,
    Char,
    Block,
    Dir,
    Fifo,
}

impl Kind {
    const fn type_bits(self) -> u32 {
        match self {
            Self::File | Self::HardLink => libc::S_IFREG,
            Self::Symlink => libc::S_IFLNK,
            Self::Char => libc::S_IFCHR,
            Self::Block => libc::S_IFBLK,
            Self::Dir => libc::S_IFDIR,
            Self::Fifo => libc::S_IFIFO,
        }
    }
}

#[derive(Debug)]
struct Entry {
    name: Vec<u8>,
    kind: Kind,
    perm: u32,
    uid: u64,
    gid: u64,
    mtime: u64,
    /// Where the entry's data starts in the tar, and how long it is.
    offset: u64,
    size: u64,
    /// A symlink's target, or the earlier entry a hard link names.
    link: Vec<u8>,
    dev: (u64, u64),
}

/// Write `tar` to `out` as a newc cpio.
///
/// Hard links share an inode, the data carried by the last of them as GNU
/// cpio writes it; the kernel accepts it there.
///
/// # Errors
/// `tar` is not a tar archive this reads, an entry does not fit newc, or a write fails.
pub fn tar_to_newc(tar: &mut (impl Read + Seek), out: &mut impl Write) -> Result<()> {
    let mut entries = read_entries(tar)?;
    copy_linked_symlinks(&mut entries);
    // Each entry's inode; a hard link takes its target's.
    let mut inos = Vec::with_capacity(entries.len());
    let mut by_name: HashMap<&[u8], u32> = HashMap::new();
    // Per inode: link count, the entry that carries its data, and the last entry.
    let mut nlink: Vec<u32> = vec![0];
    let mut data_of: Vec<usize> = vec![0];
    let mut last: Vec<usize> = vec![0];
    for (index, entry) in entries.iter().enumerate() {
        let ino = if entry.kind == Kind::HardLink {
            let Some(&ino) = by_name.get(entry.link.as_slice()) else {
                bail!(
                    "{} links to {}, which is no earlier file",
                    String::from_utf8_lossy(&entry.name),
                    String::from_utf8_lossy(&entry.link)
                );
            };
            nlink[ino as usize] += 1;
            last[ino as usize] = index;
            ino
        } else {
            let ino = u32::try_from(nlink.len()).context("too many entries for newc")?;
            nlink.push(1);
            data_of.push(index);
            last.push(index);
            ino
        };
        if matches!(entry.kind, Kind::File | Kind::HardLink) {
            by_name.insert(&entry.name, ino);
        }
        inos.push(ino);
    }

    // The export carries no root entry, and the guest's / must be 0755.
    NewcHeader {
        mode: libc::S_IFDIR | 0o755,
        ..NewcHeader::named(b".")
    }
    .write(out)?;
    for ((at, entry), &ino) in entries.iter().enumerate().zip(&inos) {
        let index = ino as usize;
        let header = NewcHeader {
            ino,
            mode: entry.kind.type_bits() | entry.perm,
            owner: (entry.uid, entry.gid),
            mtime: entry.mtime,
            ..NewcHeader::named(&entry.name)
        };
        match entry.kind {
            Kind::File | Kind::HardLink => {
                let source = &entries[data_of[index]];
                let carries = at == last[index];
                let size = if carries { source.size } else { 0 };
                NewcHeader {
                    nlink: nlink[index],
                    size,
                    ..header
                }
                .write(out)?;
                if carries {
                    tar.seek(SeekFrom::Start(source.offset))?;
                    let copied = std::io::copy(&mut tar.by_ref().take(source.size), out)?;
                    if copied != source.size {
                        bail!(
                            "the tar ends inside {}",
                            String::from_utf8_lossy(&source.name)
                        );
                    }
                    pad(out, source.size)?;
                }
            }
            Kind::Symlink => {
                let size = entry.link.len() as u64;
                NewcHeader { size, ..header }.write(out)?;
                out.write_all(&entry.link)?;
                pad(out, size)?;
            }
            Kind::Char | Kind::Block | Kind::Dir | Kind::Fifo => {
                let rdev = if matches!(entry.kind, Kind::Char | Kind::Block) {
                    entry.dev
                } else {
                    (0, 0)
                };
                NewcHeader { rdev, ..header }.write(out)?;
            }
        }
    }
    NewcHeader::named(b"TRAILER!!!").write(out)?;
    Ok(())
}

/// Make each hard link to a symlink a symlink with the same target: the
/// kernel's unpacker links regular files only, and would write the link as
/// an empty symlink.
fn copy_linked_symlinks(entries: &mut [Entry]) {
    // Each name's target while the last entry of that name is a symlink.
    let mut targets: HashMap<Vec<u8>, Vec<u8>> = HashMap::new();
    for entry in entries {
        if entry.kind == Kind::HardLink
            && let Some(target) = targets.get(&entry.link)
        {
            entry.kind = Kind::Symlink;
            entry.link.clone_from(target);
        }
        if entry.kind == Kind::Symlink {
            targets.insert(entry.name.clone(), entry.link.clone());
        } else {
            targets.remove(&entry.name);
        }
    }
}

/// The boot initramfs of a disk-root VM ([`crate::diskroot`]): `binary`, the
/// guest agent, as `/init`, the directories it mounts on, and `/dev/console`,
/// which the kernel opens as init's standard streams before devtmpfs is up.
///
/// # Errors
/// Writing to `out` fails.
pub fn write_boot(binary: &[u8], out: &mut impl Write) -> Result<()> {
    let dir = |name: &'static [u8]| NewcHeader {
        mode: libc::S_IFDIR | 0o755,
        ..NewcHeader::named(name)
    };
    for name in [
        &b"."[..],
        b"dev",
        b"proc",
        b"sys",
        b"lower",
        b"scratch",
        b"newroot",
    ] {
        dir(name).write(out)?;
    }
    NewcHeader {
        mode: libc::S_IFCHR | 0o600,
        rdev: (5, 1),
        ..NewcHeader::named(b"dev/console")
    }
    .write(out)?;
    let size = binary.len() as u64;
    NewcHeader {
        mode: libc::S_IFREG | 0o755,
        size,
        ..NewcHeader::named(b"init")
    }
    .write(out)?;
    out.write_all(binary)?;
    pad(out, size)?;
    NewcHeader::named(b"TRAILER!!!").write(out)?;
    Ok(())
}

/// One newc entry's header.
#[derive(Debug, Clone, Copy)]
struct NewcHeader<'a> {
    ino: u32,
    mode: u32,
    owner: (u64, u64),
    nlink: u32,
    mtime: u64,
    size: u64,
    rdev: (u64, u64),
    name: &'a [u8],
}

impl<'a> NewcHeader<'a> {
    /// `name`, everything else zero but one link.
    const fn named(name: &'a [u8]) -> Self {
        Self {
            ino: 0,
            mode: 0,
            owner: (0, 0),
            nlink: 1,
            mtime: 0,
            size: 0,
            rdev: (0, 0),
            name,
        }
    }

    fn write(&self, out: &mut impl Write) -> Result<()> {
        let Self {
            ino,
            mode,
            owner: (uid, gid),
            nlink,
            mtime,
            size,
            rdev: (rdev_major, rdev_minor),
            name,
        } = *self;
        let field = |value: u64, what: &str| {
            u32::try_from(value).with_context(|| {
                format!(
                    "{}: {what} {value} does not fit newc",
                    String::from_utf8_lossy(name)
                )
            })
        };
        let name_size = name.len() as u64 + 1;
        let header = format!(
            "070701{ino:08x}{mode:08x}{:08x}{:08x}{nlink:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
            field(uid, "uid")?,
            field(gid, "gid")?,
            // Times past 2106 do not fit; they clamp rather than fail the build.
            u32::try_from(mtime).unwrap_or(u32::MAX),
            field(size, "size")?,
            0,
            0,
            field(rdev_major, "device major")?,
            field(rdev_minor, "device minor")?,
            field(name_size, "name length")?,
            0,
        );
        out.write_all(header.as_bytes())?;
        out.write_all(name)?;
        out.write_all(&[0])?;
        // The header (110 bytes) and name together pad to a multiple of 4.
        pad(out, 110 + name_size)
    }
}

fn pad(out: &mut impl Write, len: u64) -> Result<()> {
    let fill = (4 - len % 4) % 4;
    out.write_all(&[0; 3][..usize::try_from(fill)?])?;
    Ok(())
}

/// The contents of the regular file at `path` (no leading `/`) in `tar`;
/// none when it holds no such file.
///
/// # Errors
/// The tar cannot be read.
pub fn read_file(tar: &mut (impl Read + Seek), path: &str) -> Result<Option<Vec<u8>>> {
    let entries = read_entries(tar)?;
    let Some(entry) = entries
        .iter()
        .rev()
        .find(|entry| entry.kind == Kind::File && entry.name == path.as_bytes())
    else {
        return Ok(None);
    };
    tar.seek(SeekFrom::Start(entry.offset))?;
    let mut data = vec![0; usize::try_from(entry.size)?];
    tar.read_exact(&mut data)?;
    Ok(Some(data))
}

/// Every entry's header, PAX and GNU long-name records applied, with where its data lies.
fn read_entries(tar: &mut (impl Read + Seek)) -> Result<Vec<Entry>> {
    let mut entries = Vec::new();
    let mut pax: HashMap<String, Vec<u8>> = HashMap::new();
    let mut long_name = None;
    let mut long_link = None;
    let mut header: Header = [0; 512];
    loop {
        tar.read_exact(&mut header)
            .context("the tar ends before its end-of-archive blocks")?;
        if header.iter().all(|&byte| byte == 0) {
            return Ok(entries);
        }
        check_sum(&header)?;
        let mut size = number(&header[124..136])?;
        let typeflag = header[156];
        match typeflag {
            b'x' | b'g' | b'L' | b'K' => {
                let mut data = vec![0; usize::try_from(size)?];
                tar.read_exact(&mut data)
                    .context("the tar ends inside a header record")?;
                skip(tar, padding(size))?;
                match typeflag {
                    b'x' => pax = parse_pax(&data)?,
                    b'L' => long_name = Some(until_nul(&data).to_vec()),
                    b'K' => long_link = Some(until_nul(&data).to_vec()),
                    // Global records: BuildKit writes none, and they rarely carry what matters here.
                    _ => {}
                }
                continue;
            }
            _ => {}
        }
        let kind = match typeflag {
            b'0' | 0 | b'7' => Kind::File,
            b'1' => Kind::HardLink,
            b'2' => Kind::Symlink,
            b'3' => Kind::Char,
            b'4' => Kind::Block,
            b'5' => Kind::Dir,
            b'6' => Kind::Fifo,
            other => bail!("tar entry type {:?} is not supported", char::from(other)),
        };
        let mut name = pax
            .remove("path")
            .or_else(|| long_name.take())
            .unwrap_or_else(|| {
                let prefix = until_nul(&header[345..500]);
                let base = until_nul(&header[..100]);
                if prefix.is_empty() {
                    base.to_vec()
                } else {
                    [prefix, b"/", base].concat()
                }
            });
        let mut link = pax
            .remove("linkpath")
            .or_else(|| long_link.take())
            .unwrap_or_else(|| until_nul(&header[157..257]).to_vec());
        name = normalise(&name);
        if kind == Kind::HardLink {
            link = normalise(&link);
        }
        let pax_number = |pax: &HashMap<String, Vec<u8>>, key: &str| -> Result<Option<u64>> {
            pax.get(key)
                .map(|value| {
                    // mtime may carry a fraction of a second.
                    let whole = value.split(|&byte| byte == b'.').next().unwrap_or_default();
                    std::str::from_utf8(whole)
                        .ok()
                        .and_then(|text| text.parse().ok())
                        .with_context(|| {
                            format!("bad PAX {key} {}", String::from_utf8_lossy(value))
                        })
                })
                .transpose()
        };
        if let Some(pax_size) = pax_number(&pax, "size")? {
            size = pax_size;
        }
        let entry = Entry {
            kind,
            perm: u32::try_from(number(&header[100..108])? & 0o7777)?,
            uid: pax_number(&pax, "uid")?.map_or_else(|| number(&header[108..116]), Ok)?,
            gid: pax_number(&pax, "gid")?.map_or_else(|| number(&header[116..124]), Ok)?,
            mtime: pax_number(&pax, "mtime")?.map_or_else(|| number(&header[136..148]), Ok)?,
            offset: tar.stream_position()?,
            size: if matches!(kind, Kind::File) { size } else { 0 },
            link,
            dev: (number(&header[329..337])?, number(&header[337..345])?),
            name,
        };
        pax.clear();
        skip(tar, size + padding(size))?;
        // The root directory: the newc writes its own.
        if !entry.name.is_empty() {
            entries.push(entry);
        }
    }
}

fn skip(tar: &mut impl Seek, len: u64) -> Result<()> {
    tar.seek(SeekFrom::Current(i64::try_from(len)?))?;
    Ok(())
}

const fn padding(size: u64) -> u64 {
    (BLOCK - size % BLOCK) % BLOCK
}

fn until_nul(bytes: &[u8]) -> &[u8] {
    bytes
        .iter()
        .position(|&byte| byte == 0)
        .map_or(bytes, |end| &bytes[..end])
}

/// A path without leading `./` or `/` or a trailing `/`; the root is empty.
fn normalise(path: &[u8]) -> Vec<u8> {
    let mut path = path;
    loop {
        if let Some(rest) = path.strip_prefix(b"./") {
            path = rest;
        } else if let Some(rest) = path.strip_prefix(b"/") {
            path = rest;
        } else {
            break;
        }
    }
    while let Some(rest) = path.strip_suffix(b"/") {
        path = rest;
    }
    if path == b"." {
        Vec::new()
    } else {
        path.to_vec()
    }
}

/// A numeric header field: octal text, or base-256 when its high bit is set.
fn number(field: &[u8]) -> Result<u64> {
    if field.first().is_some_and(|&byte| byte & 0x80 != 0) {
        let mut value: u64 = u64::from(field[0] & 0x7f);
        for &byte in &field[1..] {
            value = value
                .checked_mul(256)
                .and_then(|value| value.checked_add(u64::from(byte)))
                .context("a tar number overflows")?;
        }
        return Ok(value);
    }
    let text = std::str::from_utf8(until_nul(field))
        .unwrap_or_default()
        .trim();
    if text.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(text, 8).with_context(|| format!("bad tar number {text:?}"))
}

fn check_sum(header: &Header) -> Result<()> {
    let want = number(&header[148..156])?;
    let got: u64 = header
        .iter()
        .enumerate()
        .map(|(at, &byte)| {
            if (148..156).contains(&at) {
                u64::from(b' ')
            } else {
                u64::from(byte)
            }
        })
        .sum();
    if got != want {
        bail!("a tar header's checksum does not match; the tar is corrupt");
    }
    Ok(())
}

/// PAX records, `<len> <key>=<value>\n` each.
fn parse_pax(mut data: &[u8]) -> Result<HashMap<String, Vec<u8>>> {
    let mut records = HashMap::new();
    while !data.is_empty() {
        let space = data
            .iter()
            .position(|&byte| byte == b' ')
            .context("a PAX record has no length")?;
        let len: usize = std::str::from_utf8(&data[..space])
            .ok()
            .and_then(|text| text.parse().ok())
            .context("a PAX record's length is not a number")?;
        if len <= space + 1 || len > data.len() || data[len - 1] != b'\n' {
            bail!("a PAX record's length is wrong");
        }
        let record = &data[space + 1..len - 1];
        let eq = record
            .iter()
            .position(|&byte| byte == b'=')
            .context("a PAX record has no '='")?;
        records.insert(
            String::from_utf8_lossy(&record[..eq]).into_owned(),
            record[eq + 1..].to_vec(),
        );
        data = &data[len..];
    }
    Ok(records)
}
