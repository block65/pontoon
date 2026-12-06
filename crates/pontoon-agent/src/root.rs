//! The init of a disk-root VM's boot initramfs (`root: disk`).
//!
//! The VM boots a small initramfs holding only this agent, as `/init`. It
//! finds the service's read-only image and its scratch disk by their virtio
//! serials, mounts the image (EROFS) as the lower layer of an overlay whose
//! upper and work directories are on the scratch disk, binds the scratch
//! disk's `data` directory where the service's `scratch.target` is, moves the
//! overlay over `/` and runs the image's own `/init`. The image's files are
//! then read from the host's page cache as the guest needs them, rather than
//! all held in guest RAM, and everything the guest writes goes to the scratch
//! disk, which pontoon formats empty at every launch.
//!
//! Reads `root.scratch=/DIR` from the kernel cmdline. On any failure it prints
//! `PONTOON_BOOT_FAILED_V1`, on which pontoon fails the launch, as the stdlib
//! init does.

use std::ffi::{CStr, CString};
use std::fs;
use std::io;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::Path;
use std::process::ExitCode;
use std::thread::sleep;
use std::time::Duration;

/// The serial pontoon gives the service's read-only image.
const ROOT_SERIAL: &str = "pontoon-root";
/// The serial pontoon gives the scratch disk (`crate::scratch::SERIAL` on the host).
const SCRATCH_SERIAL: &str = "pontoon-scratch";
/// The kernel argument naming where the scratch disk's data directory goes.
const SCRATCH_ARG: &str = "root.scratch=";

const LOWER: &str = "/lower";
const SCRATCH: &str = "/scratch";
const NEWROOT: &str = "/newroot";
/// On the scratch disk: the overlay's upper and work directories, out of the
/// service's sight, and the directory the service sees at `scratch.target`.
const OVERLAY_DIR: &str = "/scratch/.pontoon-root";
const DATA_DIR: &str = "/scratch/data";

pub fn main() -> ExitCode {
    if let Err(error) = boot() {
        failed(&error);
    }
    // `boot` returns only by failing: on success it has run the image's init.
    ExitCode::FAILURE
}

fn boot() -> io::Result<()> {
    mount(Some("proc"), "/proc", Some("proc"), 0, None)?;
    mount(Some("sysfs"), "/sys", Some("sysfs"), 0, None)?;
    mount(Some("devtmpfs"), "/dev", Some("devtmpfs"), 0, None)?;
    let cmdline = fs::read_to_string("/proc/cmdline")?;
    let target = cmdline
        .split_whitespace()
        .find_map(|arg| arg.strip_prefix(SCRATCH_ARG))
        .map(str::to_owned);

    let root = disk(ROOT_SERIAL)?;
    let scratch = disk(SCRATCH_SERIAL)?;
    for dir in [LOWER, SCRATCH, NEWROOT] {
        mkdir(dir)?;
    }
    mount(Some(&root), LOWER, Some("erofs"), libc::MS_RDONLY, None)
        .map_err(|error| context(error, &format!("cannot mount the image {root} (erofs)")))?;
    // discard on the first mount of the device, so blocks the guest frees go
    // back to the host's sparse file.
    mount(
        Some(&scratch),
        SCRATCH,
        Some("ext4"),
        libc::MS_NOATIME,
        Some("discard"),
    )
    .map_err(|error| context(error, &format!("cannot mount the scratch disk {scratch}")))?;
    let upper = format!("{OVERLAY_DIR}/upper");
    let work = format!("{OVERLAY_DIR}/work");
    for dir in [OVERLAY_DIR, &upper, &work] {
        mkdir(dir)?;
    }
    mount(
        Some("overlay"),
        NEWROOT,
        Some("overlay"),
        0,
        Some(&format!("lowerdir={LOWER},upperdir={upper},workdir={work}")),
    )
    .map_err(|error| context(error, "cannot mount the overlay root"))?;

    if let Some(target) = target {
        // The data directory takes the owner and mode pontoon gave the disk's root.
        let meta = fs::metadata(SCRATCH)?;
        mkdir(DATA_DIR)?;
        fs::set_permissions(DATA_DIR, fs::Permissions::from_mode(meta.mode() & 0o7777))?;
        std::os::unix::fs::chown(DATA_DIR, Some(meta.uid()), Some(meta.gid()))?;
        let inside = format!("{NEWROOT}{target}");
        fs::create_dir_all(&inside)?;
        mount(Some(DATA_DIR), &inside, None, libc::MS_BIND, None).map_err(|error| {
            context(error, &format!("cannot bind the scratch disk at {target}"))
        })?;
    }

    // The image's init mounts these itself.
    for dir in ["/dev", "/sys", "/proc"] {
        umount(dir)?;
    }
    // The initramfs is RAM; this file is the only sizeable thing in it.
    let _ = fs::remove_file("/init");
    chdir(NEWROOT)?;
    mount(Some("."), "/", None, libc::MS_MOVE, None)?;
    chroot(".")?;
    chdir("/")?;
    let init = c"/init";
    let argv = [init.as_ptr(), std::ptr::null()];
    // SAFETY: `argv` is a null-terminated array of pointers to NUL-terminated
    // strings that outlive the call; execv returns only on failure.
    unsafe { libc::execv(init.as_ptr(), argv.as_ptr()) };
    Err(context(
        io::Error::last_os_error(),
        "cannot run the image's /init",
    ))
}

/// `/dev/<name>` of the virtio disk whose serial is `serial`. The disks are
/// probed before init runs; a few retries cover a slow probe.
fn disk(serial: &str) -> io::Result<String> {
    for _ in 0..50 {
        if let Ok(entries) = fs::read_dir("/sys/block") {
            for entry in entries.flatten() {
                let found = fs::read_to_string(entry.path().join("serial"))
                    .is_ok_and(|text| text.trim() == serial);
                if found {
                    return Ok(format!("/dev/{}", entry.file_name().to_string_lossy()));
                }
            }
        }
        sleep(Duration::from_millis(20));
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("no disk with serial {serial}"),
    ))
}

fn context(error: io::Error, what: &str) -> io::Error {
    io::Error::new(error.kind(), format!("{what}: {error}"))
}

fn cstring(text: &str) -> io::Result<CString> {
    CString::new(text).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in a path"))
}

fn mkdir(path: &str) -> io::Result<()> {
    match fs::create_dir(path) {
        Err(error) if error.kind() != io::ErrorKind::AlreadyExists => Err(error),
        _ => Ok(()),
    }
}

fn check(result: libc::c_int, what: &str) -> io::Result<()> {
    if result == 0 {
        Ok(())
    } else {
        Err(context(io::Error::last_os_error(), what))
    }
}

fn mount(
    source: Option<&str>,
    target: &str,
    fstype: Option<&str>,
    flags: libc::c_ulong,
    data: Option<&str>,
) -> io::Result<()> {
    let source = source.map(cstring).transpose()?;
    let target_c = cstring(target)?;
    let fstype = fstype.map(cstring).transpose()?;
    let data = data.map(cstring).transpose()?;
    let ptr = |value: &Option<CString>| value.as_deref().map_or(std::ptr::null(), CStr::as_ptr);
    // SAFETY: every pointer is null or a NUL-terminated string alive for the call.
    let result = unsafe {
        libc::mount(
            ptr(&source),
            target_c.as_ptr(),
            ptr(&fstype),
            flags,
            ptr(&data).cast(),
        )
    };
    check(result, &format!("mount {target}"))
}

fn umount(target: &str) -> io::Result<()> {
    let target_c = cstring(target)?;
    // SAFETY: a NUL-terminated string alive for the call.
    let result = unsafe { libc::umount2(target_c.as_ptr(), libc::MNT_DETACH) };
    check(result, &format!("umount {target}"))
}

fn chdir(path: &str) -> io::Result<()> {
    std::env::set_current_dir(path).map_err(|error| context(error, &format!("chdir {path}")))
}

fn chroot(path: &str) -> io::Result<()> {
    let path_c = cstring(path)?;
    // SAFETY: a NUL-terminated string alive for the call.
    let result = unsafe { libc::chroot(path_c.as_ptr()) };
    check(result, &format!("chroot {path}"))
}

/// Print the boot-failure token for pontoon, then reset, as the stdlib init does.
fn failed(error: &io::Error) -> ! {
    println!("PONTOON_BOOT_FAILED_V1 disk root: {error}");
    sleep(Duration::from_secs(10));
    if Path::new("/proc/sysrq-trigger").exists()
        || mount(Some("proc"), "/proc", Some("proc"), 0, None).is_ok()
    {
        let _ = fs::write("/proc/sysrq-trigger", "b");
    }
    loop {
        sleep(Duration::from_secs(3600));
    }
}
