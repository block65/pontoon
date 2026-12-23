//! What the switch of an egress network gives up once its sockets are open.
//!
//! The built-in gateway parses frames from untrusted VMs, in safe Rust, and
//! opens sockets as the user pontoon runs as. Should it be subverted all the
//! same, the switch has by then confined itself, as far as the kernel
//! offers:
//!
//! - `PR_SET_NO_NEW_PRIVS`: nothing it could execute gains privilege;
//! - Landlock: of the filesystem it reads only the directories of the
//!   host's resolver file, and writes, creates, removes and executes
//!   nothing; it binds no TCP port, so it cannot listen; it signals no
//!   process and connects to no abstract Unix socket outside itself; and
//!   of the path-named Unix sockets it connects only to those in its
//!   network's ports directory, which holds the VMs' network sockets and
//!   nothing else. A VM's monitor, agent and console sockets are in the
//!   VM's own directory, out of its reach: QEMU's monitor would be a way
//!   out of all of this;
//! - seccomp: it makes only the system calls on its list
//!   ([`super::seccomp`]).
//!
//! Each part is best effort: an older kernel has less of Landlock or none,
//! and the switch runs with what there is. `pontoon doctor` says what that
//! is. What Landlock restricts grew by ABI version: filesystem access from
//! 1, TCP bind from 4, signals and abstract Unix sockets from 6, and
//! connecting to a path-named Unix socket from 9. Before 9 such a connect is
//! not restricted at all, so the switch can connect to any Unix socket the
//! user can; from 9 on, only to those in its ports directory.

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

const ACCESS_FS_READ_FILE: u64 = 1 << 2;
const ACCESS_FS_READ_DIR: u64 = 1 << 3;
const ACCESS_FS_REFER: u64 = 1 << 13;
const ACCESS_FS_TRUNCATE: u64 = 1 << 14;
const ACCESS_FS_IOCTL_DEV: u64 = 1 << 15;
const ACCESS_FS_RESOLVE_UNIX: u64 = 1 << 16;
const ACCESS_NET_BIND_TCP: u64 = 1 << 0;
const SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
const SCOPE_SIGNAL: u64 = 1 << 1;
const CREATE_RULESET_VERSION: u32 = 1 << 0;
const RULE_PATH_BENEATH: libc::c_int = 1;

/// The filesystem rights Landlock's first ABI knows: bits 0 to 12.
const ACCESS_FS_V1: u64 = (1 << 13) - 1;

/// `struct landlock_ruleset_attr`, as ABI 6 and later have it; earlier ABIs
/// take its first field, or its first two.
#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

/// `struct landlock_path_beneath_attr`, which the kernel declares packed.
#[repr(C, packed)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: libc::c_int,
}

/// The Landlock ABI version the running kernel offers; `None` when it has
/// no Landlock, or Landlock is not among its active security modules.
#[must_use]
pub fn landlock_abi() -> Option<u32> {
    // SAFETY: with a null attribute and size 0, and this flag, the call
    // only returns the version.
    let version = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<RulesetAttr>(),
            0_usize,
            CREATE_RULESET_VERSION,
        )
    };
    u32::try_from(version).ok().filter(|version| *version > 0)
}

/// What Landlock ABI `abi` lets a ruleset handle: the filesystem rights,
/// the network rights and the scopes this sandbox takes away, and the
/// length of the attribute that carries them.
fn handled(abi: u32) -> (RulesetAttr, usize) {
    let mut filesystem = ACCESS_FS_V1;
    for (since, right) in [
        (2, ACCESS_FS_REFER),
        (3, ACCESS_FS_TRUNCATE),
        (5, ACCESS_FS_IOCTL_DEV),
        (9, ACCESS_FS_RESOLVE_UNIX),
    ] {
        if abi >= since {
            filesystem |= right;
        }
    }
    let attr = RulesetAttr {
        handled_access_fs: filesystem,
        handled_access_net: if abi >= 4 { ACCESS_NET_BIND_TCP } else { 0 },
        scoped: if abi >= 6 {
            SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL
        } else {
            0
        },
    };
    let fields = match abi {
        ..4 => 1,
        4..6 => 2,
        _ => 3,
    };
    (attr, fields * std::mem::size_of::<u64>())
}

/// What a switch may still reach of the filesystem.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Allowed {
    /// Directories it connects to Unix sockets in, and reads nothing of.
    pub connect: Vec<PathBuf>,
    /// Directories it reads files in.
    pub read: Vec<PathBuf>,
}

/// What [`confine`] achieved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Confined {
    /// `PR_SET_NO_NEW_PRIVS` is set.
    pub no_new_privs: bool,
    /// The Landlock ABI the ruleset in force was written for.
    pub landlock: Option<u32>,
}

/// Confine the calling thread, and every thread and process it starts from
/// now on, to `allowed`. Best effort: what the kernel does not offer, or
/// refuses, is left out, and the result says what is in force.
#[must_use]
pub fn confine(allowed: &Allowed) -> Confined {
    // SAFETY: prctl with this option takes plain integers and touches no memory.
    let no_new_privs = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } == 0;
    let landlock = landlock_abi().filter(|abi| no_new_privs && restrict(*abi, allowed).is_ok());
    Confined {
        no_new_privs,
        landlock,
    }
}

/// Build the ruleset of `abi` for `allowed` and put the calling thread under it.
fn restrict(abi: u32, allowed: &Allowed) -> io::Result<()> {
    let (attr, length) = handled(abi);
    // SAFETY: attr is valid for `length` bytes, its first fields.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &raw const attr,
            length,
            0_u32,
        )
    };
    let Ok(fd) = libc::c_int::try_from(fd) else {
        return Err(io::Error::last_os_error());
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call returned a new descriptor owned here alone.
    let ruleset = unsafe { OwnedFd::from_raw_fd(fd) };
    let read = (ACCESS_FS_READ_FILE | ACCESS_FS_READ_DIR) & attr.handled_access_fs;
    let connect = ACCESS_FS_RESOLVE_UNIX & attr.handled_access_fs;
    for (directories, access) in [(&allowed.connect, connect), (&allowed.read, read)] {
        for directory in directories {
            // A directory that is not there is one nothing can be read in.
            // A rule that allows nothing this ABI handles is refused, and not needed.
            if access != 0
                && let Ok(parent) = open_path(directory)
            {
                allow_beneath(&ruleset, &parent, access)?;
            }
        }
    }
    // SAFETY: the ruleset descriptor is open; the flags are zero.
    if unsafe { libc::syscall(libc::SYS_landlock_restrict_self, ruleset.as_raw_fd(), 0_u32) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// `directory` opened as a path only, for a rule to name.
fn open_path(directory: &Path) -> io::Result<OwnedFd> {
    let path = CString::new(directory.as_os_str().as_bytes())?;
    // SAFETY: path is a valid C string.
    let fd = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: open returned a new descriptor owned here alone.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Allow `access` on everything beneath `parent` in `ruleset`.
fn allow_beneath(ruleset: &OwnedFd, parent: &OwnedFd, access: u64) -> io::Result<()> {
    let rule = PathBeneathAttr {
        allowed_access: access,
        parent_fd: parent.as_raw_fd(),
    };
    // SAFETY: rule is a valid landlock_path_beneath_attr, and both descriptors are open.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_add_rule,
            ruleset.as_raw_fd(),
            RULE_PATH_BENEATH,
            &raw const rule,
            0_u32,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The directories a resolver file at `file` is read through: its own, and,
/// where it is a symbolic link (as systemd-resolved and `NetworkManager`
/// make it), the one its target is in, with the usual homes of such targets
/// in case the link is pointed at another later. A rule on the file itself
/// would be lost when the file is replaced.
#[must_use]
pub fn resolver_directories(file: &Path) -> Vec<PathBuf> {
    let mut directories: Vec<PathBuf> = Vec::new();
    let mut add = |directory: Option<&Path>| {
        if let Some(directory) = directory
            && !directories.iter().any(|known| known == directory)
        {
            directories.push(directory.to_owned());
        }
    };
    add(file.parent());
    add(std::fs::canonicalize(file)
        .ok()
        .as_deref()
        .and_then(Path::parent));
    for usual in [
        "/run/systemd/resolve",
        "/run/NetworkManager",
        "/run/resolvconf",
        "/run/connman",
    ] {
        add(Some(Path::new(usual)));
    }
    directories
}

/// What a switch confined under Landlock ABI `abi` is held to, in words,
/// for the switch's log and `pontoon doctor`.
#[must_use]
pub fn describe(abi: u32) -> String {
    let mut parts = vec!["reads only the resolver file's directories"];
    if abi >= 4 {
        parts.push("binds no TCP port");
    }
    if abi >= 6 {
        parts.push("signals no other process");
    }
    parts.push(if abi >= 9 {
        "connects to no Unix socket outside its network's ports directory"
    } else {
        "may connect to any Unix socket of the user's (restricted from Landlock ABI 9)"
    });
    parts.join(", ")
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, TcpListener, UdpSocket};
    use std::os::unix::net::UnixDatagram;

    use super::*;

    #[test]
    fn each_abi_handles_what_it_knows_and_no_more() {
        let (first, length) = handled(1);
        assert_eq!(first.handled_access_fs, ACCESS_FS_V1);
        assert_eq!((first.handled_access_net, first.scoped, length), (0, 0, 8));
        let (fourth, length) = handled(4);
        assert_eq!(fourth.handled_access_net, ACCESS_NET_BIND_TCP);
        assert_eq!(fourth.handled_access_fs & ACCESS_FS_IOCTL_DEV, 0);
        assert_eq!((fourth.scoped, length), (0, 16));
        let (ninth, length) = handled(9);
        assert_ne!(ninth.handled_access_fs & ACCESS_FS_RESOLVE_UNIX, 0);
        assert_eq!(ninth.scoped, SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL);
        assert_eq!(length, 24);
        assert_eq!(handled(8).0.handled_access_fs & ACCESS_FS_RESOLVE_UNIX, 0);
    }

    /// In a thread of its own, since a thread cannot leave the sandbox again.
    #[test]
    fn a_confined_thread_reads_and_connects_where_allowed_and_nowhere_else() {
        let Some(abi) = landlock_abi() else {
            println!("skipped: no Landlock on this kernel");
            return;
        };
        let inside = tempfile::tempdir().unwrap();
        let read_only = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        for directory in [&inside, &read_only, &outside] {
            std::fs::write(directory.path().join("file"), "text").unwrap();
        }
        let _vm = UnixDatagram::bind(inside.path().join("vm.sock")).unwrap();
        // As a VM's monitor is: beside the ports directory, not in it.
        let beside = tempfile::tempdir_in(inside.path().parent().unwrap()).unwrap();
        let _monitor = UnixDatagram::bind(beside.path().join("monitor.sock")).unwrap();
        let monitor = beside.path().join("monitor.sock");
        let _other = UnixDatagram::bind(outside.path().join("other.sock")).unwrap();
        let _readable = UnixDatagram::bind(read_only.path().join("no.sock")).unwrap();
        let allowed = Allowed {
            connect: vec![inside.path().to_owned(), PathBuf::from("/nonexistent")],
            read: vec![read_only.path().to_owned()],
        };
        let host_addresses = super::super::host_addresses().unwrap();
        let (inside, read_only, outside) = (inside.path(), read_only.path(), outside.path());
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let confined = confine(&allowed);
                    assert_eq!(
                        confined,
                        Confined {
                            no_new_privs: true,
                            landlock: Some(abi)
                        }
                    );
                    let denied = |result: io::Result<()>| {
                        result.is_err_and(|error| error.kind() == io::ErrorKind::PermissionDenied)
                    };
                    assert!(
                        denied(std::fs::read(inside.join("file")).map(drop)),
                        "nothing is read where it only connects"
                    );
                    assert!(std::fs::read(read_only.join("file")).is_ok());
                    assert!(denied(std::fs::read(outside.join("file")).map(drop)));
                    assert!(denied(std::fs::read("/etc/hostname").map(drop)));
                    assert!(
                        denied(std::fs::write(read_only.join("new"), "text")),
                        "nothing is written, even where it reads"
                    );
                    assert!(denied(std::fs::remove_file(read_only.join("file"))));
                    assert!(
                        std::fs::symlink_metadata(outside.join("file")).is_ok(),
                        "a file's presence is still seen: the switch watches its socket's"
                    );

                    let socket = UnixDatagram::unbound().unwrap();
                    assert!(socket.connect(inside.join("vm.sock")).is_ok());
                    if abi >= 9 {
                        assert!(denied(socket.connect(outside.join("other.sock"))));
                        assert!(denied(socket.connect(&monitor)));
                        assert!(denied(socket.connect(read_only.join("no.sock"))));
                    } else {
                        assert!(socket.connect(outside.join("other.sock")).is_ok());
                    }

                    assert_eq!(
                        super::super::host_addresses().unwrap(),
                        host_addresses,
                        "the host's addresses, which the policy denies, are still listed"
                    );
                    if abi >= 4 {
                        assert!(denied(
                            TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map(drop)
                        ));
                    }
                    assert!(
                        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).is_ok(),
                        "a datagram flow's socket is still bound"
                    );
                })
                .join()
                .unwrap();
        });
        assert!(
            std::fs::read(outside.join("file")).is_ok(),
            "the test's other threads are as they were"
        );
    }

    #[test]
    fn a_resolver_file_is_read_through_its_own_directory_and_its_targets() {
        let directory = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();
        std::fs::write(target.path().join("stub.conf"), "nameserver 127.0.0.53\n").unwrap();
        let link = directory.path().join("resolv.conf");
        std::os::unix::fs::symlink(target.path().join("stub.conf"), &link).unwrap();
        let directories = resolver_directories(&link);
        assert_eq!(directories[0], directory.path());
        assert_eq!(
            directories[1],
            std::fs::canonicalize(target.path()).unwrap()
        );
        assert!(directories.contains(&PathBuf::from("/run/systemd/resolve")));
        let plain = resolver_directories(Path::new("/etc/resolv.conf"));
        assert_eq!(plain[0], Path::new("/etc"));
    }
}
