//! Where pontoon keeps a project's files: per-user runtime and state directories,
//! and the user's own configuration.
//!
//! Runtime files (sockets, pidfiles, the 9p share) live under the user's runtime
//! directory and go when the VM or the user's session does. Logs and captures
//! live under the user's state directory so they outlive the VM for a post-mortem
//! and large pcaps stay on disk rather than in a tmpfs.
//!
//! ```text
//! user:       $XDG_RUNTIME_DIR/pontoon     $XDG_STATE_HOME/pontoon (~/.local/state)
//! sudo:       /run/user/$SUDO_UID/pontoon  ~$SUDO_USER/.local/state/pontoon
//! real root:  /run/pontoon                 /var/lib/pontoon
//! ```
//!
//! Configuration is `$XDG_CONFIG_HOME/pontoon` (`~/.config/pontoon`), and
//! global projects' images are built under `$XDG_CACHE_HOME/pontoon`
//! (`~/.cache/pontoon`), the sudo caller's under sudo.

use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use anyhow::{Result, bail};

use crate::environ::Environ;

const APP: &str = "pontoon";
const ROOT_RUNTIME_ROOT: &str = "/run/pontoon";
const ROOT_STATE_ROOT: &str = "/var/lib/pontoon";
/// Where logind (or elogind) makes each user's runtime directory.
pub const USER_RUNTIME_BASE: &str = "/run/user";

/// The entry in a project's runtime directory naming the compose file that owns it.
pub const OWNER_LINK: &str = "compose";
/// The entry in a project's state directory holding its named volumes.
pub const VOLUMES_DIR: &str = "volumes";
/// Entries of a project's runtime or state directory beside its VMs' own, so no VM may take these names.
pub const RESERVED_NAMES: [&str; 4] = [
    OWNER_LINK,
    VOLUMES_DIR,
    crate::compose::EXPORTS_DIR,
    crate::compose::LOGS_DIR,
];

/// Whether `name` may name a project, service or network: each becomes a path
/// component, and some a shell word. `[a-z0-9][a-z0-9_-]*`.
#[must_use]
pub fn valid_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Whether `name` may name a service: it is also the guest's hostname, so an
/// RFC 1123 label. `[a-z0-9]`, then up to 62 of `[a-z0-9-]`, not ending in `-`.
#[must_use]
pub fn valid_hostname(name: &str) -> bool {
    let alnum = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    let bytes = name.as_bytes();
    (1..=63).contains(&bytes.len())
        && bytes.first().is_some_and(alnum)
        && bytes.last().is_some_and(alnum)
        && bytes.iter().all(|b| alnum(b) || *b == b'-')
}

/// The process's real user id.
#[must_use]
pub fn getuid() -> u32 {
    // SAFETY: getuid has no preconditions and cannot fail.
    unsafe { libc::getuid() }
}

/// The invoking user's uid and gid when running as root via sudo; QEMU then runs as that user.
#[must_use]
pub fn sudo_ids(env: &Environ) -> Option<(u32, u32)> {
    sudo_ids_as(env, getuid())
}

/// [`sudo_ids`] for a process running as `uid`.
#[must_use]
pub fn sudo_ids_as(env: &Environ, uid: u32) -> Option<(u32, u32)> {
    if uid != 0 {
        return None;
    }
    let uid = env.non_empty("SUDO_UID")?.parse().ok()?;
    let gid = env
        .non_empty("SUDO_GID")
        .and_then(|gid| gid.parse().ok())
        .unwrap_or(uid);
    Some((uid, gid))
}

/// The user whose files these are: the sudo caller under sudo, otherwise this process's user.
#[must_use]
pub fn owner_uid(env: &Environ) -> u32 {
    owner_uid_as(env, getuid())
}

fn owner_uid_as(env: &Environ, uid: u32) -> u32 {
    sudo_ids_as(env, uid).map_or(uid, |(sudo_uid, _)| sudo_uid)
}

fn owned_dir(path: Option<&str>, uid: u32) -> bool {
    let Some(path) = path.filter(|path| Path::new(path).is_absolute()) else {
        return false;
    };
    std::fs::metadata(path).is_ok_and(|meta| meta.is_dir() && meta.uid() == uid)
}

/// Directory holding every project's runtime files for this user.
///
/// # Errors
/// No runtime directory owned by the user exists.
pub fn runtime_root(env: &Environ) -> Result<PathBuf> {
    runtime_root_under(env, Path::new(USER_RUNTIME_BASE))
}

/// [`runtime_root`], with per-user runtime directories made under `user_runtime_base`.
///
/// # Errors
/// As [`runtime_root`].
pub fn runtime_root_under(env: &Environ, user_runtime_base: &Path) -> Result<PathBuf> {
    runtime_root_as(env, getuid(), user_runtime_base)
}

/// [`runtime_root_under`] for a process running as `process_uid`.
///
/// # Errors
/// As [`runtime_root`].
pub fn runtime_root_as(
    env: &Environ,
    process_uid: u32,
    user_runtime_base: &Path,
) -> Result<PathBuf> {
    if process_uid == 0 && sudo_ids_as(env, process_uid).is_none() {
        return Ok(PathBuf::from(ROOT_RUNTIME_ROOT));
    }
    let uid = owner_uid_as(env, process_uid);
    let xdg = env.get("XDG_RUNTIME_DIR");
    // sudo may pass on root's XDG_RUNTIME_DIR (/run/user/0); only the caller's own will do.
    if let Some(xdg) = xdg.filter(|xdg| owned_dir(Some(xdg), uid)) {
        return Ok(Path::new(xdg).join(APP));
    }
    let fallback = format!("{}/{uid}", user_runtime_base.display());
    if owned_dir(Some(&fallback), uid) {
        return Ok(Path::new(&fallback).join(APP));
    }
    let described = match xdg {
        None | Some("") => "unset".to_owned(),
        Some(xdg) => format!(
            "{} (not a directory owned by this user)",
            crate::yaml::repr_str(xdg)
        ),
    };
    bail!(
        "no runtime directory for uid {uid}: XDG_RUNTIME_DIR is {described} and {fallback} does not exist; \
         log in through a session that provides one (systemd-logind, elogind) or set XDG_RUNTIME_DIR \
         to a directory owned by this user"
    )
}

/// Directory holding every project's logs and captures for this user.
///
/// # Errors
/// No home directory can be found for the user.
pub fn state_root(env: &Environ) -> Result<PathBuf> {
    state_root_as(env, getuid())
}

/// [`state_root`] for a process running as `process_uid`.
///
/// # Errors
/// As [`state_root`].
pub fn state_root_as(env: &Environ, process_uid: u32) -> Result<PathBuf> {
    if process_uid == 0 && sudo_ids_as(env, process_uid).is_none() {
        return Ok(PathBuf::from(ROOT_STATE_ROOT));
    }
    user_dir(env, process_uid, "XDG_STATE_HOME", &[".local", "state"])
}

/// Directory holding the user's own pontoon configuration: `config.yml`.
///
/// # Errors
/// No home directory can be found for the user.
pub fn config_root(env: &Environ) -> Result<PathBuf> {
    config_root_as(env, getuid())
}

/// [`config_root`] for a process running as `process_uid`. Under sudo it is
/// the caller's, never root's.
///
/// # Errors
/// As [`config_root`].
pub fn config_root_as(env: &Environ, process_uid: u32) -> Result<PathBuf> {
    user_dir(env, process_uid, "XDG_CONFIG_HOME", &[".config"])
}

/// Directory holding what pontoon can make again: global projects' images.
///
/// # Errors
/// No home directory can be found for the user.
pub fn cache_root(env: &Environ) -> Result<PathBuf> {
    user_dir(env, getuid(), "XDG_CACHE_HOME", &[".cache"])
}

/// `$var/pontoon`, else `pontoon` under `fallback` in the owner's home. Under
/// sudo, `$var` counts only when the caller owns it, and `HOME` (root's) never.
fn user_dir(env: &Environ, process_uid: u32, var: &str, fallback: &[&str]) -> Result<PathBuf> {
    let sudo = sudo_ids_as(env, process_uid);
    let uid = owner_uid_as(env, process_uid);
    if let Some(xdg) = env.non_empty(var)
        && Path::new(xdg).is_absolute()
        && (sudo.is_none() || owned_dir(Some(xdg), uid))
    {
        return Ok(Path::new(xdg).join(APP));
    }
    let home = match env.non_empty("HOME").filter(|_| sudo.is_none()) {
        Some(home) => PathBuf::from(home),
        None => match home_dir(uid) {
            Some(home) => home,
            None => bail!("no home directory for uid {uid}; set {var}"),
        },
    };
    Ok(fallback
        .iter()
        .fold(home, |path, part| path.join(part))
        .join(APP))
}

/// The home directory of the user whose files these are (the sudo caller
/// under sudo), from the password database: never `$HOME`, which under sudo
/// can be root's. What `~` means in the host's configuration.
#[must_use]
pub fn owner_home(env: &Environ) -> Option<PathBuf> {
    owner_home_as(env, getuid())
}

/// [`owner_home`] for a process running as `process_uid`.
#[must_use]
pub fn owner_home_as(env: &Environ, process_uid: u32) -> Option<PathBuf> {
    home_dir(owner_uid_as(env, process_uid))
}

/// `written` with a leading `~` (alone, or followed by `/`) replaced by
/// `home`; any other text as it is.
///
/// # Errors
/// `~user`, which is not supported, or a `~` with no `home` to put there.
pub fn expand_home(written: &str, home: Option<&Path>) -> Result<String> {
    let Some(rest) = written.strip_prefix('~') else {
        return Ok(written.to_owned());
    };
    if !(rest.is_empty() || rest.starts_with('/')) {
        bail!("~user is not supported; write ~/ for your own home, or an absolute path");
    }
    let Some(home) = home else {
        bail!("~ needs a home directory, and the password database has none for this user");
    };
    Ok(format!("{}{rest}", home.display()))
}

/// Whether `path` holds a `.` or `..` component, which a path the host's
/// configuration grants by must not: it would not say where it leads.
#[must_use]
pub fn has_dot_component(path: &str) -> bool {
    path.split('/').any(|part| part == "." || part == "..")
}

/// The user's home directory from the password database.
fn home_dir(uid: u32) -> Option<PathBuf> {
    nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid))
        .ok()
        .flatten()
        .map(|user| user.dir)
}

/// `path` made absolute with symlinks resolved. Components that do not exist are
/// kept as written, and `..` past them is taken lexically.
#[must_use]
pub fn resolve(path: &Path) -> PathBuf {
    resolve_visiting(path).0
}

/// [`resolve`], with every path looked at on the way: each component as
/// reached, before any link there is followed, in order, the result last.
#[must_use]
pub fn resolve_visiting(path: &Path) -> (PathBuf, Vec<PathBuf>) {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("/"))
            .join(path)
    };
    let mut out = PathBuf::from("/");
    let mut visited = Vec::new();
    resolve_into(&mut out, &absolute, 0, &mut visited);
    visited.push(out.clone());
    (out, visited)
}

/// Symlinks followed before giving up, as Linux's MAXSYMLINKS.
const MAX_SYMLINKS: usize = 40;

fn resolve_into(out: &mut PathBuf, path: &Path, depth: usize, visited: &mut Vec<PathBuf>) -> usize {
    let mut followed = depth;
    for component in path.components() {
        match component {
            Component::RootDir => *out = PathBuf::from("/"),
            Component::Prefix(_) | Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(name) => {
                let candidate = out.join(name);
                visited.push(candidate.clone());
                match std::fs::read_link(&candidate) {
                    Ok(target) if followed < MAX_SYMLINKS => {
                        followed = resolve_into(out, &target, followed + 1, visited);
                    }
                    _ => *out = candidate,
                }
            }
        }
    }
    followed
}

/// Create `path` and any missing parents as 0700, owned by `owner` when given
/// (the sudo caller, whom QEMU runs as).
///
/// Directories that already exist keep their mode and owner, except `path`
/// itself, which is always made 0700.
///
/// # Errors
/// A directory cannot be created, handed over or have its mode set.
pub fn ensure_dir(path: &Path, owner: Option<(u32, u32)>) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    let missing: Vec<&Path> = path.ancestors().take_while(|dir| !dir.is_dir()).collect();
    for dir in missing.into_iter().rev() {
        match std::fs::DirBuilder::new().mode(0o700).create(dir) {
            Ok(()) => give_to_owner(dir, owner)?,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => bail!("cannot create {}: {error}", dir.display()),
        }
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
        .map_err(|error| anyhow::anyhow!("cannot make {} private: {error}", path.display()))
}

/// Hand what pontoon made under sudo to `owner`, without following a link.
///
/// # Errors
/// The entry cannot be handed over.
pub fn give_to_owner(path: &Path, owner: Option<(u32, u32)>) -> Result<()> {
    if let Some((uid, gid)) = owner {
        std::os::unix::fs::lchown(path, Some(uid), Some(gid)).map_err(|error| {
            anyhow::anyhow!("cannot hand {} to uid {uid}: {error}", path.display())
        })?;
    }
    Ok(())
}

/// `path` for display, with `home` written as `~`.
#[must_use]
pub fn tilde(path: &Path, home: Option<&Path>) -> String {
    match home.and_then(|home| path.strip_prefix(home).ok()) {
        Some(rest) if rest.as_os_str().is_empty() => "~".to_owned(),
        Some(rest) => format!("~/{}", rest.display()),
        None => path.display().to_string(),
    }
}
