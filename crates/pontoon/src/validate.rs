//! Checks on a pontoon.yml's networks and services, each normalising what it accepts.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::{Component, Path, PathBuf};

use anyhow::{Result, anyhow, bail};

use crate::compose::{Link, attachments};
use crate::hostnet::Cidr;
use crate::layers::started_services;
use crate::paths::{
    RESERVED_NAMES, VOLUMES_DIR, resolve, resolve_visiting, valid_hostname, valid_name,
};
use crate::yaml::{Kind, Map, Node, Scalar, repr_str};

const BOOT_FROM_LAYERS: &str = "each VM boots the initrd `pontoon build` makes from its layers";

/// The keys pontoon reads at each level of a pontoon.yml; any other is refused.
const TOP_KEYS: [&str; 8] = [
    "name",
    "defaults",
    "networks",
    "services",
    "volumes",
    "build",
    "vsock",
    "attachments",
];
const DEFAULTS_KEYS: [&str; 3] = ["kernel", "alpine", "debian"];
const BUILD_KEYS: [&str; 2] = ["env", "directory"];
const VSOCK_KEYS: [&str; 1] = ["cid_base"];
const NETWORK_KEYS: [&str; 7] = [
    "subnet", "internal", "link", "egress", "host", "allow", "mtu",
];
/// The `mtu` a network may set: from IPv6's minimum, which the built-in
/// gateway takes as its least since it carries IPv6 too, up to the largest
/// IP packet.
pub const MTU_RANGE: std::ops::RangeInclusive<u16> = 1280..=65535;
const SERVICE_KEYS: [&str; 20] = [
    "layers",
    "alpine",
    "debian",
    "memory",
    "cpus",
    "vsock",
    "ports",
    "console",
    "kernel_args",
    "networks",
    "environment",
    "env_file",
    "healthcheck",
    "depends_on",
    "mounts",
    "secrets",
    "attachments",
    "boot",
    "scratch",
    "root",
];
const SCRATCH_KEYS: [&str; 2] = ["size", "target"];
const CONSOLE_KEYS: [&str; 3] = ["user", "workdir", "tmux"];
const MOUNT_KEYS: [&str; 3] = ["source", "target", "read_only"];
/// Guest directories pontoon itself mounts, which a mount may not cover or replace.
const GUEST_RESERVED: [&str; 3] = ["/mnt/share", "/run/secrets", "/svc"];
/// Devices on a microvm machine's PCI Express root bus: 32 slots, one the host
/// bridge's.
const VIRTIO_TRANSPORTS: usize = 31;
/// Transports every VM takes: the virtio-serial device, the 9p share and the balloon.
const FIXED_TRANSPORTS: usize = 3;
/// Kernel command-line keys pontoon writes; the rest are the user's.
pub const RESERVED_KERNEL_ARGS: [&str; 27] = [
    "console",
    "net.ifnames",
    "rdinit",
    "root",
    "init",
    "ro",
    "rw",
    "rootflags",
    crate::diskroot::SCRATCH_ARG,
    "rootfstype",
    "initramfs_options",
    "page_reporting.page_reporting_order",
    "reboot",
    "virtio_mmio.device",
    "net.dns",
    "net.hostname",
    "net.hosts",
    "net.ip",
    "net.gw",
    "mount.9p",
    "mount.seed",
    "mount.disk",
    crate::agent_proto::PORTS_ARG,
    "console.user",
    "console.dir",
    "console.tmux",
    crate::scratch::ARG,
];
const ATTACHMENT_KEYS: [&str; 3] = ["ipv4_address", "gateway", "capture"];
const HEALTHCHECK_KEYS: [&str; 5] = ["test", "interval", "timeout", "retries", "start_period"];
const DEPENDENCY_KEYS: [&str; 1] = ["condition"];

/// Refuse a top-level key pontoon does not read. `x-` keys are compose's
/// extension fields, kept as somewhere to hold YAML anchors.
///
/// # Errors
/// `version`, or any other key not in the top-level set.
pub fn top_level_keys(root: &Map) -> Result<()> {
    if root.contains("version") {
        bail!("version is not supported: a pontoon.yml has no format version, so remove it");
    }
    if root.contains("secrets") {
        bail!(
            "secrets is not read from pontoon.yml: a project cannot say where a secret comes from. \
             Define it under secrets in $XDG_CONFIG_HOME/pontoon/config.yml, grant it in a profile \
             there, and list its name under the service's secrets"
        );
    }
    if root.contains("exports") {
        bail!(
            "exports is read only in a global project, under projects in \
             $XDG_CONFIG_HOME/pontoon/config.yml, which runs as one shared instance"
        );
    }
    if root.contains("inputs") {
        bail!(
            "inputs is read only in a global project, under projects in \
             $XDG_CONFIG_HOME/pontoon/config.yml, where a directory mapping gives each its value"
        );
    }
    if let Some(unknown) = root.keys().find(|key| {
        key.as_str()
            .is_none_or(|key| !TOP_KEYS.contains(&key) && !key.starts_with("x-"))
    }) {
        bail!(
            "unknown key {}; the top level takes {} and x- extension fields",
            unknown.repr(),
            TOP_KEYS.join(", ")
        );
    }
    Ok(())
}

pub(crate) fn known_keys(map: &Map, known: &[&str], place: &str, what: &str) -> Result<()> {
    if let Some(unknown) = map
        .keys()
        .find(|key| key.as_str().is_none_or(|key| !known.contains(&key)))
    {
        bail!(
            "{place}: unknown key {}; {what} takes {}",
            unknown.repr(),
            known.join(", ")
        );
    }
    Ok(())
}

/// Refuse a key pontoon does not read in any section, rather than ignore it.
/// Mappings whose keys are the user's own (`environment`, `kernel_args`,
/// `build.env`) are not checked; sections of the wrong shape are left to the
/// checks on their shape, but for `build`, whose shape is checked here.
///
/// # Errors
/// The first unknown key, with where it is, or a `build` that is not
/// `{env, directory}` with `env` a mapping of scalars.
pub fn section_keys(
    defaults: &Map,
    networks: &Map,
    services: &Map,
    build: &Node,
    vsock: &Node,
) -> Result<()> {
    known_keys(defaults, &DEFAULTS_KEYS, "defaults", "defaults")?;
    match build {
        Node::Map(build) => {
            known_keys(build, &BUILD_KEYS, "build", "build")?;
            if let Some(directory) = build.get("directory")
                && directory.as_str().is_none_or(str::is_empty)
            {
                bail!("build.directory must be a nonempty path string");
            }
            build_env(build.get("env"))?;
        }
        build if build.is_null() => {}
        other => bail!(
            "build must be a mapping of env and directory, got {}",
            other.repr()
        ),
    }
    if let Some(vsock) = vsock.as_map() {
        known_keys(vsock, &VSOCK_KEYS, "vsock", "vsock")?;
    }
    for (net, net_cfg) in networks.iter() {
        if let Some(net_cfg) = net_cfg.as_map() {
            let place = format!("networks.{}", net.to_text());
            known_keys(net_cfg, &NETWORK_KEYS, &place, "a network")?;
        }
    }
    for (vm, svc) in services_of(services) {
        known_keys(svc, &SERVICE_KEYS, vm, "a service")?;
        for (net, attachment) in attachments(svc) {
            if let Some(attachment) = attachment.as_map() {
                let place = format!("{vm}: networks.{net}");
                known_keys(attachment, &ATTACHMENT_KEYS, &place, "a network attachment")?;
            }
        }
        if let Some(hc) = svc.get("healthcheck").and_then(Node::as_map) {
            known_keys(
                hc,
                &HEALTHCHECK_KEYS,
                &format!("{vm}: healthcheck"),
                "a healthcheck",
            )?;
        }
        if let Some(deps) = svc.get("depends_on").and_then(Node::as_map) {
            for (dep, dep_cfg) in deps.iter() {
                if let Some(dep_cfg) = dep_cfg.as_map() {
                    let place = format!("{vm}: depends_on.{}", dep.to_text());
                    known_keys(dep_cfg, &DEPENDENCY_KEYS, &place, "a dependency")?;
                }
            }
        }
    }
    Ok(())
}

/// `build.env`, when given, is a mapping of names to scalar values, which
/// layers' `binary` paths interpolate from.
fn build_env(env: Option<&Node>) -> Result<()> {
    let vars = match env {
        None => return Ok(()),
        Some(env) if env.is_null() => return Ok(()),
        Some(Node::Map(vars)) => vars,
        Some(other) => bail!(
            "build.env must be a mapping of names to values, got {}",
            other.repr()
        ),
    };
    for (name, value) in vars.iter() {
        if !matches!(value, Node::Scalar(_)) {
            bail!(
                "build.env.{} must be a string, number or boolean, got {}",
                name.to_text(),
                value.repr()
            );
        }
    }
    Ok(())
}

/// The 9p mount tag of a service's `index`th mount.
#[must_use]
pub fn mount_tag(index: usize) -> String {
    format!("m{index}")
}

/// One mount source, as written and as resolved.
#[derive(Debug, Clone, PartialEq)]
pub struct Source {
    place: String,
    written: PathBuf,
    resolved: PathBuf,
    read_only: bool,
}

/// What a mount's `source` names.
enum Named {
    /// A host directory, absolute but not resolved.
    Path(PathBuf),
    /// One of the project's volumes, whose directory is known once the project is placed.
    Volume(String),
}

/// What a declared volume is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Volume {
    /// A directory in the project's state directory, shared over 9p.
    Directory,
    /// A disk image of `bytes` in the project's state directory, which
    /// pontoon formats journaled ext4 on first use and one VM mounts.
    Disk { bytes: u64 },
}

/// The keys a volume takes.
const VOLUME_KEYS: [&str; 1] = ["disk"];

/// The top-level `volumes`: names, each `{}` or null, as Docker's named
/// volumes without driver options, or `{disk: SIZE}`.
///
/// # Errors
/// A section that is not a mapping, an invalid name, an unknown key, or a
/// disk size out of range.
pub fn volumes(section: Option<Node>) -> Result<BTreeMap<String, Volume>> {
    let entries = match section {
        None => return Ok(BTreeMap::new()),
        Some(node) if node.is_null() => return Ok(BTreeMap::new()),
        Some(Node::Map(entries)) => entries,
        Some(other) => bail!(
            "volumes must be a mapping of names, each {{}} or {{disk: SIZE}}, got {}",
            other.repr()
        ),
    };
    let mut volumes = BTreeMap::new();
    for (name, volume) in entries.iter() {
        let Some(text) = name.as_str().filter(|name| valid_name(name)) else {
            bail!(
                "invalid volume name {}: must be lowercase letters, digits, '-' or '_', \
                 starting with a letter or digit",
                name.repr()
            );
        };
        let kind = match volume {
            node if node.is_null() => Volume::Directory,
            Node::Map(settings) => {
                known_keys(
                    settings,
                    &VOLUME_KEYS,
                    &format!("volumes.{text}"),
                    "a volume",
                )?;
                match settings.get("disk") {
                    None => Volume::Directory,
                    Some(size) => {
                        let bytes = size
                            .scalar_text()
                            .filter(|_| !size.is_null())
                            .and_then(parse_memory)
                            .and_then(|mb| mb.checked_mul(1 << 20));
                        let Some(bytes) = bytes else {
                            bail!(
                                "volumes.{text}.disk must be a size such as 512m or 50g, got {}",
                                size.repr()
                            );
                        };
                        if !(crate::scratch::MIN_BYTES..=crate::scratch::MAX_BYTES).contains(&bytes)
                        {
                            bail!("volumes.{text}.disk must be from 64m to 16383g");
                        }
                        Volume::Disk { bytes }
                    }
                }
            }
            other => bail!(
                "volumes.{text} must be {{}} or {{disk: SIZE}}, got {}",
                other.repr()
            ),
        };
        volumes.insert(text.to_owned(), kind);
    }
    Ok(volumes)
}

/// Each service's `mounts`: host directories the stdlib init mounts at
/// `target` before any service starts. A source is a path, relative to
/// `base` or absolute, `{input: NAME}`, one of `inputs`, or `{volume: NAME}`,
/// one of `volumes`. A path or input is normalised to `{source: RESOLVED,
/// target, read_only}`, a volume to `{volume, target, read_only}` until
/// [`place_volumes`] gives it its directory. Whether a source exists is
/// checked at launch, so a project whose directories have gone can still be
/// stopped. Returns the path and input sources, for [`place_volumes`] to
/// check the volumes against.
///
/// A mount without a target is left one relative to the project directory,
/// the input's or volume's name or the source's last component, until
/// [`place_mounts`] knows the project's name.
///
/// No source may be reached through a writable source of the project: a
/// guest could plant a link there that redirects it at the next launch.
///
/// # Errors
/// A malformed entry, an undeclared input or volume, a target that is not a
/// plain absolute guest path, a source with no name to default a target
/// from, or a source inside or reached through another, writable, one.
pub fn mounts(
    services: &mut Map,
    base: &Path,
    inputs: &BTreeMap<String, PathBuf>,
    volumes: &BTreeMap<String, Volume>,
) -> Result<Vec<Source>> {
    let mut sources: Vec<Source> = Vec::new();
    // Each disk volume's one mount: a disk is one VM's.
    let mut disks: BTreeMap<String, String> = BTreeMap::new();
    for (vm, svc) in services.iter_mut() {
        let vm = vm.to_text();
        let Some(svc) = svc.as_map_mut() else {
            continue;
        };
        let items = match svc.get("mounts") {
            None => continue,
            Some(node) if node.is_null() => {
                svc.remove("mounts");
                continue;
            }
            Some(Node::Seq(items)) => items.clone(),
            Some(other) => bail!(
                "{vm}: mounts must be a list of {{source, target, read_only}}, got {}",
                other.repr()
            ),
        };
        let mut normalized: Vec<Node> = Vec::new();
        for (index, item) in items.iter().enumerate() {
            let place = format!("{vm}: mounts[{index}]");
            let Some(mount) = item.as_map() else {
                bail!(
                    "{place} must be a mapping of source, target and read_only, got {}",
                    item.repr()
                );
            };
            known_keys(mount, &MOUNT_KEYS, &place, "a mount")?;
            let named = mount_source(mount.get("source"), base, inputs, volumes, &place)?;
            let target = match mount.get("target").filter(|target| !target.is_null()) {
                Some(target) => {
                    let Some(text) = target.as_str() else {
                        bail!(
                            "{place}.target must be an absolute guest directory, got {}",
                            target.repr()
                        );
                    };
                    guest_dir(text, &format!("{place}.target"))?;
                    text.to_owned()
                }
                None => default_target(mount.get("source"), &named, &place)?,
            };
            let Some(read_only) = mount.get("read_only").and_then(Node::as_bool) else {
                bail!("{place}.read_only is required: true or false");
            };
            let mut entry = Map::new();
            match named {
                Named::Path(written) => {
                    let resolved = qemu_path(resolve(&written), &place)?;
                    entry.set("source", Node::string(resolved.to_string_lossy()));
                    sources.push(Source {
                        place,
                        written,
                        resolved,
                        read_only,
                    });
                }
                Named::Volume(name) => {
                    if let Some(Volume::Disk { .. }) = volumes.get(&name) {
                        if read_only {
                            bail!(
                                "{place}: volume {name} is a disk, which its VM mounts \
                                 read-write; set read_only: false"
                            );
                        }
                        if let Some(first) = disks.insert(name.clone(), place.clone()) {
                            bail!(
                                "{place}: volume {name} is a disk, already mounted by {first}; \
                                 a disk is one VM's, so share what it holds over the network, \
                                 or declare a volume without disk for a directory VMs share"
                            );
                        }
                    }
                    entry.set("volume", Node::string(name));
                }
            }
            entry.set("target", Node::string(target));
            entry.set("read_only", Node::bool(read_only));
            normalized.push(Node::Map(entry));
        }
        svc.set("mounts", Node::Seq(normalized));
    }
    unreachable_through_writable(&sources)?;
    Ok(sources)
}

/// A resolved source QEMU's `-fsdev path=` can take: one without a comma.
fn qemu_path(resolved: PathBuf, place: &str) -> Result<PathBuf> {
    if resolved.to_string_lossy().contains(',') {
        bail!(
            "{place}.source {} has a comma, which QEMU cannot take",
            resolved.display()
        );
    }
    Ok(resolved)
}

/// Give each volume mount its directory, `<state_dir>/volumes/<name>`, or
/// for a disk its image, `<state_dir>/volumes/<name>.img`, made at launch,
/// and check that no source of the project, `sources` or a volume, lies
/// inside or is reached through another, writable, one.
///
/// # Errors
/// A volume mount with no state directory to keep it in, a directory QEMU
/// cannot take, or a source reached through a writable one.
pub fn place_volumes(
    services: &mut Map,
    volumes: &BTreeMap<String, Volume>,
    state_dir: Result<&Path, &str>,
    sources: &[Source],
) -> Result<()> {
    let mut sources = sources.to_vec();
    for (vm, svc) in services.iter_mut() {
        let vm = vm.to_text();
        let Some(Node::Seq(mounts)) = svc.as_map_mut().and_then(|svc| svc.get_mut("mounts")) else {
            continue;
        };
        for (index, mount) in mounts.iter_mut().enumerate() {
            let place = format!("{vm}: mounts[{index}]");
            let Some(entry) = mount.as_map() else {
                continue;
            };
            let Some(name) = entry.get("volume").and_then(Node::as_str) else {
                continue;
            };
            let state_dir = state_dir.map_err(|error| {
                anyhow::anyhow!("{place}: no directory to keep volume {name} in: {error}")
            })?;
            let disk = matches!(volumes.get(name), Some(Volume::Disk { .. }));
            let mut placed = Map::new();
            placed.set("volume", Node::string(name));
            let (written, resolved) = if disk {
                let written = state_dir.join(VOLUMES_DIR).join(format!("{name}.img"));
                let resolved = resolve(&written);
                placed.set("image", Node::string(resolved.to_string_lossy()));
                (written, resolved)
            } else {
                let written = state_dir.join(VOLUMES_DIR).join(name);
                let resolved = qemu_path(resolve(&written), &place)?;
                placed.set("source", Node::string(resolved.to_string_lossy()));
                (written, resolved)
            };
            let read_only = entry.get("read_only").and_then(Node::as_bool) == Some(true);
            for key in ["target", "read_only"] {
                if let Some(value) = entry.get(key) {
                    placed.set(key, value.clone());
                }
            }
            *mount = Node::Map(placed);
            sources.push(Source {
                place,
                written,
                resolved,
                read_only,
            });
        }
    }
    unreachable_through_writable(&sources)
}

/// No source lies inside a writable source, or is reached through one on the
/// way to resolving it. A writable source may repeat another source exactly.
fn unreachable_through_writable(sources: &[Source]) -> Result<()> {
    for source in sources {
        let (_, visited) = resolve_visiting(&source.written);
        for writable in sources.iter().filter(|other| !other.read_only) {
            if let Some(through) = visited
                .iter()
                .find(|path| path.starts_with(&writable.resolved) && **path != writable.resolved)
            {
                bail!(
                    "{}.source {} is reached through {}, inside the writable source of {}; a \
                     guest could redirect it, so mount a directory outside every writable one",
                    source.place,
                    source.written.display(),
                    through.display(),
                    writable.place
                );
            }
        }
    }
    Ok(())
}

/// What a mount's source names: a host directory, absolute but not resolved, or a volume.
fn mount_source(
    source: Option<&Node>,
    base: &Path,
    inputs: &BTreeMap<String, PathBuf>,
    volumes: &BTreeMap<String, Volume>,
    place: &str,
) -> Result<Named> {
    match source {
        None => {
            bail!("{place}.source is required: a directory, {{input: NAME}} or {{volume: NAME}}")
        }
        Some(Node::Map(reference)) => {
            if reference.len() != 1 {
                bail!(
                    "{place}.source must be a directory, {{input: NAME}} or {{volume: NAME}}, \
                     got {}",
                    Node::Map(reference.clone()).repr()
                );
            }
            known_keys(
                reference,
                &["input", "volume"],
                &format!("{place}.source"),
                "a source",
            )?;
            if let Some(volume) = reference.get("volume") {
                let Some(name) = volume.as_str() else {
                    bail!("{place}.source.volume must name a volume");
                };
                if volumes.contains_key(name) {
                    return Ok(Named::Volume(name.to_owned()));
                }
                let declared: Vec<&str> = volumes.keys().map(String::as_str).collect();
                bail!(
                    "{place}.source: volume {} is not declared; {}",
                    repr_str(name),
                    if declared.is_empty() {
                        "declare it under the top-level volumes".to_owned()
                    } else {
                        format!("the project declares {}", declared.join(", "))
                    }
                );
            }
            let Some(name) = reference.get("input").and_then(Node::as_str) else {
                bail!("{place}.source.input must name an input");
            };
            match inputs.get(name) {
                Some(path) => Ok(Named::Path(path.clone())),
                None if inputs.is_empty() => bail!(
                    "{place}.source: input {} is not declared; only a global project in \
                     $XDG_CONFIG_HOME/pontoon/config.yml declares inputs",
                    repr_str(name)
                ),
                None => {
                    let declared: Vec<&str> = inputs.keys().map(String::as_str).collect();
                    bail!(
                        "{place}.source: input {} is not declared; the project declares {}",
                        repr_str(name),
                        declared.join(", ")
                    );
                }
            }
        }
        Some(node) => match node.as_str().filter(|path| !path.is_empty()) {
            Some(path) => Ok(Named::Path(base.join(path))),
            None => bail!(
                "{place}.source must be a directory, {{input: NAME}} or {{volume: NAME}}, got {}",
                node.repr()
            ),
        },
    }
}

/// The directory, under the project directory, a mount without a target
/// takes: its input's or volume's name, else its source's last component.
fn default_target(source: Option<&Node>, named: &Named, place: &str) -> Result<String> {
    let written = match named {
        Named::Volume(name) => return Ok(name.clone()),
        Named::Path(written) => written,
    };
    if let Some(name) = source
        .and_then(Node::as_map)
        .and_then(|reference| reference.get("input"))
        .and_then(Node::as_str)
    {
        return Ok(name.to_owned());
    }
    let mut parts: Vec<&std::ffi::OsStr> = Vec::new();
    for part in written.components() {
        match part {
            Component::Normal(name) => parts.push(name),
            Component::ParentDir => {
                parts.pop();
            }
            _ => {}
        }
    }
    match parts.last() {
        Some(name) => Ok(name.to_string_lossy().into_owned()),
        None => bail!(
            "{place}.target is required: the source {} has no name to take a default from",
            written.display()
        ),
    }
}

/// Give each mount without a target its default, `/<project>/<name>`, and
/// check that no two of a service's targets overlap.
///
/// # Errors
/// A default that is not a usable guest directory, or overlapping targets.
pub fn place_mounts(services: &mut Map, project: &str) -> Result<()> {
    for (vm, svc) in services.iter_mut() {
        let vm = vm.to_text();
        let Some(Node::Seq(mounts)) = svc.as_map_mut().and_then(|svc| svc.get_mut("mounts")) else {
            continue;
        };
        let mut targets: Vec<String> = Vec::new();
        for (index, mount) in mounts.iter_mut().enumerate() {
            let place = format!("{vm}: mounts[{index}]");
            let Some(mount) = mount.as_map_mut() else {
                continue;
            };
            let Some(written) = mount.get("target").and_then(Node::as_str) else {
                continue;
            };
            let target = if written.starts_with('/') {
                written.to_owned()
            } else {
                let target = format!("/{project}/{written}");
                guest_dir(&target, &format!("{place} has no target, and its default"))
                    .map_err(|error| anyhow::anyhow!("{error}; give it a target"))?;
                mount.set("target", Node::string(target.clone()));
                target
            };
            if let Some(taken) = targets.iter().find(|taken| {
                Path::new(&target).starts_with(taken.as_str())
                    || Path::new(taken.as_str()).starts_with(&target)
            }) {
                bail!("{place}: target {target} overlaps the target {taken} of another mount");
            }
            targets.push(target);
        }
    }
    Ok(())
}

/// A mount's guest directory: absolute, without `.` or `..`, of characters
/// the guest's init splits and quotes safely, and clear of pontoon's own.
/// `what` names it in an error.
fn guest_dir(text: &str, what: &str) -> Result<()> {
    let plain = text.len() > 1
        && text.starts_with('/')
        && !text.ends_with('/')
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-+@".contains(&b))
        && Path::new(text)
            .components()
            .all(|part| matches!(part, Component::RootDir | Component::Normal(_)))
        && !text.contains("//");
    if !plain {
        bail!(
            "{what} {} must be an absolute guest directory other than / of letters, \
             digits and ._-+@, without . or .. parts",
            repr_str(text)
        );
    }
    if let Some(reserved) = GUEST_RESERVED.iter().find(|reserved| {
        Path::new(text).starts_with(reserved) || Path::new(reserved).starts_with(text)
    }) {
        bail!("{what} {text} overlaps {reserved}, which pontoon's init uses");
    }
    Ok(())
}

/// Refuse a host file pontoon reads for a guest (a `file` secret, the kernel)
/// whose path is reached through a writable mount source of the project,
/// where a guest could plant a link that retargets it.
///
/// # Errors
/// `path` is, naming the mount.
pub fn host_file_unreachable(what: &str, path: &Path, services: &Map) -> Result<()> {
    let (_, visited) = resolve_visiting(path);
    for (vm, svc) in services_of(services) {
        let Some(Node::Seq(mounts)) = svc.get("mounts") else {
            continue;
        };
        for (index, mount) in mounts.iter().filter_map(Node::as_map).enumerate() {
            if mount.get("read_only").and_then(Node::as_bool) != Some(false) {
                continue;
            }
            let Some(source) = mount.get("source").and_then(Node::as_str) else {
                continue;
            };
            if let Some(through) = visited
                .iter()
                .find(|seen| seen.starts_with(source) && seen.as_path() != Path::new(source))
            {
                bail!(
                    "{what} {} is reached through {}, inside {vm}'s writable mounts[{index}] \
                     source {source}; a guest could redirect it, so keep it outside every \
                     writable mount",
                    path.display(),
                    through.display()
                );
            }
        }
    }
    Ok(())
}

/// No mount of a global project exposes what the host keeps from guests:
/// none may hold pontoon's configuration directory `config_dir` (its grants,
/// layers and secret files) or be writable inside it, and none may hold a
/// `protected` path (a `file` secret's source, the kernel).
///
/// # Errors
/// The first mount that would.
pub fn unexposed(services: &Map, config_dir: &Path, protected: &[PathBuf]) -> Result<()> {
    for (vm, svc) in services_of(services) {
        let Some(Node::Seq(mounts)) = svc.get("mounts") else {
            continue;
        };
        for (index, mount) in mounts.iter().filter_map(Node::as_map).enumerate() {
            let Some(source) = mount.get("source").and_then(Node::as_str) else {
                continue;
            };
            let source = Path::new(source);
            let read_only = mount.get("read_only").and_then(Node::as_bool) == Some(true);
            let exposed = if config_dir.starts_with(source)
                || (!read_only && source.starts_with(config_dir))
            {
                Some(config_dir)
            } else {
                protected
                    .iter()
                    .map(PathBuf::as_path)
                    .find(|path| path.starts_with(source))
            };
            if let Some(exposed) = exposed {
                bail!(
                    "{vm}: mounts[{index}].source {} would expose {} to the guest; mount a \
                     directory that does not hold it, or one inside {} read-only",
                    source.display(),
                    exposed.display(),
                    config_dir.display()
                );
            }
        }
    }
    Ok(())
}

/// Every network attachment, mount, the console and exec agent's port, the
/// 9p share, the balloon, a scratch disk, a disk root and a vsock device each
/// take one of the [`VIRTIO_TRANSPORTS`] slots of the microvm machine's PCI Express bus.
///
/// # Errors
/// A service that needs more.
pub fn transports(services: &Map) -> Result<()> {
    for (vm, svc) in services_of(services) {
        let networks = attachments(svc).count();
        let mounts = match svc.get("mounts") {
            Some(Node::Seq(mounts)) => mounts.len(),
            _ => 0,
        };
        let networks = networks
            + match svc.get("attachments") {
                Some(Node::Seq(attached)) => attached.len(),
                _ => 0,
            };
        let vsock = usize::from(svc.get("vsock").and_then(Node::as_bool) == Some(true));
        let scratch = usize::from(svc.get("scratch").is_some());
        let root = usize::from(crate::diskroot::of(svc));
        let needed = FIXED_TRANSPORTS + networks + mounts + vsock + scratch + root;
        if needed > VIRTIO_TRANSPORTS {
            bail!(
                "{vm}: needs {needed} virtio devices ({networks} networks and attachments, {mounts} mounts, \
                 {vsock} vsock, {scratch} scratch, {root} disk root and {FIXED_TRANSPORTS} of pontoon's own), but QEMU's \
                 microvm machine's PCIe bus takes {VIRTIO_TRANSPORTS}; drop some networks or mounts"
            );
        }
    }
    Ok(())
}

/// Refuse `kernel_args` keys pontoon writes itself, and keys or values that
/// would write more than one argument: whitespace or a `"` anywhere, `=` in a key.
///
/// # Errors
/// The first such key or value.
pub fn kernel_args(services: &Map) -> Result<()> {
    let splits = |text: &str| text.chars().any(|c| c.is_whitespace() || c == '"');
    for (vm, svc) in services_of(services) {
        let Some(args) = svc.get("kernel_args").and_then(Node::as_map) else {
            continue;
        };
        for (key, value) in args.iter() {
            let key = key.key_text();
            if key.is_empty() || splits(&key) || key.contains('=') {
                bail!(
                    "{vm}: kernel_args key {} must be one word without '=' or '\"'",
                    repr_str(&key)
                );
            }
            if value.scalar_text().is_some_and(splits) {
                bail!(
                    "{vm}: kernel_args.{key} must be one word, without whitespace or '\"'; got {}",
                    value.repr()
                );
            }
        }
        if let Some(key) = args
            .str_keys()
            .find(|key| RESERVED_KERNEL_ARGS.contains(key))
        {
            bail!(
                "{vm}: kernel_args.{key} is pontoon's own; it sets {}",
                RESERVED_KERNEL_ARGS.join(", ")
            );
        }
    }
    Ok(())
}

/// Refuse keys pontoon no longer reads, rather than ignore them.
///
/// # Errors
/// `defaults.initrd`, `defaults.mcp`, or a service's `kernel`, `initrd` or `shares`.
pub fn reject_removed(defaults: &Map, services: &Map) -> Result<()> {
    if defaults.contains("initrd") {
        bail!("defaults.initrd is no longer supported: {BOOT_FROM_LAYERS}");
    }
    if defaults.contains("mcp") {
        bail!(
            "defaults.mcp is no longer supported: its only setting, hide_tools, went with the tools it hid"
        );
    }
    for (vm, svc) in services.iter() {
        let Some(svc) = svc.as_map() else { continue };
        if svc.contains("kernel") {
            bail!(
                "{}: kernel is no longer supported: every VM boots defaults.kernel",
                vm.to_text()
            );
        }
        if svc.contains("shares") {
            bail!(
                "{}: shares is no longer supported: list the directories under mounts, \
                 {{source, target, read_only}}, which pontoon mounts in the guest itself",
                vm.to_text()
            );
        }
        if svc.contains("initrd") {
            bail!(
                "{}: initrd is no longer supported: {BOOT_FROM_LAYERS}",
                vm.to_text()
            );
        }
    }
    Ok(())
}

/// Every service a mapping (null is an empty one), its networks a mapping of
/// attachments, each a mapping or null; every top-level network a mapping or null.
///
/// # Errors
/// Any of these of another type.
pub fn shapes(networks: &mut Map, services: &mut Map) -> Result<()> {
    for (net, net_cfg) in networks.iter() {
        if !(net_cfg.is_null() || net_cfg.as_map().is_some()) {
            bail!(
                "networks.{} must be a mapping, got {}",
                net.to_text(),
                net_cfg.repr()
            );
        }
    }
    for (vm, svc) in services.iter_mut() {
        if svc.is_null() {
            *svc = Node::Map(Map::new());
        }
        let Some(svc) = svc.as_map_mut() else {
            bail!(
                "{}: a service must be a mapping, got {}",
                vm.to_text(),
                svc.repr()
            );
        };
        match svc.get("networks") {
            None => {}
            Some(nets) if nets.is_null() => {}
            Some(Node::Map(nets)) => {
                for (net, attachment) in nets.iter() {
                    if !(attachment.is_null() || attachment.as_map().is_some()) {
                        bail!(
                            "{}: networks.{} must be a mapping, got {}",
                            vm.to_text(),
                            net.to_text(),
                            attachment.repr()
                        );
                    }
                }
            }
            Some(other) => bail!(
                "{}: networks must be a mapping, got {}",
                vm.to_text(),
                other.repr()
            ),
        }
    }
    Ok(())
}

/// Every service names the layers its initrd is built from: a non-empty list of layer directory names,
/// each once and none with whitespace, which ends a path in a Dockerfile line.
///
/// # Errors
/// A service with no layers, a layer that is not a plain directory name, or one listed twice.
pub fn layers(services: &Map) -> Result<()> {
    for (vm, svc) in services_of(services) {
        let layers = match svc.get("layers") {
            None => bail!(
                "{vm}: no layers; a VM boots the initrd `pontoon build` makes from them, \
                 so list at least one, as `layers: [base]`"
            ),
            Some(Node::Seq(layers)) if !layers.is_empty() => layers,
            Some(other) => bail!(
                "{vm}: layers must be a non-empty list of layer names, got {}",
                other.repr()
            ),
        };
        let mut seen = std::collections::BTreeSet::new();
        for layer in layers {
            let name = match layer.as_str() {
                Some(name)
                    if !name.is_empty() && !name.contains('/') && name != "." && name != ".." =>
                {
                    name
                }
                _ => bail!("{vm}: layer {} is not a layer directory name", layer.repr()),
            };
            if name.chars().any(char::is_whitespace) {
                bail!(
                    "{vm}: layer {} holds whitespace, which a layer directory name may not",
                    layer.repr()
                );
            }
            if !seen.insert(name) {
                bail!("{vm}: layer {name} is listed twice; a VM takes each of its layers once");
            }
        }
    }
    Ok(())
}

/// Refuse service names that are not a hostname, network names that are not a plain path component,
/// and names pontoon's own files take.
///
/// # Errors
/// Every bad name, one per line.
pub fn names(networks: &Map, services: &Map) -> Result<()> {
    let mut problems = Vec::new();
    let attached = services
        .iter()
        .filter_map(|(_, svc)| svc.as_map()?.get("networks")?.as_map());
    let mut network_names: Vec<&Node> = Vec::new();
    for net in std::iter::once(networks)
        .chain(attached)
        .flat_map(Map::keys)
    {
        if !network_names.iter().any(|known| known.same_key(net)) {
            network_names.push(net);
        }
    }
    for (vm, _) in services.iter() {
        if vm.as_str().is_some_and(|vm| RESERVED_NAMES.contains(&vm)) {
            problems.push(format!(
                "service name {} is reserved for pontoon's own files — rename the service",
                vm.repr()
            ));
        }
    }
    for vm in services.keys() {
        if !vm.as_str().is_some_and(valid_hostname) {
            problems.push(format!(
                "invalid service name {}: it is the VM's hostname, so 1-63 lowercase letters, digits or '-', \
                 starting and ending with a letter or digit",
                vm.repr()
            ));
        }
    }
    for net in network_names {
        if !net.as_str().is_some_and(valid_name) {
            problems.push(format!(
                "invalid network name {}: must be lowercase letters, digits, '-' or '_', starting with a letter or digit",
                net.repr()
            ));
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        bail!("{}", problems.join("\n"))
    }
}

/// Every network a service attaches to is declared at the top level, where its bridge comes from.
///
/// # Errors
/// The first attachment to an undeclared network.
pub fn declared_networks(networks: &Map, services: &Map) -> Result<()> {
    for (vm, svc) in services_of(services) {
        for (net, _) in attachments(svc) {
            if !networks.contains(net) {
                bail!("{vm}: networks.{net} is not declared under the top-level networks");
            }
        }
    }
    Ok(())
}

fn services_of(services: &Map) -> impl Iterator<Item = (&str, &Map)> {
    services
        .iter()
        .filter_map(|(vm, svc)| Some((vm.as_str()?, svc.as_map()?)))
}

/// Link networks: a direct socket between exactly two VMs, the first in services order listening.
///
/// # Errors
/// A link network with other than two VMs on it.
pub fn links(networks: &Map, services: &Map) -> Result<Vec<Link>> {
    let mut links = Vec::new();
    for (net, net_cfg) in networks.iter() {
        let Some(net) = net.as_str() else { continue };
        if !net_cfg
            .as_map()
            .and_then(|cfg| cfg.get("link"))
            .is_some_and(Node::truthy)
        {
            continue;
        }
        let users: Vec<&str> = services_of(services)
            .filter(|(_, svc)| attachments(svc).any(|(n, _)| n == net))
            .map(|(vm, _)| vm)
            .collect();
        if let [listener, connector] = users[..] {
            links.push(Link {
                network: net.to_owned(),
                listener: listener.to_owned(),
                connector: connector.to_owned(),
            });
        } else {
            let listed: Vec<String> = users.iter().map(|vm| repr_str(vm)).collect();
            bail!(
                "link network {} must connect exactly 2 services, got {}: [{}]",
                repr_str(net),
                users.len(),
                listed.join(", ")
            );
        }
    }
    Ok(links)
}

/// Refuse `masquerade`: forwarding and NAT are the router image's own configuration, not pontoon's.
///
/// # Errors
/// Any attachment setting it.
pub fn reject_masquerade(services: &Map) -> Result<()> {
    for (vm, svc) in services_of(services) {
        for (net, attachment) in attachments(svc) {
            if attachment
                .as_map()
                .is_some_and(|cfg| cfg.contains("masquerade"))
            {
                bail!(
                    "{vm}: networks.{net}.masquerade is not supported; pontoon does not configure forwarding or NAT \
                     in guests. Enable them in the router's own layer, e.g. a start script run through svc.pre that \
                     sets net.ipv4.ip_forward=1 and runs `iptables -t nat -A POSTROUTING -o ethN -j MASQUERADE`, or \
                     pass kernel_args to a project-supplied init.sh"
                );
            }
        }
    }
    Ok(())
}

/// Normalise each attachment's `capture` to `{snaplen: BYTES | null}`, or drop it when off.
///
/// # Errors
/// A capture that is not true, false or `{snaplen}`, or a snaplen that is
/// not a whole number of bytes a pcap header can hold, from 1.
pub fn captures(services: &mut Map) -> Result<()> {
    for (vm, svc) in services.iter_mut() {
        let vm = vm.to_text();
        let Some(nets) = svc
            .as_map_mut()
            .and_then(|svc| svc.get_mut("networks"))
            .and_then(Node::as_map_mut)
        else {
            continue;
        };
        for (net, attachment) in nets.iter_mut() {
            let Some(cfg) = attachment.as_map_mut() else {
                continue;
            };
            let Some(capture) = cfg.get("capture") else {
                continue;
            };
            let place = format!("{vm}: networks.{}.capture", net.to_text());
            if capture.is_null() || capture.as_bool() == Some(false) {
                cfg.remove("capture");
                continue;
            }
            let empty = Map::new();
            let spec = match capture {
                _ if capture.as_bool() == Some(true) => &empty,
                Node::Map(spec) if spec.keys().all(|key| key.as_str() == Some("snaplen")) => spec,
                _ => bail!("{place} must be true, false or {{snaplen: BYTES}}"),
            };
            let snaplen = match spec.get("snaplen") {
                None => Node::null(),
                Some(snaplen) if snaplen.is_null() => Node::null(),
                Some(Node::Scalar(Scalar {
                    kind: Kind::Int(bytes),
                    ..
                })) if (1..=i64::from(u32::MAX)).contains(bytes) => Node::int(*bytes),
                Some(other) => bail!(
                    "{place}.snaplen must be a number of bytes from 1 to {}, got {}",
                    u32::MAX,
                    other.repr()
                ),
            };
            let mut normalized = Map::new();
            normalized.set("snaplen", snaplen);
            cfg.set("capture", Node::Map(normalized));
        }
    }
    Ok(())
}

/// Each attachment's `ipv4_address` and `gateway`, when set, is an IPv4
/// address: both reach the kernel command line as written. An address lies
/// in its network's subnet, when the network has one, is not the address a
/// routed network's own gateway takes, and is no other VM's on that network.
/// An empty or null value is unset.
///
/// # Errors
/// The first value that is not an address, or address that is outside its
/// subnet, the gateway's, or taken twice.
pub fn addresses(networks: &Map, services: &Map) -> Result<()> {
    let ipv4 = |value: &Node, place: &str| -> Result<Ipv4Addr> {
        match value.as_str().and_then(|text| text.parse().ok()) {
            Some(address) => Ok(address),
            None => bail!(
                "{place} {} is not an IPv4 address, such as 10.0.0.2",
                value.repr()
            ),
        }
    };
    let mut seen: Vec<(&str, Ipv4Addr, &str)> = Vec::new();
    for (vm, svc) in services_of(services) {
        for (net, attachment) in attachments(svc) {
            let field = |key: &str| {
                attachment
                    .as_map()
                    .and_then(|cfg| cfg.get(key))
                    .filter(|value| value.truthy())
            };
            if let Some(gateway) = field("gateway") {
                ipv4(gateway, &format!("{vm}: networks.{net}.gateway"))?;
            }
            let Some(written) = field("ipv4_address") else {
                continue;
            };
            let place = format!("{vm}: networks.{net}.ipv4_address");
            let address = ipv4(written, &place)?;
            let net_cfg = networks.get(net).and_then(Node::as_map);
            if let Some(net_cfg) = net_cfg
                && let Some(cidr) = subnet(net, net_cfg)?
            {
                if !cidr.contains(address) {
                    bail!("{place} {address} is outside the network's subnet {cidr}");
                }
                if routed(net_cfg) && crate::switch::gateway_address(cidr) == address {
                    bail!(
                        "{place} {address} is the address of the network's own gateway, which \
                         its VMs route through; give the VM another"
                    );
                }
            }
            if let Some((_, _, owner)) = seen.iter().find(|(n, a, _)| *n == net && *a == address) {
                bail!("{place} {address} is already {owner}'s");
            }
            seen.push((net, address, vm));
        }
    }
    Ok(())
}

/// Every network's `subnet`, when set, is an IPv4 `ADDRESS/PREFIX`.
///
/// # Errors
/// The first that is not.
pub fn subnets(networks: &Map) -> Result<()> {
    for (net, net_cfg) in networks.iter() {
        if let Some(net_cfg) = net_cfg.as_map() {
            subnet(&net.to_text(), net_cfg)?;
        }
    }
    Ok(())
}

/// The subnet of the network `net`, whose settings are `net_cfg`; an empty
/// or null one is unset.
fn subnet(net: &str, net_cfg: &Map) -> Result<Option<Cidr>> {
    let Some(written) = net_cfg.get("subnet").filter(|subnet| subnet.truthy()) else {
        return Ok(None);
    };
    let written = written.to_text();
    match Cidr::parse(&written) {
        Some(cidr) => Ok(Some(cidr)),
        None => bail!("networks.{net}: subnet {written} is not an IPv4 ADDRESS/PREFIX"),
    }
}

/// Whether a network with the settings `net_cfg` is routed out through a
/// gateway: it has `egress`, or destinations its `allow` opens.
fn routed(net_cfg: &Map) -> bool {
    net_cfg.get("egress").and_then(Node::as_bool) == Some(true)
        || matches!(net_cfg.get("allow"), Some(Node::Seq(entries)) if !entries.is_empty())
}

/// At most one `gateway` per service: the guest has one default route, and
/// further routes are `net.route`'s.
///
/// # Errors
/// A service with a gateway on more than one network.
pub fn gateways(services: &Map) -> Result<()> {
    for (vm, svc) in services_of(services) {
        let nets: Vec<&str> = attachments(svc)
            .filter(|(_, attachment)| {
                attachment
                    .as_map()
                    .and_then(|cfg| cfg.get("gateway"))
                    .is_some_and(Node::truthy)
            })
            .map(|(net, _)| net)
            .collect();
        if let [first, second, ..] = nets.as_slice() {
            bail!(
                "{vm}: networks.{first} and networks.{second} both set a gateway, but a VM has one \
                 default route; keep one and route the others with kernel_args net.route (DEST=GW,DEST=GW)"
            );
        }
    }
    Ok(())
}

/// A service's `root`: `ram` (the default) or `disk`, which takes its
/// writable layer from the service's scratch disk.
///
/// # Errors
/// Another value, or `disk` without `scratch`.
pub fn root(services: &Map) -> Result<()> {
    for (vm, svc) in services_of(services) {
        let Some(node) = svc.get(crate::diskroot::KEY) else {
            continue;
        };
        match node.as_str() {
            Some(crate::diskroot::RAM) => {}
            Some(crate::diskroot::DISK) if svc.get("scratch").is_some() => {}
            Some(crate::diskroot::DISK) => bail!(
                "{vm}: root: disk keeps what the VM writes on its scratch disk; give it one, \
                 such as scratch: {{size: 20g, target: /home/pontoon}}"
            ),
            _ => bail!("{vm}: root must be ram or disk, got {}", node.repr()),
        }
    }
    Ok(())
}

/// A service's `scratch: {size, target}`: a size pontoon formats (`20g`),
/// held as the text written, and a plain guest directory clear of pontoon's
/// own. [`scratch_clear_of_mounts`] checks it against the service's mounts
/// once each has its target.
///
/// # Errors
/// A malformed entry, a size out of range, or a target that overlaps pontoon's own.
pub fn scratch(services: &mut Map) -> Result<()> {
    for (vm, svc) in services.iter_mut() {
        let vm = vm.to_text();
        let Some(svc) = svc.as_map_mut() else {
            continue;
        };
        let Some(node) = svc.get_mut("scratch") else {
            continue;
        };
        let Some(scratch) = node.as_map_mut() else {
            bail!(
                "{vm}: scratch must be a mapping of size and target, got {}",
                node.repr()
            );
        };
        known_keys(scratch, &SCRATCH_KEYS, &format!("{vm}.scratch"), "scratch")?;
        let size = scratch
            .get_mut("size")
            .ok_or_else(|| anyhow!("{vm}: scratch needs a size, such as 20g"))?;
        let text = size
            .scalar_text()
            .filter(|_| !size.is_null())
            .map(str::to_owned);
        let bytes = text
            .as_deref()
            .and_then(parse_memory)
            .and_then(|mb| mb.checked_mul(1 << 20));
        let Some((text, bytes)) = text.zip(bytes) else {
            bail!(
                "{vm}: scratch.size must be a size such as 512m or 20g, got {}",
                size.repr()
            );
        };
        if !(crate::scratch::MIN_BYTES..=crate::scratch::MAX_BYTES).contains(&bytes) {
            bail!("{vm}: scratch.size {text} must be from 64m to 16383g");
        }
        *size = Node::string(&text);
        let Some(target) = scratch.get("target").and_then(Node::as_str) else {
            bail!("{vm}: scratch needs a target, the guest directory it is mounted at");
        };
        guest_dir(target, &format!("{vm}: scratch.target"))?;
    }
    Ok(())
}

/// Each service's scratch disk covers none of its mounts and sits inside no
/// read-only one. The init mounts the disk after the mounts: it may sit
/// inside a writable one, where its directory can be made, but no mount may
/// sit inside it, where the disk would hide it. The mounts' targets are
/// those [`place_mounts`] leaves.
///
/// # Errors
/// The first scratch target that overlaps a mount's.
pub fn scratch_clear_of_mounts(services: &Map) -> Result<()> {
    for (vm, svc) in services_of(services) {
        let Some((_, target)) = crate::scratch::of(svc) else {
            continue;
        };
        let Some(Node::Seq(mounts)) = svc.get("mounts") else {
            continue;
        };
        for mount in mounts.iter().filter_map(Node::as_map) {
            let Some(mount_target) = mount.get("target").and_then(Node::as_str) else {
                continue;
            };
            if Path::new(mount_target).starts_with(target) {
                bail!("{vm}: scratch.target {target} would cover the mount at {mount_target}");
            }
            let writable = mount.get("read_only").and_then(Node::as_bool) == Some(false);
            if Path::new(target).starts_with(mount_target) && !writable {
                bail!(
                    "{vm}: scratch.target {target} is inside the read-only mount at {mount_target}"
                );
            }
        }
    }
    Ok(())
}

/// `console`, when given, is `{user, workdir}`: who the serial console's
/// shell, and by default `pontoon shell`'s, runs as and where it starts. Both reach the guest's init on the
/// kernel command line, so each is of characters it uses unquoted: a plain
/// user name and a guest directory as a mount target is.
///
/// # Errors
/// A service whose `console` is anything else.
pub fn console(services: &Map) -> Result<()> {
    for (vm, svc) in services_of(services) {
        let Some(console) = svc.get("console") else {
            continue;
        };
        let Some(console) = console.as_map() else {
            bail!(
                "{vm}: console must be a mapping of user, workdir and tmux, got {}",
                console.repr()
            );
        };
        known_keys(console, &CONSOLE_KEYS, &format!("{vm}.console"), "console")?;
        if let Some(user) = console.get("user") {
            let name = user.as_str().unwrap_or_default();
            let plain = name.len() <= 32
                && name.starts_with(|c: char| c.is_ascii_lowercase() || c == '_')
                && name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-".contains(&b));
            if !plain {
                bail!(
                    "{vm}: console.user must be a user name of lowercase letters, digits, _ and -, \
                     got {}",
                    user.repr()
                );
            }
        }
        if let Some(workdir) = console.get("workdir") {
            let Some(text) = workdir.as_str() else {
                bail!(
                    "{vm}: console.workdir must be a guest directory, got {}",
                    workdir.repr()
                );
            };
            guest_dir(text, &format!("{vm}: console.workdir"))?;
        }
        if let Some(tmux) = console.get("tmux")
            && tmux.as_bool().is_none()
        {
            bail!(
                "{vm}: console.tmux must be true or false, got {}",
                tmux.repr()
            );
        }
    }
    Ok(())
}

/// The most CPUs a VM may have: the guest kernel's `NR_CPUS` (see its
/// Dockerfile), past which it ignores the rest.
pub const MAX_CPUS: i64 = 64;

/// `cpus`, when given, is a whole number from 1 to [`MAX_CPUS`].
///
/// # Errors
/// A service whose `cpus` is anything else.
pub fn cpus(services: &Map) -> Result<()> {
    for (vm, svc) in services_of(services) {
        let Some(cpus) = svc.get("cpus") else {
            continue;
        };
        let valid = cpus
            .scalar_text()
            .filter(|_| !cpus.is_null())
            .and_then(|text| text.parse::<i64>().ok())
            .is_some_and(|count| (1..=MAX_CPUS).contains(&count));
        if !valid {
            bail!(
                "{vm}: cpus must be a whole number from 1 to {MAX_CPUS}, got {}",
                cpus.repr()
            );
        }
    }
    Ok(())
}

/// `vsock`, when given, is a boolean.
///
/// # Errors
/// A service whose `vsock` is anything else.
pub fn vsock(services: &Map) -> Result<()> {
    for (vm, svc) in services_of(services) {
        if let Some(vsock) = svc.get("vsock").filter(|vsock| vsock.as_bool().is_none()) {
            bail!("{vm}: vsock must be true or false, got {}", vsock.repr());
        }
    }
    Ok(())
}

/// A network's `internal`, `link`, `egress` and `host`, when given, are
/// booleans, a link network is not a host network, and an `mtu` is a
/// number in [`MTU_RANGE`] on a network of neither kind.
///
/// # Errors
/// A network whose `internal`, `link`, `egress` or `host` is anything else,
/// one that is both a link and a host network, or an `mtu` out of range or
/// on a link or host network.
pub fn network_flags(networks: &Map) -> Result<()> {
    for (net, net_cfg) in networks.iter() {
        let Some(net_cfg) = net_cfg.as_map() else {
            continue;
        };
        for flag in ["internal", "link", "egress", "host"] {
            if let Some(value) = net_cfg.get(flag).filter(|value| value.as_bool().is_none()) {
                bail!(
                    "networks.{}.{flag} must be true or false, got {}",
                    net.to_text(),
                    value.repr()
                );
            }
        }
        let flag = |key: &str| net_cfg.get(key).and_then(Node::as_bool) == Some(true);
        if flag("link") && flag("host") {
            bail!(
                "networks.{}: a link network cannot be a host network; it is a socket between two VMs, \
                 with no host bridge",
                net.to_text()
            );
        }
        if let Some(mtu) = net_cfg.get("mtu") {
            let net = net.to_text();
            if mtu
                .to_text()
                .parse::<u16>()
                .ok()
                .is_none_or(|mtu| !MTU_RANGE.contains(&mtu))
            {
                bail!(
                    "networks.{net}.mtu must be a number from {} to {}, got {}",
                    MTU_RANGE.start(),
                    MTU_RANGE.end(),
                    mtu.repr()
                );
            }
            if flag("link") || flag("host") {
                bail!(
                    "networks.{net}: mtu is for a network pontoon's switch carries; a {} network's \
                     frames go through {}",
                    if flag("link") { "link" } else { "host" },
                    if flag("link") {
                        "a stream socket"
                    } else {
                        "the host's bridge"
                    }
                );
            }
        }
    }
    Ok(())
}

/// An egress network, or one with an `allow`, has a subnet whose `.254`
/// its VMs route through, and is neither internal nor a link; each `allow`
/// entry is a TCP destination, `ADDRESS:PORT` or `ADDRESS/PREFIX:PORT`.
///
/// # Errors
/// A routed network that is internal, a link, or has no subnet with a
/// `.254` host address, or an `allow` that is not a list of destinations.
pub fn egress(networks: &Map) -> Result<()> {
    for (net, net_cfg) in networks.iter() {
        let Some(net_cfg) = net_cfg.as_map() else {
            continue;
        };
        let flag = |key: &str| net_cfg.get(key).and_then(Node::as_bool) == Some(true);
        let allow = match net_cfg.get("allow") {
            None => 0,
            Some(Node::Seq(entries)) => {
                for entry in entries {
                    if crate::egress::AllowEntry::parse(&entry.to_text()).is_none() {
                        bail!(
                            "networks.{}.allow: {} is not a TCP destination; write ADDRESS:PORT, \
                             ADDRESS/PREFIX:PORT or NAME:PORT, as 10.7.50.243:9080",
                            net.to_text(),
                            entry.repr()
                        );
                    }
                }
                entries.len()
            }
            Some(other) => bail!(
                "networks.{}.allow must be a list of HOST:PORT, got {}",
                net.to_text(),
                other.repr()
            ),
        };
        if !flag("egress") && allow == 0 {
            continue;
        }
        let net = net.to_text();
        let what = if flag("egress") { "egress" } else { "allow" };
        if flag("internal") {
            bail!(
                "networks.{net}: {what} and internal contradict each other; internal keeps the host, \
                 and so everything beyond it, off the network"
            );
        }
        if flag("link") {
            bail!(
                "networks.{net}: a link network cannot have {what}; it is a socket between two VMs, \
                 with no host bridge to route through"
            );
        }
        let Some(cidr) = subnet(&net, net_cfg)? else {
            bail!(
                "networks.{net}: {what} needs a subnet; its VMs reach what it opens through the \
                 subnet's .254 address"
            );
        };
        if cidr.host_address().is_none() {
            bail!(
                "networks.{net}: subnet {cidr} has no .254 address for the {what} gateway — change the subnet"
            );
        }
    }
    Ok(())
}

/// Megabytes in a memory size: `256m`, `1g`, or a plain number of megabytes.
#[must_use]
pub fn parse_memory(size: &str) -> Option<u64> {
    let size = size.trim().to_ascii_lowercase();
    let (digits, scale) = match size.as_bytes().last() {
        Some(b'm') => (&size[..size.len() - 1], 1),
        Some(b'g') => (&size[..size.len() - 1], 1024),
        _ => (size.as_str(), 1),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u64>().ok()?.checked_mul(scale)
}

/// Fields pontoon reads as text keep the text written: `memory` and each `kernel_args` value.
///
/// # Errors
/// A memory size that does not parse or is zero, or a kernel argument that is not a scalar.
pub fn scalars(services: &mut Map) -> Result<()> {
    for (vm, svc) in services.iter_mut() {
        let vm = vm.to_text();
        let Some(svc) = svc.as_map_mut() else {
            continue;
        };
        if let Some(memory) = svc.get_mut("memory") {
            match memory.scalar_text() {
                Some(text) if parse_memory(text).is_some_and(|megabytes| megabytes > 0) => {
                    *memory = Node::string(text);
                }
                _ => bail!(
                    "{vm}: memory {} is not a size like 256m or 1g",
                    memory.repr()
                ),
            }
        }
        match svc.get_mut("kernel_args") {
            None => {}
            Some(Node::Map(args)) => {
                for (key, value) in args.iter_mut() {
                    match value {
                        Node::Scalar(scalar) => {
                            let text = if scalar.kind == Kind::Null {
                                String::new()
                            } else {
                                scalar.text.clone()
                            };
                            *value = Node::string(text);
                        }
                        other => {
                            bail!(
                                "{vm}: kernel_args.{} must be a string, number or boolean, got {}",
                                key.to_text(),
                                other.repr()
                            );
                        }
                    }
                }
            }
            Some(args) if args.is_null() => {}
            Some(other) => bail!("{vm}: kernel_args must be a mapping, got {}", other.repr()),
        }
    }
    Ok(())
}

/// Every service `svc.pre` or `svc.start` names is one of the VM's layers, whose
/// `start:` the build puts at `/svc/<name>/start.sh` for the stdlib init to run.
///
/// # Errors
/// The first service named that is not in its VM's `layers`.
pub fn started_layers_listed(services: &Map) -> Result<()> {
    for (vm, svc) in services_of(services) {
        let Some(Node::Seq(layers)) = svc.get("layers") else {
            continue;
        };
        for (key, name) in started_services(svc) {
            if !layers
                .iter()
                .any(|layer| layer.as_str() == Some(name.as_str()))
            {
                bail!(
                    "{vm}: kernel_args.{key} names {}, which is not one of its layers; the stdlib init runs \
                     /svc/{name}/start.sh, built from that layer's start:, so add {name} to layers",
                    repr_str(&name)
                );
            }
        }
    }
    Ok(())
}

/// Each service's `secrets:`: the names of secrets it asks for, each once.
/// Which host secret fills a name is for the host's profile to grant.
///
/// # Errors
/// A list that is not of distinct valid names.
pub fn secrets(services: &Map) -> Result<()> {
    for (vm, svc) in services_of(services) {
        let Some(listed) = svc.get("secrets") else {
            continue;
        };
        let Node::Seq(listed) = listed else {
            bail!(
                "{vm}: secrets must be a list of secret names, got {}",
                listed.repr()
            );
        };
        for (index, name) in listed.iter().enumerate() {
            let Some(name) = name.as_str().filter(|name| valid_name(name)) else {
                bail!(
                    "{vm}: secrets entries must be secret names (lowercase letters, digits, '-' or '_'), got {}",
                    name.repr()
                );
            };
            if listed[..index]
                .iter()
                .any(|earlier| earlier.as_str() == Some(name))
            {
                bail!("{vm}: secret {} is listed twice", repr_str(name));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_default_target_is_named_for_the_source_as_written() {
        let name =
            |written: &str| default_target(None, &Named::Path(PathBuf::from(written)), "m").ok();
        assert_eq!(name("/p/data").as_deref(), Some("data"));
        assert_eq!(name("/p/data/").as_deref(), Some("data"));
        assert_eq!(name("/p/./data/.").as_deref(), Some("data"));
        assert_eq!(name("/p/data/..").as_deref(), Some("p"));
        assert_eq!(name("/p/.."), None);
        assert_eq!(name("/"), None);
        let mut input = Map::new();
        input.set("input", Node::string("reports"));
        assert_eq!(
            default_target(
                Some(&Node::Map(input)),
                &Named::Path(PathBuf::from("/elsewhere")),
                "m"
            )
            .unwrap(),
            "reports"
        );
        assert_eq!(
            default_target(None, &Named::Volume("home".to_owned()), "m").unwrap(),
            "home"
        );
    }

    fn parsed(text: &str) -> Map {
        match crate::yaml::parse(text).unwrap() {
            Some(Node::Map(map)) => map,
            other => panic!("not a mapping: {other:?}"),
        }
    }

    fn declared(names: &[&str]) -> BTreeMap<String, Volume> {
        names
            .iter()
            .map(|name| ((*name).to_owned(), Volume::Directory))
            .collect()
    }

    #[test]
    fn volumes_are_directories_or_disks() {
        let root = parsed("volumes: {home: {}, cache: null, ci: {disk: 2g}}");
        let mut expected = declared(&["cache", "home"]);
        expected.insert("ci".to_owned(), Volume::Disk { bytes: 2 << 30 });
        assert_eq!(volumes(root.get("volumes").cloned()).unwrap(), expected);
        assert!(volumes(None).unwrap().is_empty());
        for bad in [
            "volumes: {Home: {}}",
            "volumes: {home: {driver: local}}",
            "volumes: [home]",
            "volumes: {ci: {disk: 10m}}",
            "volumes: {ci: {disk: lots}}",
            "volumes: {ci: {disk: null}}",
        ] {
            let root = parsed(bad);
            assert!(volumes(root.get("volumes").cloned()).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_volume_mount_takes_its_directory_once_placed() {
        let mut services = parsed(
            "app:\n  mounts:\n    - {source: {volume: home}, target: /home/pontoon, read_only: false}\n    - {source: {volume: home}, read_only: true}\n",
        );
        let sources = mounts(
            &mut services,
            Path::new("/p"),
            &BTreeMap::new(),
            &declared(&["home"]),
        )
        .unwrap();
        assert_eq!(sources, [] as [Source; 0]);
        place_volumes(
            &mut services,
            &declared(&["home"]),
            Ok(Path::new("/state/shop")),
            &sources,
        )
        .unwrap();
        let mounts = services.get("app").and_then(Node::as_map).unwrap();
        let Some(Node::Seq(mounts)) = mounts.get("mounts") else {
            panic!("no mounts");
        };
        let first = mounts[0].as_map().unwrap();
        assert_eq!(
            first.get("source").and_then(Node::as_str),
            Some("/state/shop/volumes/home")
        );
        assert_eq!(first.get("volume").and_then(Node::as_str), Some("home"));
        assert_eq!(
            mounts[1]
                .as_map()
                .unwrap()
                .get("target")
                .and_then(Node::as_str),
            Some("home")
        );
    }

    #[test]
    fn a_volume_mount_needs_a_declared_volume_and_a_state_directory() {
        let text = "app:\n  mounts:\n    - {source: {volume: home}, read_only: false}\n";
        let error = mounts(
            &mut parsed(text),
            Path::new("/p"),
            &BTreeMap::new(),
            &BTreeMap::new(),
        )
        .unwrap_err();
        assert!(
            format!("{error}").contains("volume 'home' is not declared"),
            "{error}"
        );
        let both = "app:\n  mounts:\n    - {source: {volume: home, input: x}, read_only: false}\n";
        assert!(
            mounts(
                &mut parsed(both),
                Path::new("/p"),
                &BTreeMap::new(),
                &declared(&["home"])
            )
            .is_err()
        );
        let mut services = parsed(text);
        let sources = mounts(
            &mut services,
            Path::new("/p"),
            &BTreeMap::new(),
            &declared(&["home"]),
        )
        .unwrap();
        assert!(
            place_volumes(
                &mut services,
                &declared(&["home"]),
                Err("no home"),
                &sources
            )
            .is_err()
        );
    }

    #[test]
    fn no_volume_is_reached_through_a_writable_mount() {
        let text = "app:\n  mounts:\n    - {source: /state, target: /s, read_only: false}\n    - {source: {volume: home}, target: /h, read_only: true}\n";
        let mut services = parsed(text);
        let sources = mounts(
            &mut services,
            Path::new("/p"),
            &BTreeMap::new(),
            &declared(&["home"]),
        )
        .unwrap();
        let error = place_volumes(
            &mut services,
            &declared(&["home"]),
            Ok(Path::new("/state/shop")),
            &sources,
        )
        .unwrap_err();
        assert!(
            format!("{error}").contains("inside the writable source"),
            "{error}"
        );
        let text = "app:\n  mounts:\n    - {source: /state/shop/volumes/home/sub, target: /s, read_only: true}\n    - {source: {volume: home}, target: /h, read_only: false}\n";
        let mut services = parsed(text);
        let sources = mounts(
            &mut services,
            Path::new("/p"),
            &BTreeMap::new(),
            &declared(&["home"]),
        )
        .unwrap();
        assert!(
            place_volumes(
                &mut services,
                &declared(&["home"]),
                Ok(Path::new("/state/shop")),
                &sources
            )
            .is_err()
        );
    }

    fn disk(name: &str) -> BTreeMap<String, Volume> {
        BTreeMap::from([(name.to_owned(), Volume::Disk { bytes: 1 << 30 })])
    }

    #[test]
    fn a_disk_volume_takes_its_image_once_placed() {
        let mut services = parsed(
            "app:\n  mounts:\n    - {source: {volume: ci}, target: /var/lib/ci, read_only: false}\n",
        );
        let volumes = disk("ci");
        let sources = mounts(&mut services, Path::new("/p"), &BTreeMap::new(), &volumes).unwrap();
        place_volumes(
            &mut services,
            &volumes,
            Ok(Path::new("/state/shop")),
            &sources,
        )
        .unwrap();
        let app = services.get("app").and_then(Node::as_map).unwrap();
        let Some(Node::Seq(mounts)) = app.get("mounts") else {
            panic!("no mounts");
        };
        let mount = mounts[0].as_map().unwrap();
        assert_eq!(
            mount.get("image").and_then(Node::as_str),
            Some("/state/shop/volumes/ci.img")
        );
        assert!(mount.get("source").is_none(), "{mount:?}");
    }

    #[test]
    fn a_disk_volume_is_one_vm_s_read_write() {
        for text in [
            "app:\n  mounts:\n    - {source: {volume: ci}, target: /a, read_only: true}\n",
            "app:\n  mounts:\n    - {source: {volume: ci}, target: /a, read_only: false}\n    - {source: {volume: ci}, target: /b, read_only: false}\n",
            "a:\n  mounts:\n    - {source: {volume: ci}, target: /a, read_only: false}\nb:\n  mounts:\n    - {source: {volume: ci}, target: /a, read_only: false}\n",
        ] {
            let error = mounts(
                &mut parsed(text),
                Path::new("/p"),
                &BTreeMap::new(),
                &disk("ci"),
            )
            .unwrap_err();
            assert!(format!("{error}").contains("is a disk"), "{text}: {error}");
        }
    }
}
