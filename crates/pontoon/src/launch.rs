//! Launching VMs: `up`, `start` and `restart`.
//!
//! VMs launch in `depends_on` tiers, each booted and healthy before the next
//! starts. Status lines go to `status` (stderr in the CLI).

use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd, RawFd};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;
use std::process::Child;

use anyhow::{Context as _, Result, bail};

use crate::booted;
use crate::egress;
use crate::hostnet;
use crate::initrd::initrd_path;
use crate::kernel::{kernel_path, missing_options};
use crate::lifecycle::{remove_tree, stop_running};
use crate::logfile::log_contains;
use crate::paths::{ensure_dir, give_to_owner};
use crate::project::{CID_BASE_FILE, ENV_CID_BASE, Project, VSOCK_CID_BASE};
use crate::ps::BOOT_TOKEN;
use crate::qemu;
use crate::readiness::{BOOT_TIMEOUT, HEALTH_TIMEOUT, wait_healthy, wait_ready};
use crate::runtime::{CONSOLE_LOG, QEMU_LOG};
use crate::secret::{Delivery, SHARE_DIR, check_granted};
use crate::spawn::{RunAs, await_pidfile, reap_when_exited, spawn};
use crate::vmstate::{
    NamedQemu, VmState, proc_cmdline, project_vm_of, qemu_processes, qemu_run_dir_of,
};
use crate::yaml::{Node, repr_str};

/// Who the launch acts for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Caller {
    /// Under sudo, the caller's uid and gid: what pontoon creates is handed to them and QEMU runs as them.
    pub owner: Option<(u32, u32)>,
    /// The user whose QEMUs count as this project's.
    pub uid: u32,
}

/// `pontoon up`: launch the named VMs (default: all) and what they depend on
/// that are not running. A running VM is left running; a rebuilt initrd or
/// kernel or a changed environment is reported with the `pontoon restart` that applies it.
///
/// # Errors
/// An unknown VM, a missing kernel, initrd or host interface, a link network
/// launching without its other end, or a VM failing to launch, boot or pass
/// its healthcheck.
pub fn up(
    project: &Project,
    vms: &[String],
    caller: &Caller,
    status: &mut impl Write,
) -> Result<()> {
    // What runs is read under the lock: another pontoon may have been launching or stopping it.
    let _lock = project.lock("up", status)?;
    let targets = with_dependencies(project, &project.resolve_vm_names(vms)?);
    preflight(project, &targets)?;
    let running = project.running_vms(&targets)?;
    let to_start: Vec<String> = targets
        .iter()
        .filter(|vm| !running.iter().any(|(name, _)| name == *vm))
        .cloned()
        .collect();
    check_links(project, &to_start, "up")?;
    check_wiring(project, &to_start)?;
    prepare_mount_sources(project, &to_start, caller.owner)?;
    check_launchable(project, &to_start)?;

    // A running VM is never stopped here, whatever changed: it may hold state
    // nobody asked to lose.
    let mut rebuilt = Vec::new();
    let mut new_kernel = Vec::new();
    let mut changed = Vec::new();
    let mut unbooted = Vec::new();
    for (vm, _) in &running {
        if booted::initrd_changed(project, vm)? {
            rebuilt.push(vm.as_str());
        }
        if booted::kernel_changed(project, vm)? {
            new_kernel.push(vm.as_str());
        }
        if booted::env_changed(project, vm)? {
            changed.push(vm.as_str());
        }
        if !log_contains(&project.vm_log(vm)?, BOOT_TOKEN) {
            unbooted.push(vm.as_str());
        }
    }
    if !rebuilt.is_empty() {
        let names = rebuilt.join(" ");
        writeln!(
            status,
            "up: initrd rebuilt since launch for {names}; `pontoon restart {names}` applies it"
        )?;
    }
    if !new_kernel.is_empty() {
        let names = new_kernel.join(" ");
        writeln!(
            status,
            "up: kernel rebuilt since launch for {names}; `pontoon restart {names}` applies it"
        )?;
    }
    if !changed.is_empty() {
        let names = changed.join(" ");
        writeln!(
            status,
            "up: environment changed since launch for {names}; `pontoon restart {names}` applies it"
        )?;
    }
    if !unbooted.is_empty() {
        let names = unbooted.join(" ");
        writeln!(
            status,
            "up: {names} running but never finished booting; `pontoon restart {names}` retries"
        )?;
    }
    if !running.is_empty() {
        // A switch that stopped under running VMs is started again; VMs wired
        // otherwise, by an earlier pontoon, would not use it.
        let mut names: Vec<String> = Vec::new();
        for (vm, pid) in &running {
            if wired_as_configured(project, vm, *pid)? {
                names.push(vm.clone());
            }
        }
        project.ensure_switches(
            &names,
            &RunAs::new(caller.owner),
            caller.owner,
            "up",
            status,
        )?;
        let running: Vec<String> = running.iter().map(|(vm, _)| vm.clone()).collect();
        crate::attach::ensure_registered(project, &running, caller, status)?;
    }
    let no_former = report_former_vms(project, caller.uid, status)?;
    if to_start.is_empty() {
        writeln!(status, "up: all VMs up to date")?;
        return Ok(());
    }
    if !running.is_empty() {
        writeln!(
            status,
            "up: {} already running, starting {} new...",
            running.len(),
            to_start.len()
        )?;
    } else if targets.len() == project.compose.services.len()
        && no_former
        && project.orphaned_vms(caller.uid).is_empty()
    {
        // No QEMU started in the runtime directory runs, so whatever it holds
        // is left over, but for the registry of consumers attached to its
        // exports, which the launch gives back to their proxy.
        project.stop_all_switches("up", status)?;
        clear_run_dir(project)?;
    }
    let prepared = prepare_secrets(project, &to_start, caller.owner)?;
    launch(project, &to_start, "up", caller, prepared, status)?;
    writeln!(status, "up: all VMs ready")?;
    Ok(())
}

/// Say which QEMUs still run in the project's runtime directory for services
/// the topology no longer has, whose pidfiles, sockets and switches are in
/// use. Returns whether there is none.
fn report_former_vms(project: &Project, uid: u32, status: &mut impl Write) -> Result<bool> {
    let former = project.former_vms(uid);
    for (vm, pid) in &former {
        writeln!(
            status,
            "up: {vm} (pid={pid}) still runs but is no longer in the topology; `pontoon down {vm}` stops it"
        )?;
    }
    Ok(former.is_empty())
}

/// Make the directories pontoon keeps for `vms` to mount: each export's CA
/// directory, and each volume's, private to `owner`, on first use.
///
/// # Errors
/// A directory cannot be made, or a volume's is not a directory.
fn prepare_mount_sources(
    project: &Project,
    vms: &[String],
    owner: Option<(u32, u32)>,
) -> Result<()> {
    crate::attach::prepare_provider(project, vms, owner)?;
    for vm in vms {
        for dir in project.compose.volume_dirs(vm) {
            let dir = Path::new(dir);
            // Never made through, or its mode set through, a link.
            if std::fs::symlink_metadata(dir).is_ok_and(|meta| !meta.is_dir()) {
                bail!(
                    "{vm}: volume directory {} is not a directory",
                    dir.display()
                );
            }
            let image = dir.with_extension("img");
            if std::fs::symlink_metadata(&image).is_ok() {
                bail!(
                    "{vm}: volume {} is declared a directory, but {} holds it as a disk; \
                     declare it with disk: SIZE, or remove the image",
                    dir.file_name().unwrap_or_default().to_string_lossy(),
                    image.display()
                );
            }
            ensure_dir(dir, owner)?;
        }
        for (name, image, bytes) in project.compose.volume_disks(vm) {
            prepare_volume_disk(vm, name, Path::new(image), bytes, owner)?;
        }
    }
    Ok(())
}

/// Make disk volume `name`'s image at `image`, formatted empty, on first use;
/// one already there must be the size declared, and the volume must not
/// already be a directory.
fn prepare_volume_disk(
    vm: &str,
    name: &str,
    image: &Path,
    bytes: u64,
    owner: Option<(u32, u32)>,
) -> Result<()> {
    use crate::scratch::{Kind, OWNER, format, image_len};
    let Some(dir) = image.parent() else {
        bail!(
            "{vm}: volume {name}'s image {} has no directory",
            image.display()
        );
    };
    let directory = dir.join(name);
    if std::fs::symlink_metadata(&directory).is_ok() {
        bail!(
            "{vm}: volume {name} is declared a disk, but {} holds it as a directory; move \
             what it holds elsewhere and remove it, or declare the volume without disk",
            directory.display()
        );
    }
    ensure_dir(dir, owner)?;
    let want = image_len(bytes, Kind::Volume);
    match std::fs::symlink_metadata(image) {
        Ok(meta) if !meta.is_file() => {
            bail!(
                "{vm}: volume {name}'s image {} is not a file",
                image.display()
            )
        }
        Ok(meta) if meta.len() != want => bail!(
            "{vm}: volume {name}'s image {} is {} MiB, not the {} MiB declared; a disk \
             volume keeps the size it was made with, so declare that, or remove the image \
             to start the volume again empty at the new size",
            image.display(),
            meta.len() >> 20,
            want >> 20
        ),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            // Formatted beside it and renamed into place, so a launch cut
            // short never leaves a half-written image to be taken as made.
            let partial = image.with_extension("img.partial");
            crate::scratch::remove(&partial)?;
            format(&partial, bytes, OWNER, OWNER, Kind::Volume)
                .and_then(|()| std::fs::rename(&partial, image))
                .with_context(|| {
                    format!(
                        "{vm}: cannot create volume {name}'s image {}",
                        image.display()
                    )
                })?;
            give_to_owner(image, owner)
        }
        Err(error) => bail!(
            "{vm}: cannot read volume {name}'s image {}: {error}",
            image.display()
        ),
    }
}

/// Before anything is stopped or launched: the host's profile selection
/// holds, every secret a launching VM asks for is granted, neither the kernel
/// nor a granted secret file is reached through a writable mount, every mount
/// source is a directory, and every attachment's shared project runs or can start.
fn check_launchable(project: &Project, launching: &[String]) -> Result<()> {
    let grants = project.grants()?;
    let services = &project.compose.services;
    let kernel = kernel_path(&project.compose);
    let kernel = project.compose.kernel_written.as_deref().unwrap_or(&kernel);
    crate::validate::host_file_unreachable("the kernel", kernel, services)?;
    for vm in launching {
        let names: Vec<&str> = project.compose.service_secrets(vm).collect();
        if !names.is_empty() {
            check_granted(grants, vm, &names)?;
        }
        for name in &names {
            if let Some(crate::global::Grant {
                source: crate::global::Source::File(path),
                secret,
            }) = grants.get(name)
            {
                crate::validate::host_file_unreachable(
                    &format!("secret {secret}'s file"),
                    path,
                    services,
                )?;
            }
        }
        for source in project.compose.mount_sources(vm) {
            if !Path::new(source).is_dir() {
                bail!("{vm}: mount source {source} is not an existing directory");
            }
        }
    }
    crate::attach::check_attachable(project, launching)
}

/// Each launching VM's secrets, read from their sources.
type Prepared = BTreeMap<String, Delivery>;

/// Read the secrets each of `vms` asks for, ready to move into its share.
fn prepare_secrets(
    project: &Project,
    vms: &[String],
    owner: Option<(u32, u32)>,
) -> Result<Prepared> {
    let mut prepared = Prepared::new();
    for vm in vms {
        if let Some(delivery) = Delivery::prepare(project, vm, &project.vm_dir(vm)?, owner)? {
            prepared.insert(vm.clone(), delivery);
        }
    }
    Ok(prepared)
}

/// `pontoon start`: launch the named VMs (default: all) that are not running.
///
/// # Errors
/// As [`up`].
pub fn start(
    project: &Project,
    vms: &[String],
    caller: &Caller,
    status: &mut impl Write,
) -> Result<()> {
    let _lock = project.lock("start", status)?;
    let targets = project.resolve_vm_names(vms)?;
    let running = project.running_vms(&targets)?;
    let to_start: Vec<String> = targets
        .iter()
        .filter(|vm| !running.iter().any(|(name, _)| name == *vm))
        .cloned()
        .collect();
    if to_start.is_empty() {
        writeln!(status, "start: all specified VMs already running")?;
        return Ok(());
    }
    preflight(project, &to_start)?;
    check_links(project, &to_start, "start")?;
    check_wiring(project, &to_start)?;
    prepare_mount_sources(project, &to_start, caller.owner)?;
    check_launchable(project, &to_start)?;
    if !running.is_empty() {
        writeln!(
            status,
            "start: {} already running, starting {}...",
            running.len(),
            to_start.len()
        )?;
    }
    let prepared = prepare_secrets(project, &to_start, caller.owner)?;
    launch(project, &to_start, "start", caller, prepared, status)?;
    writeln!(status, "start: {} VMs ready", to_start.len())?;
    Ok(())
}

/// `pontoon restart`: stop the named VMs (default: all) and launch them again.
///
/// # Errors
/// As [`up`]; nothing is stopped when the launch is refused up front.
pub fn restart(
    project: &Project,
    vms: &[String],
    caller: &Caller,
    status: &mut impl Write,
) -> Result<()> {
    let _lock = project.lock("restart", status)?;
    let targets = project.resolve_vm_names(vms)?;
    preflight(project, &targets)?;
    check_links(project, &targets, "restart")?;
    check_wiring(project, &targets)?;
    prepare_mount_sources(project, &targets, caller.owner)?;
    check_launchable(project, &targets)?;
    // Read before stopping, so a source that cannot be read leaves the VMs running.
    let prepared = prepare_secrets(project, &targets, caller.owner)?;
    let running = project.running_vms(&targets)?;
    check_kernel(project)?;
    check_unclaimed(project, &targets, caller.uid, &running)?;
    crate::lifecycle::sync_guests(project, &running, "restart", status);
    stop_running(&running, "restart", status)?;
    launch(project, &targets, "restart", caller, prepared, status)?;
    writeln!(status, "restart: {} VMs ready", targets.len())?;
    Ok(())
}

/// Empty the project's runtime directory, keeping the registry of its exports' consumers.
fn clear_run_dir(project: &Project) -> Result<()> {
    let run_dir = project.run_dir()?;
    if project.compose.exports.is_empty() {
        return remove_tree(run_dir);
    }
    let Ok(entries) = std::fs::read_dir(run_dir) else {
        return Ok(());
    };
    for entry in entries.filter_map(Result::ok) {
        if entry.file_name() == crate::attach::REGISTRY_DIR {
            continue;
        }
        let path = entry.path();
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            remove_tree(&path)?;
        } else {
            crate::share::remove_entry(&path)
                .with_context(|| format!("cannot remove {}", path.display()))?;
        }
    }
    Ok(())
}

/// `vms` and everything they depend on, transitively, in services order.
#[must_use]
pub fn with_dependencies(project: &Project, vms: &[String]) -> Vec<String> {
    let mut wanted: Vec<String> = Vec::new();
    let mut pending: Vec<String> = vms.to_vec();
    while let Some(vm) = pending.pop() {
        if wanted.contains(&vm) {
            continue;
        }
        if let Some(deps) = project
            .compose
            .services
            .get(&vm)
            .and_then(Node::as_map)
            .and_then(|svc| svc.get("depends_on"))
            .and_then(Node::as_map)
        {
            pending.extend(deps.str_keys().map(str::to_owned));
        }
        wanted.push(vm);
    }
    project
        .compose
        .service_names()
        .filter(|vm| wanted.iter().any(|name| name == vm))
        .map(str::to_owned)
        .collect()
}

/// Build what launching `vms` (and, as `up` launches them, their
/// dependencies) needs: the kernel when it is missing, then each initrd
/// missing or built from other layers, `boot:` or init than now. A kernel
/// is kept however old; `build-kernel --no-cache` rebuilds it.
///
/// # Errors
/// A VM name is unknown, or a build fails.
pub fn ensure_built(
    project: &Project,
    vms: &[String],
    verb: &str,
    env: &crate::environ::Environ,
    status: &mut impl Write,
) -> Result<()> {
    let targets = with_dependencies(project, &project.resolve_vm_names(vms)?);
    if !kernel_path(&project.compose).is_file() {
        writeln!(status, "{verb}: no kernel built yet; building it")?;
        crate::kernel::build_kernel(&project.compose, env, false, status)?;
    }
    let unbuilt = crate::initrd::unbuilt(&project.compose, &targets, env)?;
    if !unbuilt.is_empty() {
        writeln!(
            status,
            "{verb}: initrd missing or out of date for {}; building",
            unbuilt.join(" ")
        )?;
        crate::initrd::build_unbuilt(&project.compose, &unbuilt, env, status)?;
    }
    Ok(())
}

/// Refuse a kernel built without what finds a VM's devices, as one an older
/// pontoon built to `defaults.kernel`: every VM would stop as it boots.
fn check_kernel(project: &Project) -> Result<()> {
    let kernel = kernel_path(&project.compose);
    let missing = missing_options(&kernel);
    if !missing.is_empty() {
        bail!(
            "the kernel {} was built without {}, so its VMs would find no devices — \
             run `pontoon build-kernel --no-cache` to rebuild it",
            kernel.display(),
            missing.join(", ")
        );
    }
    Ok(())
}

/// What launching `vms` needs on the host: a runtime directory QEMU's options
/// can name, the kernel, their initrds, and their TAPs, unless the launch may
/// make those itself.
pub(crate) fn preflight(project: &Project, vms: &[String]) -> Result<()> {
    // The sockets, pipes and share under it are written into QEMU's option
    // strings, where a comma ends a value.
    let run_dir = project.run_dir()?;
    if run_dir.as_os_str().as_encoded_bytes().contains(&b',') {
        bail!(
            "the runtime directory {} has a comma in its path, which QEMU's options cannot carry; \
             XDG_RUNTIME_DIR must name a directory without one",
            run_dir.display()
        );
    }
    let kernel = kernel_path(&project.compose);
    if !kernel.is_file() {
        bail!(
            "kernel not found at {} — run `pontoon build-kernel` first",
            kernel.display()
        );
    }
    let missing: Vec<&str> = vms
        .iter()
        .filter(|vm| !initrd_path(&project.compose, vm).is_file())
        .map(String::as_str)
        .collect();
    if !missing.is_empty() {
        bail!(
            "initrds not built for: {} — run `pontoon build` first",
            missing.join(", ")
        );
    }
    if hostnet::has_net_admin() {
        return Ok(());
    }
    hostnet::check(project, vms, Path::new(hostnet::SYS_CLASS_NET))
}

/// Whether the QEMU `pid` of `vm` has every interface but its links as this configuration gives them.
fn wired_as_configured(project: &Project, vm: &str, pid: i32) -> Result<bool> {
    let argv = proc_cmdline(pid);
    let Some(svc) = project.compose.services.get(vm).and_then(Node::as_map) else {
        return Ok(false);
    };
    for (iface, (net, _)) in crate::compose::attachments(svc).enumerate() {
        if let Some(want) = qemu::netdev(project, vm, iface, net)?
            && Some(want.as_str()) != crate::socknet::netdev(&argv, iface)
        {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Every VM already running on a network one of `launching` joins is wired
/// as this configuration would wire it, so the two can reach each other.
///
/// A VM launched before its network's wiring changed (a VM added to a direct
/// network, `host` set or cleared, or an earlier pontoon's bridges) still
/// sends where it did; it must be restarted with the others.
///
/// # Errors
/// A running VM on a shared network wired otherwise.
pub fn check_wiring(project: &Project, launching: &[String]) -> Result<()> {
    let mut stale: Vec<String> = Vec::new();
    let mut networks: Vec<String> = Vec::new();
    for (net, _) in project
        .compose
        .services()
        .filter(|(vm, _)| launching.iter().any(|name| name == vm))
        .flat_map(|(_, svc)| crate::compose::attachments(svc))
    {
        if project.compose.link(net).is_some() || networks.iter().any(|known| known == net) {
            continue;
        }
        networks.push(net.to_owned());
        for (vm, iface) in project.compose.members(net) {
            if launching.iter().any(|name| name == vm) || stale.iter().any(|name| name == vm) {
                continue;
            }
            let VmState::Running(pid) = project.vm_state(vm)? else {
                continue;
            };
            let want = qemu::netdev(project, vm, iface, net)?;
            if want.as_deref() != crate::socknet::netdev(&proc_cmdline(pid), iface) {
                stale.push(vm.to_owned());
            }
        }
    }
    if stale.is_empty() {
        return Ok(());
    }
    let mut all: Vec<String> = stale.clone();
    all.extend(launching.iter().cloned());
    let all: Vec<&str> = project
        .compose
        .service_names()
        .filter(|vm| all.iter().any(|name| name == vm))
        .collect();
    bail!(
        "{} running with network wiring from an earlier configuration or pontoon, which {} cannot reach — \
         run `pontoon restart {}`",
        stale.join(", "),
        launching.join(", "),
        all.join(" ")
    );
}

/// Both ends of a link network launch together: each QEMU takes its end of
/// a socketpair made for that launch, which a QEMU already running, or one
/// launched later, could never be handed.
///
/// # Errors
/// A link network with one end in `launching` and the other not.
pub fn check_links(project: &Project, launching: &[String], verb: &str) -> Result<()> {
    for link in &project.compose.links {
        let ends = [&link.listener, &link.connector];
        let starting: Vec<&String> = ends
            .into_iter()
            .filter(|vm| launching.contains(vm))
            .collect();
        let [one] = starting[..] else {
            continue;
        };
        let other = if one == &link.listener {
            &link.connector
        } else {
            &link.listener
        };
        let both = format!("{} {}", link.listener, link.connector);
        let net = repr_str(&link.network);
        if matches!(project.vm_state(other)?, VmState::Running(_)) {
            bail!(
                "link network {net} would be split — {other} running, {one} starting — \
                 run `pontoon restart {both}` to start both ends together"
            );
        }
        bail!(
            "link network {net} joins {both}, which must launch together — run `pontoon {verb} {both}`"
        );
    }
    Ok(())
}

/// The vsock CID in a QEMU argv: of a `vhost-vsock-pci`, or of the
/// `vhost-vsock-device` a VM started by an earlier pontoon still has.
#[must_use]
pub fn guest_cid(argv: &[String]) -> Option<i64> {
    argv.iter()
        .filter(|arg| arg.starts_with("vhost-vsock-pci") || arg.starts_with("vhost-vsock-device"))
        .flat_map(|arg| arg.split(','))
        .find_map(|opt| opt.strip_prefix("guest-cid="))
        .and_then(|cid| cid.parse().ok())
}

/// Lowest base from which `count` consecutive CIDs are all free.
#[must_use]
pub fn free_cid_base(taken: &[i64], count: i64) -> i64 {
    let mut base = VSOCK_CID_BASE;
    while (base..base + count).any(|cid| taken.contains(&cid)) {
        base += 1;
    }
    base
}

/// The project with a free CID block, when no config or environment sets
/// its base and none of its VMs runs (`own` is empty): the lowest block
/// whose CIDs no other QEMU holds, those of the pids in `stopping` counting
/// as free. `None` keeps the project's base: a set one, or the recorded one
/// its running VMs took.
fn allocate_cids(project: &Project, own: &[(String, i32)], stopping: &[i32]) -> Option<Project> {
    if !project.cid_auto || !own.is_empty() {
        return None;
    }
    let taken: Vec<i64> = qemu_processes()
        .into_iter()
        .filter(|(pid, _)| !stopping.contains(pid))
        .filter_map(|(_, argv)| guest_cid(&argv))
        .collect();
    let count = i64::try_from(project.compose.services.len()).unwrap_or(i64::MAX);
    let mut allocated = project.clone();
    allocated.cid_base = free_cid_base(&taken, count);
    Some(allocated)
}

/// Fail before launch if a vsock VM's CID is held by another QEMU, rather
/// than letting QEMU fail one VM at a time.
///
/// A set base is never shifted: consumers address VMs by CID, so those
/// CIDs change only when the config or environment says so. An unset one
/// was picked free by [`allocate_cids`]. A CID held by one of the project's
/// own running VMs (`own`) is one that VM took before services moved:
/// CIDs follow `services` order, so a service added ahead of running VMs
/// wants a CID one of them still holds, and they restart together. The CIDs
/// of the pids in `stopping`, which the launch stops first, count as free.
fn check_cids(
    project: &Project,
    vms: &[String],
    own: &[(String, i32)],
    stopping: &[i32],
) -> Result<()> {
    let in_use: Vec<(i64, i32)> = qemu_processes()
        .into_iter()
        .filter(|(pid, _)| !stopping.contains(pid))
        .filter_map(|(pid, argv)| Some((guest_cid(&argv)?, pid)))
        .collect();
    let mut lines = Vec::new();
    let mut held_by_own = false;
    let mut all_here = true;
    for vm in vms {
        let vsock = project
            .compose
            .services
            .get(vm)
            .and_then(Node::as_map)
            .and_then(|svc| svc.get("vsock"))
            .is_some_and(Node::truthy);
        let Some(cid) = project.cid(vm).filter(|_| vsock) else {
            continue;
        };
        let Some((_, pid)) = in_use.iter().find(|(taken, _)| *taken == cid) else {
            continue;
        };
        if own.iter().any(|(_, own_pid)| own_pid == pid) {
            held_by_own = true;
        } else {
            let (holder, here) = describe_holder(project, *pid);
            all_here &= here;
            lines.push(format!("  {vm}: cid {cid} held by {holder}"));
        }
    }
    if held_by_own {
        // Every running VM whose CID is not the one its place now gives it
        // restarts with the launch, or the next of them collides in turn.
        let moved: Vec<&str> = own
            .iter()
            .filter(|(vm, pid)| {
                let held = in_use
                    .iter()
                    .find(|(_, holder)| holder == pid)
                    .map(|(cid, _)| *cid);
                held.is_some() && held != project.cid(vm)
            })
            .map(|(vm, _)| vm.as_str())
            .collect();
        let restart: Vec<&str> = project
            .compose
            .service_names()
            .filter(|name| moved.contains(name) || vms.iter().any(|vm| vm == name))
            .collect();
        bail!(
            "{} running with vsock CIDs from an earlier order of services, which {} needs — \
             run `pontoon restart {}`",
            moved.join(", "),
            vms.join(", "),
            restart.join(" ")
        );
    }
    if lines.is_empty() {
        return Ok(());
    }
    let taken: Vec<i64> = in_use
        .iter()
        .filter(|(_, pid)| !own.iter().any(|(_, own_pid)| own_pid == pid))
        .map(|(cid, _)| *cid)
        .collect();
    let count = i64::try_from(project.compose.services.len()).unwrap_or(i64::MAX);
    lines.insert(
        0,
        "vsock CIDs already in use by another QEMU on this host:".to_owned(),
    );
    // Stopping this runtime directory's own QEMUs frees their CIDs; only
    // another's calls for moving the base.
    if !all_here {
        lines.push(format!(
            "  set vsock.cid_base in pontoon.yml or {ENV_CID_BASE} (first free block: {})",
            free_cid_base(&taken, count)
        ));
    }
    bail!(lines.join("\n"))
}

/// The QEMU `pid`, which holds a CID this launch needs and is none of the
/// project's running VMs, in words, and whether it was started in this
/// project's runtime directory: a VM the topology no longer has, or one left
/// without its pidfile.
fn describe_holder(project: &Project, pid: i32) -> (String, bool) {
    let argv = proc_cmdline(pid);
    let Some((name, vm)) = project_vm_of(&argv) else {
        return (format!("pid {pid}"), false);
    };
    let qemu = NamedQemu {
        pid,
        vm: vm.to_owned(),
        run_dir: qemu_run_dir_of(&argv, vm),
    };
    if name == project.name
        && project
            .run_dir()
            .is_ok_and(|run_dir| qemu.started_in(run_dir))
    {
        let why = if project.compose.service_index(vm).is_some() {
            "runs without its pidfile"
        } else {
            "is no longer in the topology"
        };
        let holder =
            format!("this project's {vm} (pid {pid}), which {why}; `pontoon down {vm}` stops it");
        return (holder, true);
    }
    let holder = match &qemu.run_dir {
        Some(run_dir) => format!(
            "pid {pid}, {vm} of project {name} in runtime directory {}",
            run_dir.display()
        ),
        None => format!("pid {pid}, {vm} of project {name}"),
    };
    (holder, false)
}

/// Each launching link network's socketpair: the end for its first VM, then its second's.
struct LinkEnds(BTreeMap<String, [Option<OwnedFd>; 2]>);

impl LinkEnds {
    fn open(project: &Project, vms: &[String]) -> Result<Self> {
        let mut ends = BTreeMap::new();
        for link in &project.compose.links {
            if vms.contains(&link.listener) && vms.contains(&link.connector) {
                let [first, second] = socketpair().with_context(|| {
                    format!("cannot make a socketpair for link network {}", link.network)
                })?;
                ends.insert(link.network.clone(), [Some(first), Some(second)]);
            }
        }
        Ok(Self(ends))
    }

    /// Take `vm`'s ends: network name and descriptor for each link network it is on.
    fn take(&mut self, project: &Project, vm: &str) -> Vec<(String, OwnedFd)> {
        project
            .compose
            .links
            .iter()
            .filter_map(|link| {
                let side = if link.listener == vm {
                    0
                } else if link.connector == vm {
                    1
                } else {
                    return None;
                };
                let fd = self.0.get_mut(&link.network)?[side].take()?;
                Some((link.network.clone(), fd))
            })
            .collect()
    }
}

/// A connected pair of stream sockets, close-on-exec and clear of the stdio
/// numbers a child's own stdin, stdout and stderr take.
fn socketpair() -> std::io::Result<[OwnedFd; 2]> {
    let mut fds = [0 as RawFd; 2];
    // SAFETY: fds has room for the two descriptors socketpair writes.
    let rc = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: socketpair succeeded, so both are new descriptors owned here alone.
    let pair = fds.map(|fd| unsafe { OwnedFd::from_raw_fd(fd) });
    let [first, second] = pair;
    Ok([above_stdio(first)?, above_stdio(second)?])
}

fn above_stdio(fd: OwnedFd) -> std::io::Result<OwnedFd> {
    if fd.as_raw_fd() > 2 {
        return Ok(fd);
    }
    // SAFETY: F_DUPFD_CLOEXEC on a descriptor this function owns.
    let dup = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
    if dup < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: fcntl returned a new descriptor owned here alone.
    Ok(unsafe { OwnedFd::from_raw_fd(dup) })
}

/// Refuse a launch of `vms` that would meet a QEMU already in a VM's place:
/// one left without its pidfile, or one holding a vsock CID the launch needs.
/// The QEMUs of `stopping`, which the launch stops first, are taken as gone.
/// Returns the project with the CID block the launch takes, when it picks one.
fn check_unclaimed(
    project: &Project,
    vms: &[String],
    uid: u32,
    stopping: &[(String, i32)],
) -> Result<Option<Project>> {
    let orphans: Vec<(String, i32)> = project
        .orphaned_vms(uid)
        .into_iter()
        .filter(|(vm, _)| vms.contains(vm))
        .collect();
    if !orphans.is_empty() {
        let run_dir = project.run_dir()?;
        let mut lines: Vec<String> = orphans
            .iter()
            .map(|(vm, pid)| {
                format!(
                    "a QEMU for {vm} (pid={pid}) runs without its pidfile in {}",
                    run_dir.display()
                )
            })
            .collect();
        lines.push(
            "  its runtime directory was removed under it; `pontoon down` stops it".to_owned(),
        );
        bail!(lines.join("\n"));
    }
    let all: Vec<String> = project.compose.service_names().map(str::to_owned).collect();
    let stopping: Vec<i32> = stopping.iter().map(|(_, pid)| *pid).collect();
    let mut own: Vec<(String, i32)> = project.running_vms(&all)?;
    own.retain(|(_, pid)| !stopping.contains(pid));
    let allocated = allocate_cids(project, &own, &stopping);
    check_cids(allocated.as_ref().unwrap_or(project), vms, &own, &stopping)?;
    Ok(allocated)
}

/// Launch `vms` in `depends_on` tiers, each booted and healthy before the next starts.
fn launch(
    project: &Project,
    vms: &[String],
    verb: &str,
    caller: &Caller,
    prepared: Prepared,
    status: &mut impl Write,
) -> Result<()> {
    if vms.is_empty() {
        return Ok(());
    }
    check_links(project, vms, verb)?;
    check_kernel(project)?;
    let allocated = check_unclaimed(project, vms, caller.uid, &[])?;
    let project = allocated.as_ref().unwrap_or(project);

    project.claim(caller.owner)?;
    if allocated.is_some() {
        let path = project.run_dir()?.join(CID_BASE_FILE);
        std::fs::write(&path, format!("{}\n", project.cid_base))
            .with_context(|| format!("cannot write {}", path.display()))?;
        give_to_owner(&path, caller.owner)?;
    }
    let run_as = RunAs::new(caller.owner);
    if project.compose.host_networks().next().is_some() && hostnet::has_net_admin() {
        let iptables =
            egress::enabled(crate::environ::Environ::from_process().get(egress::ENV_IPTABLES))?;
        hostnet::up(project, caller.uid, iptables, status)?;
    }
    project.ensure_switches(vms, &run_as, caller.owner, verb, status)?;
    let launched = launch_tiers(project, vms, verb, caller, &run_as, prepared, status);
    if launched.is_err() {
        // What did not come up gives its attachments back.
        let down: Vec<String> = vms
            .iter()
            .filter(|vm| !matches!(project.vm_state(vm), Ok(VmState::Running(_))))
            .cloned()
            .collect();
        let _ = crate::attach::revoke(project, &down, &mut std::io::sink());
    }
    launched?;
    crate::attach::replay(project, vms, caller.owner, status)
}

/// Launch `vms` tier by tier, each attached, booted and healthy before the next.
fn launch_tiers(
    project: &Project,
    vms: &[String],
    verb: &str,
    caller: &Caller,
    run_as: &RunAs,
    mut prepared: Prepared,
    status: &mut impl Write,
) -> Result<()> {
    let mut links = LinkEnds::open(project, vms)?;
    for tier in &project.compose.launch_order {
        let tier: Vec<String> = tier.iter().filter(|vm| vms.contains(vm)).cloned().collect();
        if tier.is_empty() {
            continue;
        }
        writeln!(status, "{verb}: launching tier ({})...", tier.join(", "))?;
        let mut deliveries: BTreeMap<&str, Delivery> = BTreeMap::new();
        for (index, vm) in tier.iter().enumerate() {
            let fillers = still_filling(project, vm, &tier[..index]);
            if !fillers.is_empty() {
                writeln!(
                    status,
                    "{verb}: {vm} shares an empty volume with {}; waiting for it to be filled...",
                    fillers.join(", ")
                )?;
                wait_ready(project, &fillers, BOOT_TIMEOUT, status, &mut |vm| {
                    deliveries.remove(vm).map_or(Ok(()), Delivery::finish)
                })?;
            }
            // pontoon's copy of each end closes once its QEMU holds its own.
            let ends = links.take(project, vm);
            let mut delivery = prepared.remove(vm);
            // Held until the QEMU has its pidfile, or has failed to start.
            let _launching = crate::attach::attach(project, vm, caller, status)?;
            let pid = launch_vm(project, vm, &ends, caller.owner, run_as, delivery.as_mut())
                .with_context(|| format!("launching {vm}"))?;
            if let Some(delivery) = delivery {
                deliveries.insert(vm.as_str(), delivery);
            }
            writeln!(status, "  [{vm}] launched (pid={pid})")?;
        }
        writeln!(status, "{verb}: waiting for {} VMs to boot...", tier.len())?;
        // Each VM's staged secrets are wiped as soon as it has booted, not
        // held, locked, until the whole tier has.
        wait_ready(project, &tier, BOOT_TIMEOUT, status, &mut |vm| {
            deliveries.remove(vm).map_or(Ok(()), Delivery::finish)
        })?;
        wait_healthy(project, &tier, HEALTH_TIMEOUT, status)?;
    }
    Ok(())
}

/// Which of `launched`, VMs that may still be booting, have writable a volume
/// `vm` also has writable and that still awaits its seed. Two inits filling
/// one volume at once would take away each other's copy, and which of the
/// images holds something to fill it with is known only in the guests, so
/// `vm` starts once they have booted.
fn still_filling(project: &Project, vm: &str, launched: &[String]) -> Vec<String> {
    let awaiting = |vm: &str| -> Vec<&str> {
        project
            .compose
            .services
            .get(vm)
            .and_then(Node::as_map)
            .into_iter()
            .flat_map(qemu::seeded_volumes)
            .filter(|source| awaits_seed(Path::new(source)))
            .collect()
    };
    let wanted = awaiting(vm);
    launched
        .iter()
        .filter(|other| {
            !wanted.is_empty() && awaiting(other).iter().any(|dir| wanted.contains(dir))
        })
        .cloned()
        .collect()
}

/// Whether the stdlib init would seed the volume at `dir`, or finish seeding
/// it: it holds nothing but `lost+found`, or a copy the init has begun.
fn awaits_seed(dir: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    let mut empty = true;
    for name in entries
        .filter_map(Result::ok)
        .map(|entry| entry.file_name())
    {
        if name == ".pontoon-seeding" || name == ".pontoon-seeded" {
            return true;
        }
        empty &= name == "lost+found";
    }
    empty
}

/// Move `path` aside to `<path>.1`, replacing the one there; a missing `path` is fine.
///
/// # Errors
/// `path` exists and cannot be renamed.
pub fn rotate(path: &Path) -> Result<()> {
    match std::fs::rename(path, crate::logfile::aside(path)) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            bail!("cannot rotate {}: {error}", path.display())
        }
        _ => Ok(()),
    }
}

/// Make `vm`'s scratch disk in its state directory `state`, new and empty for
/// every boot, or remove the one a service that no longer has a scratch disk left.
fn format_scratch_disk(
    project: &Project,
    vm: &str,
    state: &Path,
    owner: Option<(u32, u32)>,
) -> Result<()> {
    let image = state.join(crate::scratch::IMAGE);
    if let Some((bytes, _)) = project
        .compose
        .services
        .get(vm)
        .and_then(Node::as_map)
        .and_then(crate::scratch::of)
    {
        crate::scratch::format_scratch(&image, bytes)
            .with_context(|| format!("{vm}: cannot create its scratch disk {}", image.display()))?;
        give_to_owner(&image, owner)?;
    } else {
        crate::scratch::remove(&image)?;
    }
    Ok(())
}

/// Start one VM's QEMU and return its pid once it holds its pidfile lock,
/// having moved `delivery`, its secrets, into its share.
///
/// The previous run's console and QEMU logs are kept beside the new ones as
/// `*.log.1`; a pcap starts afresh.
fn launch_vm(
    project: &Project,
    vm: &str,
    links: &[(String, OwnedFd)],
    owner: Option<(u32, u32)>,
    run_as: &RunAs,
    delivery: Option<&mut Delivery>,
) -> Result<i32> {
    if let VmState::Running(pid) = project.vm_state(vm)? {
        bail!("VM {} is already running (pid={pid})", repr_str(vm));
    }
    let dir = project.vm_dir(vm)?;
    let state = project.vm_state_dir(vm)?;
    for directory in [&dir, &dir.join("share"), &state] {
        ensure_dir(directory, owner)?;
    }
    for socket in project.vm_port_sockets(vm)? {
        if let Some(ports) = socket.parent() {
            ensure_dir(ports, owner)?;
        }
    }
    booted::write_guest_env(project, vm, owner)?;
    crate::boot::write_guest_boot(project, vm, owner)?;
    match delivery {
        Some(delivery) => delivery.deliver(&dir.join("share"))?,
        None => remove_tree(&dir.join("share").join(SHARE_DIR))?,
    }
    booted::write(project, vm, owner)?;
    format_scratch_disk(project, vm, &state, owner)?;
    // The console log pipe's write end is QEMU's alone, so its read end
    // sees the end of the pipe when QEMU ends, however it ends.
    let (console_reader, console_writer) = crate::consolelog::pipe()?;
    let argv = qemu::argv(
        project,
        vm,
        &console_writer.as_raw_fd().to_string(),
        &|net| {
            links
                .iter()
                .find(|(name, _)| name == net)
                .map(|(_, fd)| fd.as_raw_fd().to_string())
        },
    )?;
    for name in [CONSOLE_LOG, QEMU_LOG] {
        rotate(&state.join(name))?;
    }
    let log_path = project.qemu_log(vm)?;
    let log = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(&log_path)
        .with_context(|| format!("cannot create {}", log_path.display()))?;
    give_to_owner(&log_path, owner)?;
    let pass = links
        .iter()
        .map(|(_, fd)| fd.as_raw_fd())
        .chain([console_writer.as_raw_fd()])
        .collect();
    // A published address someone else holds fails the launch before QEMU starts.
    let listeners = crate::publish::bind(project, vm)?;
    let mut console_log = crate::consolelog::start(project, vm, console_reader, &log, run_as)?;
    // QEMU opens its capture pipes as it starts, so their process is already reading.
    let mut capture = match crate::capture::start(project, vm, &log, run_as, owner) {
        Ok(capture) => capture,
        Err(error) => {
            stop_helpers([&mut console_log]);
            return Err(error);
        }
    };
    let spawned = spawn(&argv, &log, pass, run_as);
    drop(console_writer);
    let mut child = match spawned {
        Ok(child) => child,
        Err(error) => {
            stop_helpers(std::iter::once(&mut console_log).chain(capture.as_mut()));
            return Err(error);
        }
    };
    let started =
        await_pidfile(&mut child, &project.pid_file(vm)?, &log_path, "QEMU").and_then(|pid| {
            crate::publish::start(project, vm, pid, listeners, (&log, &log_path), run_as)
                .with_context(|| format!("publishing {vm}'s ports"))
                .map(|publisher| (pid, publisher))
                .inspect_err(|_| {
                    // A VM never runs without the ports it publishes.
                    let _ = child.kill();
                    let _ = child.wait();
                })
        });
    match started {
        Ok((pid, publisher)) => {
            let helpers = [Some(console_log), capture, publisher];
            for left_running in std::iter::once(child).chain(helpers.into_iter().flatten()) {
                reap_when_exited(left_running);
            }
            Ok(pid)
        }
        Err(error) => {
            stop_helpers(std::iter::once(&mut console_log).chain(capture.as_mut()));
            Err(error)
        }
    }
}

/// Stop the helpers a launch started for a QEMU that did not start.
fn stop_helpers<'a>(helpers: impl IntoIterator<Item = &'a mut Child>) {
    for helper in helpers {
        let _ = helper.kill();
        let _ = helper.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(list: &[&str]) -> Vec<String> {
        list.iter().map(|word| (*word).to_owned()).collect()
    }

    #[test]
    fn guest_cid_comes_from_the_vsock_device() {
        let argv = words(&[
            "qemu",
            "-device",
            "virtio-net-pci,netdev=net0",
            "-device",
            "vhost-vsock-pci,guest-cid=12",
        ]);
        assert_eq!(guest_cid(&argv), Some(12));
        assert_eq!(
            guest_cid(&words(&[
                "qemu",
                "-device",
                "vhost-vsock-device,guest-cid=9"
            ])),
            Some(9)
        );
        assert_eq!(
            guest_cid(&words(&["qemu", "-device", "vhost-vsock-pci,guest-cid=x"])),
            None
        );
        assert_eq!(guest_cid(&words(&["qemu"])), None);
    }

    #[test]
    fn free_cid_base_skips_past_every_taken_cid_in_the_block() {
        assert_eq!(free_cid_base(&[], 3), VSOCK_CID_BASE);
        assert_eq!(free_cid_base(&[4], 2), 5);
        assert_eq!(free_cid_base(&[3, 9], 5), 4);
        assert_eq!(free_cid_base(&[3, 8], 5), 9);
    }
}
