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

use anyhow::{Context as _, Result, bail};

use crate::booted;
use crate::hostnet;
use crate::initrd::initrd_path;
use crate::kernel::kernel_path;
use crate::lifecycle::{remove_tree, stop_running};
use crate::logfile::log_contains;
use crate::paths::{ensure_dir, give_to_owner};
use crate::project::{ENV_CID_BASE, Project, VSOCK_CID_BASE};
use crate::ps::BOOT_TOKEN;
use crate::qemu;
use crate::readiness::{BOOT_TIMEOUT, HEALTH_TIMEOUT, wait_healthy, wait_ready};
use crate::runtime::{CONSOLE_LOG, QEMU_LOG};
use crate::spawn::{RunAs, await_pidfile, spawn};
use crate::vmstate::{VmState, qemu_processes};
use crate::yaml::{Node, repr_str};

/// Earlier logs a launch keeps, as `<log>.1`, for a post-mortem of the run before.
const ROTATED_SUFFIX: &str = ".1";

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
    let targets = with_dependencies(project, &project.resolve_vm_names(vms)?);
    preflight(project, &targets)?;
    let running = project.running_vms(&targets)?;
    let to_start: Vec<String> = targets
        .iter()
        .filter(|vm| !running.iter().any(|(name, _)| name == *vm))
        .cloned()
        .collect();
    check_links(project, &to_start, "up")?;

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
    } else if targets.len() == project.compose.services.len() {
        // Nothing runs, so whatever the runtime directory holds is left over.
        remove_tree(project.run_dir()?)?;
    }
    launch(project, &to_start, "up", caller, status)?;
    writeln!(status, "up: all VMs ready")?;
    Ok(())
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
    if !running.is_empty() {
        writeln!(
            status,
            "start: {} already running, starting {}...",
            running.len(),
            to_start.len()
        )?;
    }
    launch(project, &to_start, "start", caller, status)?;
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
    let targets = project.resolve_vm_names(vms)?;
    preflight(project, &targets)?;
    check_links(project, &targets, "restart")?;
    stop_running(&project.running_vms(&targets)?, "restart", status)?;
    launch(project, &targets, "restart", caller, status)?;
    writeln!(status, "restart: {} VMs ready", targets.len())?;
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

/// What launching `vms` needs on the host: the kernel, their initrds, and the project's TAPs.
fn preflight(project: &Project, vms: &[String]) -> Result<()> {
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
    hostnet::check(project, Path::new(hostnet::SYS_CLASS_NET))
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

/// The vsock CID in a QEMU argv.
#[must_use]
pub fn guest_cid(argv: &[String]) -> Option<i64> {
    argv.iter()
        .filter(|arg| arg.starts_with("vhost-vsock-device"))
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

/// Fail before launch if a vsock VM's CID is held by a QEMU outside `own`,
/// rather than letting QEMU fail one VM at a time.
///
/// CIDs are never shifted automatically: consumers address VMs by CID, so a
/// project's CIDs change only when its config or environment says so.
fn check_cids(project: &Project, vms: &[String], own: &[i32]) -> Result<()> {
    let in_use: Vec<(i64, i32)> = qemu_processes()
        .into_iter()
        .filter(|(pid, _)| !own.contains(pid))
        .filter_map(|(pid, argv)| Some((guest_cid(&argv)?, pid)))
        .collect();
    let mut lines = Vec::new();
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
        if let Some((_, pid)) = in_use.iter().find(|(taken, _)| *taken == cid) {
            lines.push(format!("  {vm}: cid {cid} held by pid {pid}"));
        }
    }
    if lines.is_empty() {
        return Ok(());
    }
    let taken: Vec<i64> = in_use.iter().map(|(cid, _)| *cid).collect();
    let count = i64::try_from(project.compose.services.len()).unwrap_or(i64::MAX);
    lines.insert(
        0,
        "vsock CIDs already in use by another QEMU on this host:".to_owned(),
    );
    lines.push(format!(
        "  set vsock.cid_base in pontoon.yml or {ENV_CID_BASE} (first free block: {})",
        free_cid_base(&taken, count)
    ));
    bail!(lines.join("\n"))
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

/// Launch `vms` in `depends_on` tiers, each booted and healthy before the next starts.
fn launch(
    project: &Project,
    vms: &[String],
    verb: &str,
    caller: &Caller,
    status: &mut impl Write,
) -> Result<()> {
    if vms.is_empty() {
        return Ok(());
    }
    check_links(project, vms, verb)?;
    let orphans: Vec<(String, i32)> = project
        .orphaned_vms(caller.uid)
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
    let own: Vec<i32> = project
        .running_vms(&all)?
        .into_iter()
        .map(|(_, pid)| pid)
        .collect();
    check_cids(project, vms, &own)?;

    project.claim(caller.owner)?;
    let run_as = RunAs::new(caller.owner);
    let mut links = LinkEnds::open(project, vms)?;
    for tier in &project.compose.launch_order {
        let tier: Vec<String> = tier.iter().filter(|vm| vms.contains(vm)).cloned().collect();
        if tier.is_empty() {
            continue;
        }
        writeln!(status, "{verb}: launching tier ({})...", tier.join(", "))?;
        for vm in &tier {
            // pontoon's copy of each end closes once its QEMU holds its own.
            let ends = links.take(project, vm);
            let pid = launch_vm(project, vm, &ends, caller.owner, &run_as)
                .with_context(|| format!("launching {vm}"))?;
            writeln!(status, "  [{vm}] launched (pid={pid})")?;
        }
        writeln!(status, "{verb}: waiting for {} VMs to boot...", tier.len())?;
        wait_ready(project, &tier, BOOT_TIMEOUT, status)?;
        wait_healthy(project, &tier, HEALTH_TIMEOUT, status)?;
    }
    Ok(())
}

fn rotate(path: &Path) -> Result<()> {
    let mut rotated = path.as_os_str().to_owned();
    rotated.push(ROTATED_SUFFIX);
    match std::fs::rename(path, &rotated) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            bail!("cannot rotate {}: {error}", path.display())
        }
        _ => Ok(()),
    }
}

/// Start one VM's QEMU and return its pid once it holds its pidfile lock.
///
/// The previous run's console and QEMU logs are kept beside the new ones as
/// `*.log.1`; a pcap starts afresh.
fn launch_vm(
    project: &Project,
    vm: &str,
    links: &[(String, OwnedFd)],
    owner: Option<(u32, u32)>,
    run_as: &RunAs,
) -> Result<i32> {
    if let VmState::Running(pid) = project.vm_state(vm)? {
        bail!("VM {} is already running (pid={pid})", repr_str(vm));
    }
    let dir = project.vm_dir(vm)?;
    let state = project.vm_state_dir(vm)?;
    for directory in [&dir, &dir.join("share"), &state] {
        ensure_dir(directory, owner)?;
    }
    booted::write_guest_env(project, vm, owner)?;
    booted::write(project, vm, owner)?;
    let argv = qemu::argv(project, vm, &|net| {
        links
            .iter()
            .find(|(name, _)| name == net)
            .map(|(_, fd)| fd.as_raw_fd().to_string())
    })?;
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
    let pass = links.iter().map(|(_, fd)| fd.as_raw_fd()).collect();
    let mut child = spawn(&argv, &log, pass, run_as)?;
    await_pidfile(&mut child, &project.pid_file(vm)?, &log_path)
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
            "virtio-net-device,netdev=net0",
            "-device",
            "vhost-vsock-device,guest-cid=12",
        ]);
        assert_eq!(guest_cid(&argv), Some(12));
        assert_eq!(
            guest_cid(&words(&[
                "qemu",
                "-device",
                "vhost-vsock-device,guest-cid=x"
            ])),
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
