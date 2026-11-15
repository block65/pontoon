//! `pontoon doctor`: prerequisites, build state, and memory sizing.

use std::fmt::Write as _;
use std::io::Write;
use std::path::Path;

use anyhow::{Result, bail};

use crate::compose::Compose;
use crate::initrd::initrd_path;
use crate::layers::{runtime_memory_mb, started_layers};
use crate::project::Project;
use crate::term::Colour;
use crate::validate::parse_memory;
use crate::yaml::Node;

const MB: f64 = 1024.0 * 1024.0;

/// Locked memory each QEMU's `io_uring` is charged on kernels that charge it to `RLIMIT_MEMLOCK`.
/// Observed ~370 KB per VM; 512 KB is the planning number.
pub const MEMLOCK_PER_VM_BYTES: u64 = 512 * 1024;
/// Restarting one VM briefly runs its outgoing and incoming QEMU together.
pub const MEMLOCK_OVERLAP_VMS: u64 = 1;

/// Peak locked memory a topology of `vm_count` VMs is expected to need, one restart overlap included.
#[must_use]
pub const fn memlock_required_bytes(vm_count: u64) -> u64 {
    if vm_count == 0 {
        0
    } else {
        (vm_count + MEMLOCK_OVERLAP_VMS) * MEMLOCK_PER_VM_BYTES
    }
}

/// The limit to suggest for `vm_count` VMs: the estimate rounded up to a whole MiB, plus 1 MiB of headroom.
#[must_use]
pub const fn memlock_recommended_bytes(vm_count: u64) -> u64 {
    let mib = 1024 * 1024;
    memlock_required_bytes(vm_count).div_ceil(mib) * mib + mib
}

/// Whether an `RLIMIT_MEMLOCK` soft limit (`None`: unlimited) covers `vm_count` VMs.
#[must_use]
pub const fn memlock_sufficient(soft_limit: Option<u64>, vm_count: u64) -> bool {
    match soft_limit {
        None => true,
        Some(limit) => limit >= memlock_required_bytes(vm_count),
    }
}

/// The largest topology a soft limit (`None`: unlimited) supports, restart overlap included.
#[must_use]
pub const fn memlock_vm_capacity(soft_limit: Option<u64>) -> u64 {
    match soft_limit {
        None => u64::MAX,
        Some(limit) => (limit / MEMLOCK_PER_VM_BYTES).saturating_sub(MEMLOCK_OVERLAP_VMS),
    }
}

/// Memory the kernel takes on a small VM: code plus reserved.
pub const KERNEL_FIXED_MB: f64 = 22.0;
/// Free memory a VM needs above its peak; 11-13 MB was seen to OOM at boot, 16 MB+ boots.
pub const MIN_HEADROOM_MB: f64 = 15.0;
/// Ratio of rootfs to compressed initrd, for an initrd whose gzip trailer gives no size.
pub const DECOMPRESS_RATIO: f64 = 2.3;

/// Memory left in a VM at its boot peak and once its services run.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MemoryEstimate {
    /// The unpacked root filesystem, which lives in RAM.
    pub rootfs_mb: f64,
    /// Free while the compressed initrd is still held beside the unpacked rootfs.
    pub boot_free_mb: f64,
    /// Free once the initrd is freed and the services' declared runtime memory is in use.
    pub serving_free_mb: f64,
    /// The smallest `memory` that leaves [`MIN_HEADROOM_MB`] at both points.
    pub min_memory_mb: u64,
}

impl MemoryEstimate {
    /// Estimate a VM of `mem_mb` booting an initrd of `initrd_bytes` that unpacks to `rootfs_bytes`.
    #[must_use]
    // REASON: sizes in MB are far below f64's exact integer range.
    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss
    )]
    pub fn new(mem_mb: u64, initrd_bytes: u64, rootfs_bytes: Option<u64>, runtime_mb: u64) -> Self {
        let initrd_mb = initrd_bytes as f64 / MB;
        let rootfs_mb = match rootfs_bytes {
            Some(bytes) if bytes > 0 => bytes as f64 / MB,
            _ => initrd_mb * DECOMPRESS_RATIO,
        };
        let boot_used = KERNEL_FIXED_MB + initrd_mb + rootfs_mb;
        let serving_used = KERNEL_FIXED_MB + rootfs_mb + runtime_mb as f64;
        Self {
            rootfs_mb,
            boot_free_mb: mem_mb as f64 - boot_used,
            serving_free_mb: mem_mb as f64 - serving_used,
            min_memory_mb: (boot_used.max(serving_used) + MIN_HEADROOM_MB) as u64 + 1,
        }
    }

    /// The tighter of the two free figures.
    #[must_use]
    pub const fn free_mb(&self) -> f64 {
        self.boot_free_mb.min(self.serving_free_mb)
    }
}

/// Uncompressed size of a single-member gzip file, from its trailer (modulo 4 GiB).
#[must_use]
pub fn gzip_isize(path: &Path) -> Option<u64> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = std::fs::File::open(path).ok()?;
    file.seek(SeekFrom::End(-4)).ok()?;
    let mut trailer = [0_u8; 4];
    file.read_exact(&mut trailer).ok()?;
    Some(u64::from(u32::from_le_bytes(trailer)))
}

fn on_path(program: &str) -> bool {
    std::env::var_os("PATH").is_some_and(|path| {
        std::env::split_paths(&path).any(|dir| {
            let candidate = dir.join(program);
            std::fs::metadata(&candidate).is_ok_and(|meta| {
                use std::os::unix::fs::PermissionsExt as _;
                meta.is_file() && meta.permissions().mode() & 0o111 != 0
            })
        })
    })
}

fn memlock_limits() -> (Option<u64>, Option<u64>) {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: limit is a valid rlimit for getrlimit to fill in.
    if unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &raw mut limit) } != 0 {
        return (None, None);
    }
    let finite = |value: libc::rlim_t| (value != libc::RLIM_INFINITY).then_some(value);
    (finite(limit.rlim_cur), finite(limit.rlim_max))
}

/// The report, line by line, and whether any check failed.
struct Report<'a, W: Write> {
    out: &'a mut W,
    ok: bool,
}

/// How many datagrams a Unix socket may have queued; a socket network's frames wait there.
const MAX_DGRAM_QLEN: &str = "/proc/sys/net/unix/max_dgram_qlen";
/// The queue length socket networks are sized for, systemd's default; the kernel's own is 10.
const RECOMMENDED_DGRAM_QLEN: u64 = 512;

/// The network backends `qemu-system-x86_64 -netdev help` lists; none when it cannot run.
fn qemu_netdev_backends() -> Vec<String> {
    std::process::Command::new(crate::vmstate::QEMU)
        .args(["-netdev", "help"])
        .stdin(std::process::Stdio::null())
        .output()
        .map_or_default(|output| {
            String::from_utf8_lossy(&output.stdout)
                .lines()
                .skip(1)
                .map(|line| line.trim().to_owned())
                .filter(|line| !line.is_empty())
                .collect()
        })
}

impl<W: Write> Report<'_, W> {
    fn heading(&mut self, text: &str) -> std::io::Result<()> {
        writeln!(self.out, "{}", Colour::Bold.paint(text))
    }

    fn check(&mut self, label: &str, passed: bool, fix: &str) -> std::io::Result<()> {
        let status = if passed {
            Colour::Good.paint("ok")
        } else {
            Colour::Err.paint("FAIL")
        };
        writeln!(self.out, "  [{status}] {label}")?;
        if !passed {
            self.ok = false;
            if !fix.is_empty() {
                writeln!(self.out, "         {} {fix}", Colour::Warn.paint("→"))?;
            }
        }
        Ok(())
    }

    fn note(&mut self, label: &str, fixes: &[String]) -> std::io::Result<()> {
        writeln!(self.out, "  [{}] {label}", Colour::Warn.paint("warn"))?;
        for fix in fixes {
            writeln!(self.out, "         {} {fix}", Colour::Warn.paint("→"))?;
        }
        Ok(())
    }
}

/// Check every prerequisite and write the report to `out`.
///
/// # Errors
/// A check failed, a layer.yml is malformed, or `out` cannot be written.
pub fn doctor(project: &Project, out: &mut impl Write) -> Result<()> {
    let mut report = Report { out, ok: true };
    report.system()?;
    report.build(&project.compose)?;
    report.memory(&project.compose)?;
    report.memlock(project.compose.services().count() as u64)?;
    report.network(project)?;
    if report.ok {
        writeln!(report.out, "doctor: {}", Colour::Good.paint("all ok"))?;
        Ok(())
    } else {
        writeln!(report.out, "doctor: {}", Colour::Err.paint("issues found"))?;
        bail!(crate::commands::Silent)
    }
}

impl<W: Write> Report<'_, W> {
    fn system(&mut self) -> Result<()> {
        self.heading("doctor: system")?;
        self.check(
            "qemu-system-x86_64 in PATH",
            on_path("qemu-system-x86_64"),
            "install qemu",
        )?;
        self.check("docker in PATH", on_path("docker"), "install docker")?;
        self.check(
            "KVM device",
            Path::new("/dev/kvm").exists(),
            "enable KVM or run on a KVM-capable host",
        )?;
        Ok(())
    }

    fn build(&mut self, compose: &Compose) -> Result<()> {
        self.heading("doctor: build")?;
        let kernel = compose.defaults.get("kernel").map(Node::to_text);
        self.check(
            "kernel built",
            kernel.is_some_and(|kernel| !kernel.is_empty() && Path::new(&kernel).exists()),
            "pontoon build-kernel",
        )?;
        let with_layers: Vec<&str> = compose
            .services()
            .filter(|(_, svc)| svc.get("layers").is_some_and(Node::truthy))
            .map(|(vm, _)| vm)
            .collect();
        let built = with_layers
            .iter()
            .filter(|vm| initrd_path(compose, vm).exists())
            .count();
        self.check(
            &format!("initrds built ({built}/{})", with_layers.len()),
            built == with_layers.len(),
            "pontoon build",
        )?;
        Ok(())
    }

    fn memory(&mut self, compose: &Compose) -> Result<()> {
        self.heading("doctor: memory")?;
        let mut undeclared = Vec::new();
        for (vm, svc) in compose.services() {
            let memory = svc
                .get("memory")
                .map_or_else(|| "256m".to_owned(), Node::to_text);
            let Some(mem_mb) = parse_memory(&memory) else {
                bail!("{vm}: memory {memory:?} is not a size");
            };
            let initrd = initrd_path(compose, vm);
            let Ok(meta) = std::fs::metadata(&initrd) else {
                continue;
            };
            let runtime = runtime_memory_mb(&compose.base, svc)?;
            let estimate = MemoryEstimate::new(
                mem_mb,
                meta.len(),
                gzip_isize(&initrd),
                runtime.iter().map(|(_, mb)| mb).sum(),
            );
            let declared = runtime.iter().fold(String::new(), |mut text, (name, mb)| {
                let _ = write!(text, " + {mb}m {name}");
                text
            });
            let label = format!(
                "{vm}: {mem_mb}m ram, {:.1}m rootfs → ~{:.0}m free at boot, ~{:.0}m once serving (kernel + rootfs{declared})",
                estimate.rootfs_mb, estimate.boot_free_mb, estimate.serving_free_mb
            );
            self.check(
                &label,
                estimate.free_mb() >= MIN_HEADROOM_MB,
                &format!("increase memory to at least {}m", estimate.min_memory_mb),
            )?;
            if started_layers(svc)
                .iter()
                .any(|layer| !runtime.iter().any(|(name, _)| name == layer))
            {
                undeclared.push(vm);
            }
        }
        if !undeclared.is_empty() {
            // The root is RAM, so data a service writes and its shared memory come out of the free figure.
            writeln!(
                self.out,
                "  note: {} start layers that declare no runtime_memory; \
                 their free figures leave out data their services write once running",
                undeclared.join(", ")
            )?;
        }
        Ok(())
    }

    /// Whether the `io_uring` rings are charged to `RLIMIT_MEMLOCK` depends on the
    /// kernel version, so a shortfall is a warning rather than a failure.
    fn memlock(&mut self, vm_count: u64) -> Result<()> {
        self.heading("doctor: memlock")?;
        let (soft, hard) = memlock_limits();
        let shown = |limit: Option<u64>| {
            // REASON: a limit shown to one decimal place of a MiB.
            #[allow(clippy::cast_precision_loss)]
            limit.map_or_else(
                || "unlimited".to_owned(),
                |bytes| format!("{:.1}m", bytes as f64 / MB),
            )
        };
        let suggested = memlock_recommended_bytes(vm_count);
        let label = format!(
            "locked memory {} soft / {} hard, ~{} needed for {vm_count} vms plus one restart overlap",
            shown(soft),
            shown(hard),
            shown(Some(memlock_required_bytes(vm_count))),
        );
        if memlock_sufficient(soft, vm_count) {
            self.check(&label, true, "")?;
        } else {
            self.note(
                &label,
                &[
                    "qemu may fail at startup with 'Failed to initialize io_uring: Cannot allocate memory'"
                        .to_owned(),
                    "a restart of a single vm can hit this too, not just up".to_owned(),
                    format!(
                        "current limit supports at most {} vms",
                        memlock_vm_capacity(soft)
                    ),
                    format!("sudo prlimit --pid $$ --memlock={suggested}:{suggested}"),
                    "or add a memlock entry to /etc/security/limits.conf to make it durable"
                        .to_owned(),
                ],
            )?;
        }
        Ok(())
    }

    fn network(&mut self, project: &Project) -> Result<()> {
        self.heading("doctor: network")?;
        let compose = &project.compose;
        if compose.socket_networks().next().is_some() {
            let backends = qemu_netdev_backends();
            self.check(
                "qemu has the dgram network backend (socket networks)",
                backends.iter().any(|name| name == "dgram"),
                "install a QEMU built with dgram (7.2 or later)",
            )?;
            if compose
                .socket_networks()
                .any(|net| compose.network_flag(net, "egress"))
            {
                let installed = on_path(crate::switch::PASST);
                self.check(
                    "passt in PATH (the egress gateway)",
                    installed,
                    "install passt, or give egress networks `host: true`",
                )?;
                if installed {
                    self.check(
                        "passt starts (it sandboxes itself in unprivileged user namespaces)",
                        crate::switch::passt_starts().is_ok(),
                        "allow unprivileged user namespaces (on Ubuntu, AppArmor restricts them), \
                         or give egress networks `host: true`",
                    )?;
                }
            }
            let queue = std::fs::read_to_string(MAX_DGRAM_QLEN)
                .ok()
                .and_then(|text| text.trim().parse::<u64>().ok());
            match queue {
                Some(length) if length < RECOMMENDED_DGRAM_QLEN => self.note(
                    &format!(
                        "net.unix.max_dgram_qlen is {length}: a burst of more frames than that waiting for one VM is dropped"
                    ),
                    &[format!(
                        "sudo sysctl -w net.unix.max_dgram_qlen={RECOMMENDED_DGRAM_QLEN}, and set it in /etc/sysctl.conf to keep it"
                    )],
                )?,
                _ => self.check("net.unix.max_dgram_qlen", true, "")?,
            }
        }
        for net in project.compose.networks.str_keys() {
            if project.compose.link(net).is_some() {
                self.check(&format!("link {net}"), true, "")?;
                continue;
            }
            if !project.compose.network_flag(net, "host") {
                self.check(&format!("socket network {net}"), true, "")?;
                continue;
            }
            let bridge = project.bridge(net);
            self.check(
                &format!("bridge {bridge}"),
                Path::new("/sys/class/net").join(&bridge).exists(),
                "sudo pontoon network up",
            )?;
        }
        Ok(())
    }
}
