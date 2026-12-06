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

/// The size, in MB, pontoon caps a VM's tmpfs root at: what is left of
/// `mem_mb` once the kernel and [`MIN_HEADROOM_MB`] are set aside, so a full
/// root fails with ENOSPC before the guest runs out of memory; but never less
/// than the unpacked image with a quarter and 8 MB to spare, as tmpfs charges
/// whole pages per file and an image that does not fit cannot boot. Layers'
/// `runtime_memory` is not set aside: it counts the data their services
/// write, which is on the root. A cap reserves nothing.
#[must_use]
// REASON: sizes in MB are far below f64's exact integer range.
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
pub fn root_cap_mb(mem_mb: u64, rootfs_mb: Option<f64>) -> u64 {
    let usable = mem_mb as f64 - KERNEL_FIXED_MB;
    let room = usable - MIN_HEADROOM_MB;
    let floor = rootfs_mb.map_or(16.0, |rootfs| rootfs * 1.25 + 8.0);
    room.max(floor).min(usable).max(1.0).ceil() as u64
}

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

/// The hard limit on open descriptors; `None` when it is unlimited or cannot be read.
fn descriptor_limit() -> Option<u64> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: limit is a valid rlimit for getrlimit to fill in.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit) } != 0 {
        return None;
    }
    (limit.rlim_max != libc::RLIM_INFINITY).then_some(limit.rlim_max)
}

/// Where the kernel keeps the groups that may open ping sockets.
const PING_GROUP_RANGE: &str = "/proc/sys/net/ipv4/ping_group_range";

/// Whether `range`, as [`PING_GROUP_RANGE`] holds it (`LOW HIGH`), covers one of `groups`.
fn ping_range_covers(range: &str, groups: &[u32]) -> bool {
    let mut bounds = range
        .split_whitespace()
        .map(|bound| bound.parse::<u32>().ok());
    let (Some(Some(low)), Some(Some(high))) = (bounds.next(), bounds.next()) else {
        return false;
    };
    groups.iter().any(|group| (low..=high).contains(group))
}

/// The groups this process is in: its effective one and its supplementary ones.
fn own_groups() -> Vec<u32> {
    let mut groups = vec![nix::unistd::getegid().as_raw()];
    groups.extend(
        nix::unistd::getgroups()
            .unwrap_or_default()
            .iter()
            .map(|group| group.as_raw()),
    );
    groups
}

/// The report, line by line, and whether any check failed.
struct Report<'a, W: Write> {
    out: &'a mut W,
    ok: bool,
}

/// What `passt --version` prints, written to a file rather than a pipe:
/// Debian's passt prints nothing into a pipe (likely its `AppArmor`
/// profile, which revalidates inherited descriptors at exec), though it
/// does into a file or a terminal. Where even that gives nothing, dpkg's
/// record of the package, in passt's own words.
fn passt_version_output(program: &std::ffi::OsStr) -> String {
    let path = std::env::temp_dir().join(format!(".pontoon-passt-version-{}", std::process::id()));
    let printed = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .ok()
        .and_then(|file| {
            std::process::Command::new(program)
                .arg("--version")
                .stdin(std::process::Stdio::null())
                .stdout(file)
                .stderr(std::process::Stdio::null())
                .status()
                .ok()
        })
        .and_then(|_| std::fs::read_to_string(&path).ok())
        .unwrap_or_default();
    let _ = std::fs::remove_file(&path);
    if !printed.trim().is_empty() {
        return printed;
    }
    std::process::Command::new("dpkg-query")
        .args(["-W", "-f", "passt ${Version}\n", "passt"])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map_or_else(String::new, |output| {
            String::from_utf8_lossy(&output.stdout).into_owned()
        })
}

/// Whether `network up` writes host egress rules here.
fn manages_iptables() -> bool {
    let value = std::env::var(crate::egress::ENV_IPTABLES).ok();
    crate::egress::enabled(value.as_deref()).unwrap_or(true)
}

/// Whether QEMU takes pontoon's `-sandbox` setting: it was built with
/// libseccomp. A QEMU without it rejects `-sandbox` as it parses its options
/// in order, before `-version` prints and exits.
fn qemu_has_sandbox() -> bool {
    std::process::Command::new(crate::vmstate::QEMU)
        .args(["-sandbox", crate::qemu::SANDBOX, "-version"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// The kernel's list of swap areas.
const SWAPS: &str = "/proc/swaps";

/// The swap areas in `swaps`, as `/proc/swaps` lists them, that are on disk:
/// every one but a zram device, which compresses its pages into RAM.
#[must_use]
pub fn disk_swap(swaps: &str) -> Vec<String> {
    swaps
        .lines()
        .skip(1)
        .filter_map(|line| line.split_whitespace().next())
        .filter(|name| !name.starts_with("/dev/zram"))
        .map(str::to_owned)
        .collect()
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

/// `statfs`'s `f_type` for a tmpfs (`linux/magic.h`); glibc's field is
/// signed and musl's unsigned, so it is compared as an `i128`.
const TMPFS_MAGIC: i128 = 0x0102_1994;

/// Check every prerequisite and write the report to `out`.
///
/// # Errors
/// A check failed, a layer.yml is malformed, or `out` cannot be written.
pub fn doctor(project: &Project, out: &mut impl Write) -> Result<()> {
    let mut report = Report { out, ok: true };
    report.system()?;
    report.build(&project.compose)?;
    report.memory(&project.compose)?;
    report.scratch(project)?;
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
        self.check(
            "qemu-system-x86_64 has seccomp (-sandbox)",
            qemu_has_sandbox(),
            "install a qemu built with libseccomp, as distribution packages are",
        )?;
        self.check("docker in PATH", on_path("docker"), "install docker")?;
        self.check(
            "KVM device",
            Path::new("/dev/kvm").exists(),
            "enable KVM or run on a KVM-capable host",
        )?;
        let swap = std::fs::read_to_string(SWAPS).map_or_default(|swaps| disk_swap(&swaps));
        if !swap.is_empty() {
            self.note(
                &format!("swap on disk: {}", swap.join(", ")),
                &[
                    "guest memory, secrets delivered to VMs among it, can be written there and outlive the VM"
                        .to_owned(),
                    "swap in RAM (zram) or none keeps it off disk; an encrypted swap device limits what is left"
                        .to_owned(),
                ],
            )?;
        }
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
        let with_layers: Vec<(&str, &crate::yaml::Map)> = compose
            .services()
            .filter(|(_, svc)| svc.get("layers").is_some_and(Node::truthy))
            .collect();
        // A disk root's image is beside its boot initrd, and only a disk root has one.
        let built = with_layers
            .iter()
            .filter(|(vm, svc)| {
                initrd_path(compose, vm).exists()
                    && crate::diskroot::image_path(compose, vm).exists() == crate::diskroot::of(svc)
            })
            .count();
        self.check(
            &format!("initrds built ({built}/{})", with_layers.len()),
            built == with_layers.len(),
            "pontoon build",
        )?;
        let build_dir = crate::initrd::build_dir(compose);
        let now = crate::imagelock::now();
        for (vm, _) in with_layers {
            if !initrd_path(compose, vm).exists() {
                continue;
            }
            match crate::imagelock::Record::read(&build_dir, vm) {
                Some(record) if record.age(now) > crate::imagelock::MAX_AGE => self.note(
                    &format!("{vm}: {}", record.describe(now)),
                    &[format!(
                        "pontoon build --refresh {vm}, for its base image's and packages' security updates"
                    )],
                )?,
                Some(record) => self.check(&format!("{vm}: {}", record.describe(now)), true, "")?,
                None => self.note(
                    &format!("{vm}: built before pontoon recorded its base image and packages"),
                    &[format!("pontoon build --refresh {vm}")],
                )?,
            }
        }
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
            let cap = root_cap_mb(mem_mb, Some(estimate.rootfs_mb));
            // A disk root's image is read as needed through the page cache,
            // which the guest reclaims; what it writes goes to the scratch disk.
            let image = crate::diskroot::image_path(compose, vm);
            let label = if crate::diskroot::of(svc) {
                // REASON: sizes in MB are far below f64's exact integer range.
                #[allow(clippy::cast_precision_loss)]
                let image_mb = std::fs::metadata(&image).map_or(0.0, |meta| meta.len() as f64)
                    / f64::from(1 << 20);
                format!(
                    "{vm}: {mem_mb}m ram, root on disk ({image_mb:.1}m image, read as needed) → ~{:.0}m free at boot, ~{:.0}m once serving (kernel{declared}); writes go to the scratch disk",
                    estimate.boot_free_mb, estimate.serving_free_mb,
                )
            } else {
                format!(
                    "{vm}: {mem_mb}m ram, {:.1}m rootfs → ~{:.0}m free at boot, ~{:.0}m once serving (kernel + rootfs{declared}); root capped at {cap}m, ~{:.0}m of it free",
                    estimate.rootfs_mb,
                    estimate.boot_free_mb,
                    estimate.serving_free_mb,
                    f64::from(u32::try_from(cap).unwrap_or(u32::MAX)) - estimate.rootfs_mb
                )
            };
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

    /// Scratch disks are sparse files in the state directory: a warning says
    /// when it is a tmpfs, where they fill host RAM, and when their sizes together pass its free
    /// space, which a guest writing them full would meet as I/O errors.
    fn scratch(&mut self, project: &Project) -> Result<()> {
        let disks: Vec<(&str, u64)> = project
            .compose
            .services()
            .filter_map(|(vm, svc)| Some((vm, crate::scratch::of(svc)?.0)))
            .collect();
        if disks.is_empty() {
            return Ok(());
        }
        self.heading("doctor: scratch")?;
        let mut dir = project.state_dir()?.to_path_buf();
        while !dir.exists() && dir.pop() {}
        let Ok(path) = std::ffi::CString::new(dir.as_os_str().as_encoded_bytes()) else {
            return Ok(());
        };
        // SAFETY: zeroed statfs/statvfs are valid outputs; path is NUL-terminated.
        let (fs, vfs) = unsafe {
            let mut fs: libc::statfs = std::mem::zeroed();
            let mut vfs: libc::statvfs = std::mem::zeroed();
            if libc::statfs(path.as_ptr(), &raw mut fs) != 0
                || libc::statvfs(path.as_ptr(), &raw mut vfs) != 0
            {
                return Ok(());
            }
            (fs, vfs)
        };
        let label = format!("state directory {} is on disk", dir.display());
        if i128::from(fs.f_type) == TMPFS_MAGIC {
            // They still work there, but take host RAM as the guests write.
            self.note(
                &format!("state directory {} is a tmpfs", dir.display()),
                &[
                    "point XDG_STATE_HOME at a disk, or scratch disks take host RAM as they fill"
                        .to_owned(),
                ],
            )?;
        } else {
            self.check(&label, true, "")?;
        }
        let total: u64 = disks.iter().map(|(_, bytes)| bytes).sum();
        let free = vfs.f_bavail.saturating_mul(vfs.f_frsize);
        let gib = |bytes: u64| format!("{}.{}", bytes >> 30, ((bytes >> 20) % 1024) * 10 / 1024);
        let label = format!(
            "{} scratch disks: {}g if written full, {}g free",
            disks
                .iter()
                .map(|(vm, _)| *vm)
                .collect::<Vec<_>>()
                .join(", "),
            gib(total),
            gib(free)
        );
        if total > free {
            self.note(
                &label,
                &[
                    "they are sparse, so they boot; a guest filling them meets I/O errors"
                        .to_owned(),
                ],
            )?;
        } else {
            self.check(&label, true, "")?;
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

    /// With `PONTOON_GATEWAY=passt`: whether the egress gateway's passt is
    /// there, and at least [`crate::switch::passt::MIN_PASST`]; reported
    /// either way.
    fn passt(&mut self) -> Result<bool> {
        use crate::switch::passt::{ENV_PASST, FIN_PASST, MIN_PASST, passt_program, passt_version};
        let program = passt_program();
        let named = std::env::var_os(ENV_PASST).is_some_and(|path| !path.is_empty());
        let installed = if named {
            std::path::Path::new(&program).is_file()
        } else {
            on_path(crate::switch::passt::PASST)
        };
        let label = if named {
            format!(
                "passt at {} ({ENV_PASST}), the egress gateway chosen by PONTOON_GATEWAY",
                program.to_string_lossy()
            )
        } else {
            "passt in PATH (the egress gateway chosen by PONTOON_GATEWAY)".to_owned()
        };
        self.check(
            &label,
            installed,
            &format!(
                "install passt, set {ENV_PASST}, or leave {} unset for the built-in gateway",
                crate::switch::ENV_GATEWAY
            ),
        )?;
        if !installed {
            return Ok(false);
        }
        let output = passt_version_output(&program);
        let (year, month, day) = MIN_PASST;
        match passt_version(&output) {
            Some((date, commit)) => {
                self.check(
                    &format!(
                        "passt {:04}-{:02}-{:02} ({commit}), {year:04}-{month:02}-{day:02} or later",
                        date.0, date.1, date.2
                    ),
                    date >= MIN_PASST,
                    &format!(
                        "install passt {year:04}-{month:02}-{day:02} or later (Debian 13 has it), or set {ENV_PASST} to one"
                    ),
                )?;
                if date >= MIN_PASST && date < FIN_PASST {
                    let (year, month, day) = FIN_PASST;
                    self.note(
                        "this passt does not resend a FIN it could not write, so under load a \
                         download that ends at the connection's close can hang",
                        &[format!(
                            "set {ENV_PASST} to a passt {year:04}-{month:02}-{day:02} or later, or leave \
                             {} unset for the built-in gateway",
                            crate::switch::ENV_GATEWAY
                        )],
                    )?;
                }
            }
            None => self.note(
                &format!(
                    "passt's version is unknown ({:?}): the gateway needs {year:04}-{month:02}-{day:02} or later",
                    output.lines().next().unwrap_or("")
                ),
                &[],
            )?,
        }
        Ok(true)
    }

    /// What the built-in egress gateway needs of the host: a nameserver to
    /// carry `.254`'s DNS to, and, short of failing, ping sockets and room
    /// for its flows' sockets.
    fn gateway(&mut self) -> Result<()> {
        use crate::switch::gateway::{ENV_REDIRECT, RESERVED, SOCKETS, host_nameserver};
        let (file, nameserver) = host_nameserver();
        self.check(
            &match nameserver {
                Some(address) => {
                    format!(
                        "DNS at an egress network's .254 goes to the host's nameserver, {address}"
                    )
                }
                None => format!(
                    "a nameserver in {} (DNS at an egress network's .254)",
                    file.display()
                ),
            },
            nameserver.is_some(),
            &format!(
                "name the host's resolver in {}: `nameserver ADDRESS`",
                file.display()
            ),
        )?;
        let range = std::fs::read_to_string(PING_GROUP_RANGE).unwrap_or_default();
        if ping_range_covers(&range, &own_groups()) {
            self.check("ping from egress VMs (net.ipv4.ping_group_range)", true, "")?;
        } else {
            self.note(
                &format!(
                    "net.ipv4.ping_group_range is {:?}, which covers none of this user's groups: \
                     ping from an egress VM to the internet gets no answer",
                    range.trim()
                ),
                &[
                    "sudo sysctl -w net.ipv4.ping_group_range='0 2147483647', and set it in \
                   /etc/sysctl.conf to keep it"
                        .to_owned(),
                ],
            )?;
        }
        let wanted = u64::try_from(SOCKETS + RESERVED).unwrap_or(u64::MAX);
        match descriptor_limit() {
            Some(limit) if limit < wanted => self.note(
                &format!(
                    "the hard limit on open files is {limit}: an egress network carries at most \
                     {} flows at once, not {SOCKETS}",
                    limit.saturating_sub(u64::try_from(RESERVED).unwrap_or(0))
                ),
                &[format!(
                    "raise it to {wanted} or more: a nofile entry in /etc/security/limits.conf, \
                     or LimitNOFILE= in the service that runs pontoon"
                )],
            )?,
            _ => self.check(
                &format!("open files allow an egress network's {SOCKETS} flows"),
                true,
                "",
            )?,
        }
        self.confinement()?;
        if let Some(redirect) = std::env::var_os(ENV_REDIRECT).filter(|value| !value.is_empty()) {
            self.note(
                &format!(
                    "{ENV_REDIRECT}={} is set: a switch started now connects flows for the \
                     first address to the second (a test hook)",
                    redirect.to_string_lossy()
                ),
                &[format!("unset {ENV_REDIRECT} outside load tests")],
            )?;
        }
        Ok(())
    }

    /// What the switch of an egress network gives up once its sockets are open.
    fn confinement(&mut self) -> Result<()> {
        match crate::switch::sandbox::landlock_abi() {
            Some(abi) => self.check(
                &format!(
                    "an egress switch confines itself (Landlock ABI {abi}): {}",
                    crate::switch::sandbox::describe(abi)
                ),
                true,
                "",
            )?,
            None => self.note(
                "this kernel offers no Landlock (5.13 or later, with landlock among its \
                 security modules), so an egress switch does not confine itself",
                &[],
            )?,
        }
        match crate::switch::seccomp::Mode::from_environment() {
            _ if !crate::switch::seccomp::available() => self.note(
                "this kernel has no seccomp filter that ends a process (4.14 or later), so an \
                 egress switch may make any system call",
                &[],
            )?,
            crate::switch::seccomp::Mode::Enforce => self.check(
                &format!(
                    "an egress switch ends at any system call but the {} it makes (seccomp)",
                    crate::switch::seccomp::allowed()
                ),
                true,
                "",
            )?,
            mode => self.note(
                &format!(
                    "{}={} is set: a switch started now {}",
                    crate::switch::seccomp::ENV,
                    if mode == crate::switch::seccomp::Mode::Trap {
                        "trap"
                    } else {
                        "off"
                    },
                    if mode == crate::switch::seccomp::Mode::Trap {
                        "logs system calls outside its list and makes them (a diagnostic)"
                    } else {
                        "has no seccomp filter"
                    }
                ),
                &[format!("unset {}", crate::switch::seccomp::ENV)],
            )?,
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
                if crate::switch::passt_chosen() {
                    let installed = self.passt()?;
                    if installed {
                        self.check(
                            "passt starts (it sandboxes itself in unprivileged user namespaces)",
                            crate::switch::passt::passt_starts().is_ok(),
                            &format!(
                                "allow unprivileged user namespaces (on Ubuntu, AppArmor restricts \
                                 them), or leave {} unset for the built-in gateway",
                                crate::switch::ENV_GATEWAY
                            ),
                        )?;
                    }
                } else {
                    self.gateway()?;
                }
            }
            let queue = std::fs::read_to_string(MAX_DGRAM_QLEN)
                .ok()
                .and_then(|text| text.trim().parse::<u64>().ok());
            match queue {
                Some(length) if length < RECOMMENDED_DGRAM_QLEN => self.note(
                    &format!(
                        "net.unix.max_dgram_qlen is {length}: frames toward a VM wait in the switch past that many, which slows bulk transfers"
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
            if project.compose.network_flag(net, "egress") && manages_iptables() {
                self.host_uplink(net)?;
            }
        }
        Ok(())
    }

    /// Host egress leaves by the host's default routes, which `network up`
    /// reads when it writes the rules: with none, the network's egress is
    /// blocked, as after a boot whose `network up` ran before DHCP.
    fn host_uplink(&mut self, net: &str) -> std::io::Result<()> {
        use crate::egress::{ROUTES, made_by_pontoon, uplinks};
        let routes = std::fs::read_to_string(ROUTES).unwrap_or_default();
        let found = uplinks(&routes, &|iface| {
            made_by_pontoon(Path::new(crate::hostnet::SYS_CLASS_NET), iface)
        });
        self.check(
            &format!(
                "host egress on {net} leaves by the host's default route ({})",
                if found.is_empty() {
                    "none".to_owned()
                } else {
                    found.join(", ")
                }
            ),
            !found.is_empty(),
            "give the host a default route, and make its boot wait for one before `network up` \
             (ifupdown: `auto`, not `allow-hotplug`); then run `sudo pontoon network up` again",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ping_range_covers_a_group_within_its_bounds_and_the_kernels_default_covers_none() {
        assert!(!ping_range_covers("1\t0\n", &[0, 1, 1000]), "the default");
        assert!(ping_range_covers("0\t2147483647\n", &[1000]));
        assert!(ping_range_covers("100 100", &[1000, 100]));
        assert!(!ping_range_covers("100 999", &[1000]));
        assert!(!ping_range_covers("", &[0]));
    }
}
