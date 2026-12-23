//! Waiting for launched VMs: their boot token on the console, then their healthchecks.

use std::fs::File;
use std::io::Write;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use anyhow::{Result, bail};

use crate::agent_client::Discard;
use crate::guest::{Command, Guest, Timeouts};
use crate::lifecycle::stop_running;
use crate::logfile::{read_log_tail, scan_log_any};
use crate::project::Project;
use crate::ps::{BOOT_FAILED_TOKEN, BOOT_TOKEN};
use crate::vmstate::VmState;
use crate::yaml::{Map, Node};

/// How long a tier's VMs have to print the boot token.
pub const BOOT_TIMEOUT: Duration = Duration::from_mins(2);
/// How long a VM's healthcheck has to pass once its start period is over.
pub const HEALTH_TIMEOUT: Duration = Duration::from_mins(2);
const BOOT_POLL: Duration = Duration::from_millis(100);
const WAITING_REPORT: Duration = Duration::from_secs(10);
/// A healthcheck thread only runs an exec through the agent client, whose buffers are on the heap.
const HEALTH_THREAD_STACK: usize = 128 * 1024;

/// Whether `path` no longer names the file `log` has open.
fn replaced(path: &std::path::Path, log: &File) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    match (std::fs::metadata(path), log.metadata()) {
        (Ok(now), Ok(open)) => now.ino() != open.ino() || now.dev() != open.dev(),
        _ => false,
    }
}

/// One VM being watched for its boot token.
struct Booting<'a> {
    vm: &'a str,
    log: Option<File>,
    carry: Vec<u8>,
}

/// Wait until every VM in `vms` has printed the boot token on its console,
/// failing as soon as one's QEMU exits. `on_ready` runs for each VM as it boots.
///
/// Each console log is read on from where the last look stopped, one chunk at
/// a time, so memory stays flat however much a guest prints.
///
/// # Errors
/// A QEMU exits, a VM does not boot within `timeout`, or `on_ready` fails.
pub fn wait_ready(
    project: &Project,
    vms: &[String],
    timeout: Duration,
    status: &mut impl Write,
    on_ready: &mut dyn FnMut(&str) -> Result<()>,
) -> Result<()> {
    let mut booting: Vec<Booting> = vms
        .iter()
        .map(|vm| Booting {
            vm,
            log: None,
            carry: Vec::new(),
        })
        .collect();
    let start = Instant::now();
    let mut last_report = start;
    let mut ready = 0;
    while !booting.is_empty() {
        let mut index = 0;
        while index < booting.len() {
            let vm = booting[index].vm;
            if !matches!(project.vm_state(vm)?, VmState::Running(_)) {
                let qemu_log = project.qemu_log(vm)?;
                let tail = read_log_tail(&qemu_log, 5).unwrap_or_default();
                writeln!(status, "  [{vm}] QEMU exited unexpectedly:")?;
                for line in tail.trim().lines() {
                    writeln!(status, "    {line}")?;
                }
                bail!(
                    "VM {} QEMU process exited unexpectedly — check {}",
                    crate::yaml::repr_str(vm),
                    qemu_log.display()
                );
            }
            let entry = &mut booting[index];
            if entry.log.is_none() {
                entry.log = File::open(project.vm_log(vm)?).ok();
            }
            let tokens = [BOOT_TOKEN, BOOT_FAILED_TOKEN];
            let mut found = match &mut entry.log {
                Some(log) => scan_log_any(log, &tokens, &mut entry.carry).unwrap_or(None),
                None => None,
            };
            // A console that reaches its size limit moves to `.1`, and the
            // rest of the boot is in a new log: read the old one to its end, then follow.
            if found.is_none()
                && let Some(log) = &mut entry.log
                && replaced(&project.vm_log(vm)?, log)
            {
                found = scan_log_any(log, &tokens, &mut entry.carry).unwrap_or(None);
                entry.log = None;
                entry.carry.clear();
            }
            if found == Some(1) {
                return Err(boot_failed(project, vm, status));
            }
            if found == Some(0) {
                ready += 1;
                writeln!(status, "  [{vm}] ready ({ready}/{})", vms.len())?;
                booting.swap_remove(index);
                on_ready(vm)?;
            } else {
                index += 1;
            }
        }
        if booting.is_empty() {
            break;
        }
        let now = Instant::now();
        if now.duration_since(start) >= timeout {
            let mut waiting: Vec<&str> = booting.iter().map(|entry| entry.vm).collect();
            waiting.sort_unstable();
            bail!(
                "VMs failed to boot in {}s: {}",
                timeout.as_secs(),
                waiting.join(", ")
            );
        }
        if now.duration_since(last_report) >= WAITING_REPORT {
            let mut waiting: Vec<&str> = booting.iter().map(|entry| entry.vm).collect();
            waiting.sort_unstable();
            writeln!(
                status,
                "  waiting ({ready}/{} ready): {}",
                vms.len(),
                waiting.join(", ")
            )?;
            last_report = now;
        }
        std::thread::sleep(BOOT_POLL);
    }
    Ok(())
}

/// The guest's init said it cannot boot `vm`: stop its QEMU, which the halted
/// guest leaves running, and fail with what the console last said.
fn boot_failed(project: &Project, vm: &str, status: &mut impl Write) -> anyhow::Error {
    let tail = project
        .vm_log(vm)
        .ok()
        .and_then(|log| read_log_tail(&log, 5).ok())
        .unwrap_or_default();
    let _ = writeln!(status, "  [{vm}] boot failed:");
    for line in tail.trim().lines() {
        let _ = writeln!(status, "    {line}");
    }
    if let Ok(VmState::Running(pid)) = project.vm_state(vm) {
        let _ = stop_running(&[(vm.to_owned(), pid)], "up", status);
    }
    anyhow::anyhow!(
        "VM {} failed to boot; its init stopped it",
        crate::yaml::repr_str(vm)
    )
}

/// A healthcheck as `pontoon config` normalises it.
#[derive(Debug, Clone, PartialEq)]
pub struct Healthcheck {
    /// The shell command run in the guest, as root.
    pub test: String,
    /// Between attempts.
    pub interval: Duration,
    /// How long one attempt may run.
    pub timeout: Duration,
    /// Failed attempts before the VM is unhealthy.
    pub retries: i64,
    /// From the first attempt, how long a failed attempt does not count.
    pub start_period: Duration,
}

impl Healthcheck {
    /// The service's healthcheck, if it has one.
    #[must_use]
    pub fn of(svc: &Map) -> Option<Self> {
        let hc = svc.get("healthcheck")?.as_map()?;
        let seconds = |key: &str| {
            let value = hc.get(key).map_or_default(Node::to_text);
            Duration::from_secs_f64(value.parse::<f64>().unwrap_or(0.0).max(0.0))
        };
        Some(Self {
            test: hc.get("test")?.as_str()?.to_owned(),
            interval: seconds("interval"),
            timeout: seconds("timeout"),
            retries: hc
                .get("retries")
                .and_then(|retries| retries.to_text().parse().ok())
                .unwrap_or(3),
            start_period: seconds("start_period"),
        })
    }
}

/// How one VM's healthcheck ended.
enum Health {
    Healthy,
    Unhealthy(String),
    TimedOut,
}

/// Run `hc` in `guest` until it passes, fails `retries` times, or `timeout`
/// passes, the last two counted from the end of its start period.
///
/// As in compose, attempts start at once: one that passes within the start
/// period ends the wait, and one that fails there does not count. So a start
/// period of any length gives a slow service its time and costs a quick one
/// nothing.
fn check_health(guest: &Guest, hc: &Healthcheck, timeout: Duration) -> Health {
    let start = Instant::now();
    let deadline = hc.start_period + timeout;
    let command = Command {
        line: hc.test.as_bytes(),
        user: b"root",
        timeout: hc.timeout,
    };
    let mut failures = 0;
    while start.elapsed() < deadline {
        let last = match guest.exec(&command, &mut Discard, &Timeouts::default()) {
            Ok(0) => return Health::Healthy,
            Ok(code) => format!("exit status {code}"),
            Err(error) => format!("{error:#}"),
        };
        if start.elapsed() >= hc.start_period {
            failures += 1;
            if failures >= hc.retries {
                return Health::Unhealthy(format!("{failures} failed checks, last: {last}"));
            }
        }
        std::thread::sleep(hc.interval);
    }
    Health::TimedOut
}

/// Run the healthchecks of the VMs in `vms` that have one, all at once,
/// until each passes or gives up.
///
/// # Errors
/// A VM's healthcheck fails `retries` times or does not pass within `timeout`
/// of its start period ending.
pub fn wait_healthy(
    project: &Project,
    vms: &[String],
    timeout: Duration,
    status: &mut impl Write,
) -> Result<()> {
    let mut checks = Vec::new();
    for vm in vms {
        if let Some(hc) = project
            .compose
            .services
            .get(vm)
            .and_then(Node::as_map)
            .and_then(Healthcheck::of)
        {
            checks.push((Guest::of(project, vm)?, hc));
        }
    }
    if checks.is_empty() {
        return Ok(());
    }
    let (sender, results) = mpsc::channel();
    let mut failed = Vec::new();
    std::thread::scope(|scope| -> Result<()> {
        for (guest, hc) in &checks {
            let sender = sender.clone();
            std::thread::Builder::new()
                .stack_size(HEALTH_THREAD_STACK)
                .spawn_scoped(scope, move || {
                    let _ = sender.send((guest.name.as_str(), check_health(guest, hc, timeout)));
                })?;
        }
        drop(sender);
        for (vm, health) in results {
            match health {
                Health::Healthy => writeln!(status, "  [{vm}] healthy")?,
                Health::Unhealthy(why) => {
                    writeln!(status, "  [{vm}] unhealthy ({why})")?;
                    failed.push(vm.to_owned());
                }
                Health::TimedOut => {
                    writeln!(status, "  [{vm}] healthcheck timeout")?;
                    failed.push(vm.to_owned());
                }
            }
        }
        Ok(())
    })?;
    if !failed.is_empty() {
        failed.sort();
        bail!("VMs failed healthcheck: {}", failed.join(", "));
    }
    Ok(())
}
