//! `pontoon ps`: what each VM is doing, read from pidfile locks and /proc.

use std::io::Write;
use std::path::Path;

use anyhow::Result;

use crate::logfile::read_log_tail;
use crate::project::Project;
use crate::runtime::{CONSOLE_LOG, OtherProject, QEMU_LOG};
use crate::term::{Colour, printable};
use crate::vmstate::VmState;

/// What the guest init prints once it has booted; the console log holds it from then on.
pub const BOOT_TOKEN: &[u8] = b"BOOT_COMPLETE_V2";

/// Lines of an exited VM's last output that `ps` shows.
const EXIT_REASON_LINES: usize = 3;

fn iface_exists(name: &str) -> bool {
    Path::new("/sys/class/net").join(name).exists()
}

/// The last lines QEMU, or failing that the guest console, wrote before the VM exited.
fn exit_reason(project: &Project, vm: &str) -> Vec<String> {
    let Ok(dir) = project.vm_state_dir(vm) else {
        return Vec::new();
    };
    for name in [QEMU_LOG, CONSOLE_LOG] {
        let Ok(tail) = read_log_tail(&dir.join(name), EXIT_REASON_LINES) else {
            continue;
        };
        let tail = tail.trim();
        if !tail.is_empty() {
            return tail
                .lines()
                .map(|line| format!("{name}: {}", printable(line)))
                .collect();
        }
    }
    Vec::new()
}

/// Write the status of `vms` (every VM when empty) and of the user's other projects to `out`.
///
/// # Errors
/// An unknown VM, no runtime directory, or `out` cannot be written.
pub fn ps(project: &Project, vms: &[String], uid: u32, out: &mut impl Write) -> Result<()> {
    let vms = project.resolve_vm_names(vms)?;
    let states = vms
        .iter()
        .map(|vm| project.vm_state(vm))
        .collect::<Result<Vec<_>>>()?;
    let orphans: Vec<(String, i32)> = project
        .orphaned_vms(uid)
        .into_iter()
        .filter(|(vm, _)| vms.contains(vm))
        .collect();
    let others = project.other_projects();
    let compose = &project.compose;
    let run_dir = project.run_dir()?;

    let created = states.iter().any(|state| *state != VmState::NotCreated) || !orphans.is_empty();
    if !created
        && !compose
            .bridged_networks()
            .any(|net| iface_exists(&project.bridge(net)))
    {
        writeln!(out, "status: project {} is down", project.name)?;
        return write_other_projects(&others, out);
    }

    writeln!(
        out,
        "status: project {} ({})\n",
        project.name,
        run_dir.display()
    )?;
    writeln!(out, "  networks:")?;
    for net in compose.networks.str_keys() {
        let label = format!("[{net}]");
        if compose.link(net).is_some() {
            writeln!(out, "    {} link (socket)", Colour::Good.paint(&label))?;
            continue;
        }
        let bridge = project.bridge(net);
        if iface_exists(&bridge) {
            writeln!(out, "    {} up bridge={bridge}", Colour::Good.paint(&label))?;
        } else {
            writeln!(
                out,
                "    {} missing bridge={bridge}",
                Colour::Warn.paint(&label)
            )?;
        }
    }

    writeln!(out, "\n  vms:")?;
    for (vm, state) in vms.iter().zip(&states) {
        let label = format!("[{vm}]");
        let orphan = orphans.iter().find(|(name, _)| name == vm);
        match (state, orphan) {
            (VmState::Running(pid), _) => {
                let console = if run_dir.join(vm).join("console.sock").exists() {
                    "ok"
                } else {
                    "missing"
                };
                let booted = crate::logfile::log_contains(&project.vm_log(vm)?, BOOT_TOKEN);
                writeln!(
                    out,
                    "    {} running pid={pid} console={console}{}",
                    Colour::Good.paint(&label),
                    if booted {
                        ""
                    } else {
                        " (not booted: no boot token on its console yet)"
                    }
                )?;
            }
            (_, Some((_, pid))) => writeln!(
                out,
                "    {} orphaned pid={pid} (no pidfile in {}; `pontoon down` stops it)",
                Colour::Warn.paint(&label),
                run_dir.display()
            )?,
            (VmState::Exited, None) => {
                writeln!(out, "    {} exited", Colour::Err.paint(&label))?;
                for line in exit_reason(project, vm) {
                    writeln!(out, "        {line}")?;
                }
            }
            (VmState::NotCreated, None) => {
                writeln!(out, "    {} not created", Colour::Err.paint(&label))?;
            }
        }
    }
    write_other_projects(&others, out)
}

fn write_other_projects(others: &[OtherProject], out: &mut impl Write) -> Result<()> {
    if others.is_empty() {
        return Ok(());
    }
    writeln!(
        out,
        "\n  other projects on this host (not managed by this invocation):"
    )?;
    for other in others {
        writeln!(
            out,
            "    {} {} VMs running ({})",
            Colour::Hi.paint(&format!("[{}]", other.name)),
            other.running,
            other.owner
        )?;
    }
    Ok(())
}
