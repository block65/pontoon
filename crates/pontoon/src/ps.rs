//! `pontoon ps`: what each VM is doing, read from pidfile locks and /proc.

use std::io::Write;
use std::path::Path;

use anyhow::Result;

use crate::logfile::read_log_tail;
use crate::project::Project;
use crate::runtime::{CONSOLE_LOG, OtherProject, QEMU_LOG};
use crate::socknet::Wiring;
use crate::term::{Colour, printable};
use crate::vmstate::VmState;
use crate::yaml::Node;

/// What the guest init prints once it has booted; the console log holds it from then on.
pub const BOOT_TOKEN: &[u8] = b"BOOT_COMPLETE_V2";
/// What the stdlib init prints on the console when it cannot finish booting,
/// before its reason; the launch fails on seeing it.
pub const BOOT_FAILED_TOKEN: &[u8] = b"PONTOON_BOOT_FAILED_V1";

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
            .host_networks()
            .any(|net| iface_exists(&project.bridge(net)))
        && !compose
            .networks
            .str_keys()
            .any(|net| project.switch_pid(net).is_some())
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
    write_networks(project, out)?;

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
                    "    {} running pid={pid} console={console}{}{}",
                    Colour::Good.paint(&label),
                    image_age(compose, vm),
                    if booted {
                        ""
                    } else {
                        " (not booted: no boot token on its console yet)"
                    }
                )?;
                write_ports(project, vm, out)?;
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

/// ` image=<age>` for a VM whose build recorded its packages' age, flagged
/// past [`crate::imagelock::MAX_AGE`]; empty otherwise.
fn image_age(compose: &crate::compose::Compose, vm: &str) -> String {
    let build_dir = crate::initrd::build_dir(compose);
    let Some(record) = crate::imagelock::Record::read(&build_dir, vm) else {
        return String::new();
    };
    let age = record.age(crate::imagelock::now());
    let text = format!("image={}", crate::imagelock::short_age(age));
    if age > crate::imagelock::MAX_AGE {
        format!(" {} (pontoon build --refresh)", Colour::Warn.paint(&text))
    } else {
        format!(" {text}")
    }
}

/// The project's networks, each with how it is carried and whether that runs.
fn write_networks(project: &Project, out: &mut impl Write) -> Result<()> {
    let compose = &project.compose;
    writeln!(out, "  networks:")?;
    for net in compose.networks.str_keys() {
        let label = format!("[{net}]");
        if compose.link(net).is_some() {
            writeln!(out, "    {} link (socket)", Colour::Good.paint(&label))?;
            continue;
        }
        if !compose.network_flag(net, "host") {
            match (project.wiring(net), project.switch_pid(net)) {
                (Wiring::Direct, _) => {
                    writeln!(out, "    {} direct (sockets)", Colour::Good.paint(&label))?;
                }
                (Wiring::Switched, Some(pid))
                    if compose.network_flag(net, "egress") && !project.gateway_is_passt(pid) =>
                {
                    writeln!(
                        out,
                        "    {} switch pid={pid} gateway: built in",
                        Colour::Good.paint(&label)
                    )?;
                }
                (Wiring::Switched, Some(pid)) if compose.network_flag(net, "egress") => {
                    match project.gateway_pid(net) {
                        Some(gateway) => writeln!(
                            out,
                            "    {} switch pid={pid} gateway pid={gateway}",
                            Colour::Good.paint(&label)
                        )?,
                        None => writeln!(
                            out,
                            "    {} switch pid={pid} gateway not running (no egress; see {})",
                            Colour::Warn.paint(&label),
                            project
                                .switch_log(net)
                                .map_or_default(|log| log.display().to_string())
                        )?,
                    }
                }
                (Wiring::Switched, Some(pid)) => {
                    writeln!(out, "    {} switch pid={pid}", Colour::Good.paint(&label))?;
                }
                (Wiring::Switched, None) => {
                    writeln!(out, "    {} switch not running", Colour::Warn.paint(&label))?;
                }
            }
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
    Ok(())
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

/// A running VM's published ports, and whether their relay runs.
fn write_ports(project: &Project, vm: &str, out: &mut impl Write) -> Result<()> {
    let Some(svc) = project.compose.services.get(vm).and_then(Node::as_map) else {
        return Ok(());
    };
    let ports = crate::publish::ports(svc);
    if ports.is_empty() {
        return Ok(());
    }
    let shown: Vec<String> = ports.iter().map(ToString::to_string).collect();
    match crate::publish::publisher_pid(project, vm) {
        Some(pid) => writeln!(out, "      ports {} (relay pid={pid})", shown.join(", "))?,
        None => writeln!(
            out,
            "      ports {} {}",
            shown.join(", "),
            Colour::Warn.paint("(relay not running; `pontoon restart` brings it back)")
        )?,
    }
    Ok(())
}
