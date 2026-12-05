//! Socket networks: every network that is neither a link nor a host network.
//!
//! Each VM interface on one is a Unix datagram socket its QEMU binds in the
//! VM's runtime directory. A network of one or two VMs without egress is
//! wired directly: each QEMU sends to the other's socket. Any other has a
//! switch ([`crate::switch`]) the QEMUs send to instead, its files in the
//! project's [`NET_DIR`]. Nothing is created outside the runtime directory,
//! so nothing needs privilege and nothing outlives `down` or a reboot.

use std::fs::OpenOptions;
use std::io::Write;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, anyhow, bail};

use crate::hostnet::Cidr;
use crate::launch::rotate;
use crate::lifecycle::kill_parallel;
use crate::paths::{ensure_dir, give_to_owner};
use crate::project::Project;
use crate::spawn::{RunAs, SELF_EXE, await_pidfile, spawn};
use crate::switch::{Files, Options, Segment, parse_mac};
use crate::vmstate::{VmState, lock_holder, proc_cmdline};
use crate::yaml::Node;

/// The runtime subdirectory holding the project's switch files. No service
/// can take the name: a service name starts with a letter or digit.
pub const NET_DIR: &str = ".net";

/// How a socket network's VMs reach each other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wiring {
    /// At most two VMs and no egress: each QEMU sends straight to the other's socket.
    Direct,
    /// A switch forwards between the VMs, and to the gateway of an egress network.
    Switched,
}

impl Project {
    /// How socket network `network` is wired.
    #[must_use]
    pub fn wiring(&self, network: &str) -> Wiring {
        if self.compose.network_flag(network, "egress")
            || self.compose.members(network).len() > 2
            || self.segment_export(network).is_some()
        {
            Wiring::Switched
        } else {
            Wiring::Direct
        }
    }

    /// The directory of the project's switch files.
    ///
    /// # Errors
    /// The user has no runtime directory.
    pub fn net_dir(&self) -> Result<PathBuf> {
        Ok(self.run_dir()?.join(NET_DIR))
    }

    /// The directory that holds the VMs' sockets on egress network
    /// `network` and nothing else: its switch, which reads frames from
    /// untrusted VMs, is confined to connecting to Unix sockets there
    /// ([`crate::switch::sandbox`]), so no VM's monitor, agent or console
    /// socket may be beside them. It is the network's, not a VM's: a VM's
    /// own directory goes with `down`, and a rule on a directory that was
    /// made again would not hold for the running switch.
    ///
    /// # Errors
    /// As [`Project::net_dir`].
    pub fn ports_dir(&self, network: &str) -> Result<PathBuf> {
        Ok(self.net_dir()?.join(format!("{network}.ports")))
    }

    /// Whether `network` is a socket network with egress: one whose VMs'
    /// sockets are in its [`Project::ports_dir`].
    fn has_ports_dir(&self, network: &str) -> bool {
        self.compose.network_flag(network, "egress")
            && !self.compose.network_flag(network, "host")
            && self.compose.link(network).is_none()
    }

    /// The socket `vm`'s QEMU binds for its `iface`th interface: in the
    /// network's [`Project::ports_dir`] on an egress network, else
    /// `net<iface>.sock` in the VM's runtime directory.
    ///
    /// # Errors
    /// As [`Project::net_dir`].
    pub fn vm_socket(&self, vm: &str, iface: usize) -> Result<PathBuf> {
        let network = self
            .compose
            .services
            .get(vm)
            .and_then(Node::as_map)
            .and_then(|svc| crate::compose::attachments(svc).nth(iface))
            .map(|(network, _)| network)
            .filter(|network| self.has_ports_dir(network));
        match network {
            Some(network) => Ok(self.ports_dir(network)?.join(format!("{vm}.sock"))),
            None => Ok(self.vm_dir(vm)?.join(format!("net{iface}.sock"))),
        }
    }

    /// The sockets `vm`'s QEMU binds outside the VM's own runtime
    /// directory, which do not go with it: those on egress networks.
    ///
    /// # Errors
    /// As [`Project::net_dir`].
    pub fn vm_port_sockets(&self, vm: &str) -> Result<Vec<PathBuf>> {
        let Some(svc) = self.compose.services.get(vm).and_then(Node::as_map) else {
            return Ok(Vec::new());
        };
        crate::compose::attachments(svc)
            .filter(|(network, _)| self.has_ports_dir(network))
            .map(|(network, _)| Ok(self.ports_dir(network)?.join(format!("{vm}.sock"))))
            .collect()
    }

    /// Where `vm`'s QEMU sends its frames on socket network `network`: the
    /// other VM's socket on a direct network, else the switch's. A VM alone on
    /// a direct network sends to a switch socket nothing binds.
    ///
    /// # Errors
    /// As [`Project::net_dir`].
    pub fn peer_socket(&self, vm: &str, network: &str) -> Result<PathBuf> {
        if self.wiring(network) == Wiring::Direct
            && let Some((peer, iface)) = self
                .compose
                .members(network)
                .into_iter()
                .find(|(member, _)| *member != vm)
        {
            return self.vm_socket(peer, iface);
        }
        Ok(self.switch_files(network)?.socket)
    }

    /// The files of `network`'s switch.
    ///
    /// # Errors
    /// As [`Project::net_dir`].
    pub fn switch_files(&self, network: &str) -> Result<Files> {
        Ok(Files::new(&self.net_dir()?, network))
    }

    /// The log of `network`'s switch and its gateway, kept after `down` beside the VMs' logs.
    ///
    /// # Errors
    /// The user has no home or state directory.
    pub fn switch_log(&self, network: &str) -> Result<PathBuf> {
        Ok(self
            .state_dir()?
            .join(NET_DIR)
            .join(format!("{network}.log")))
    }

    /// Whether the switch running as `pid` has passt for its gateway, not
    /// the built-in one: it was started with `--passt`.
    #[must_use]
    pub fn gateway_is_passt(&self, pid: i32) -> bool {
        proc_cmdline(pid).iter().any(|arg| arg == "--passt")
    }

    /// The pid of the passt gateway of `network`'s switch: its child passt
    /// (which may run as `passt.avx2` and the like, the binary passt picks
    /// for the CPU).
    #[must_use]
    pub fn gateway_pid(&self, network: &str) -> Option<i32> {
        let switch = self.switch_pid(network)?;
        std::fs::read_dir("/proc")
            .ok()?
            .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse::<i32>().ok())
            .find(|&pid| {
                parent_pid(pid) == Some(switch)
                    && std::fs::read_to_string(format!("/proc/{pid}/comm"))
                        .is_ok_and(|comm| comm.starts_with(crate::switch::passt::PASST))
            })
    }

    /// What `network`'s switch runs with, as the configuration stands.
    ///
    /// # Errors
    /// As [`Project::net_dir`], or an egress subnet that does not parse.
    pub fn switch_options(&self, network: &str) -> Result<Options> {
        let egress = if self.compose.network_flag(network, "egress") {
            let subnet = self
                .compose
                .networks
                .get(network)
                .and_then(Node::as_map)
                .and_then(|cfg| cfg.get("subnet"))
                .map_or_default(Node::to_text);
            Some(Cidr::parse(&subnet).ok_or_else(|| {
                anyhow!("network {network}: subnet {subnet} is not an IPv4 ADDRESS/PREFIX")
            })?)
        } else {
            None
        };
        let ports = self
            .compose
            .members(network)
            .into_iter()
            .map(|(vm, iface)| self.vm_socket(vm, iface))
            .collect::<Result<_>>()?;
        let segment = match self.segment_export(network) {
            None => None,
            Some(export) => {
                let iface = self
                    .compose
                    .members(network)
                    .into_iter()
                    .find(|(vm, _)| *vm == export.service)
                    .map(|(_, iface)| iface)
                    .ok_or_else(|| anyhow!("network {network}: {} is not on it", export.service))?;
                let mac = self.mac(&export.service, iface).unwrap_or_default();
                Some(Segment {
                    registry: self.run_dir()?.join(crate::attach::REGISTRY_DIR),
                    export: export.name.clone(),
                    proxy: export.proxy_address(),
                    port: export.port,
                    proxy_mac: parse_mac(&mac)
                        .ok_or_else(|| anyhow!("{} has no MAC on {network}", export.service))?,
                })
            }
        };
        Ok(Options {
            project: self.name.clone(),
            network: network.to_owned(),
            dir: self.net_dir()?,
            passt: egress.is_some() && crate::switch::passt_chosen(),
            egress,
            segment,
            ports,
        })
    }

    /// The export whose segment `network` is, if it is one.
    #[must_use]
    pub fn segment_export(&self, network: &str) -> Option<&crate::export::Export> {
        self.compose
            .exports
            .values()
            .find(|export| export.network() == network)
    }

    /// The pid of the switch running for `network`, whatever ports it was started with.
    #[must_use]
    pub fn switch_pid(&self, network: &str) -> Option<i32> {
        let options = self.switch_options(network).ok()?;
        let pid = lock_holder(&options.files().pid)?;
        options.same_network(&proc_cmdline(pid)).then_some(pid)
    }

    /// The switched socket networks.
    pub fn switched_networks(&self) -> impl Iterator<Item = &str> {
        self.compose
            .socket_networks()
            .filter(|net| self.wiring(net) == Wiring::Switched)
    }

    /// Start the switch of every switched network one of `vms` is on, unless
    /// it runs with the ports the configuration gives it; one with other
    /// ports is replaced.
    ///
    /// # Errors
    /// A switch cannot be started, or does not take its pidfile lock.
    pub fn ensure_switches(
        &self,
        vms: &[String],
        run_as: &RunAs,
        owner: Option<(u32, u32)>,
        verb: &str,
        status: &mut impl Write,
    ) -> Result<()> {
        let networks: Vec<&str> = self
            .switched_networks()
            .filter(|net| {
                self.compose
                    .members(net)
                    .iter()
                    .any(|(vm, _)| vms.iter().any(|name| name == vm))
            })
            .collect();
        for network in networks {
            let options = self.switch_options(network)?;
            ensure_dir(&options.dir, owner)?;
            if options.egress.is_some() {
                // There before the switch confines itself to it.
                ensure_dir(&self.ports_dir(network)?, owner)?;
            }
            // Held until this launch has started the switch, or found one running.
            let _starting = StartLock::take(&options.files().start_lock)?;
            if let Some(pid) = self.switch_pid(network) {
                if options.is(&proc_cmdline(pid)) {
                    continue;
                }
                // Why it is not the switch wanted: its gateway is of the
                // other kind (PONTOON_GATEWAY differs from when it was
                // started), or its ports are other VMs'.
                let running = proc_cmdline(pid);
                let why = if running.iter().any(|arg| arg == "--passt") == options.passt {
                    "VMs changed".to_owned()
                } else {
                    format!(
                        "gateway is {} and {} now asks for {}, which ends its VMs' open connections",
                        gateway_kind(!options.passt),
                        crate::switch::ENV_GATEWAY,
                        gateway_kind(options.passt)
                    )
                };
                writeln!(
                    status,
                    "{verb}: network {network}'s {why}; replacing its switch (pid={pid})"
                )?;
                kill_parallel(&[pid]);
            }
            let log = self.switch_log(network)?;
            let pid = start(&options, &log, run_as, owner)
                .with_context(|| format!("starting the switch of network {network}"))?;
            writeln!(status, "  [{network}] switch started (pid={pid})")?;
        }
        Ok(())
    }

    /// Stop the switches of `networks`.
    ///
    /// # Errors
    /// `status` cannot be written.
    pub fn stop_switches<'a>(
        &self,
        networks: impl IntoIterator<Item = &'a str>,
        verb: &str,
        status: &mut impl Write,
    ) -> Result<()> {
        let running: Vec<(&str, i32)> = networks
            .into_iter()
            .filter_map(|net| Some((net, self.switch_pid(net)?)))
            .collect();
        if running.is_empty() {
            return Ok(());
        }
        let names: Vec<&str> = running.iter().map(|(net, _)| *net).collect();
        writeln!(
            status,
            "{verb}: stopping the switches of {}",
            names.join(", ")
        )?;
        let pids: Vec<i32> = running.iter().map(|(_, pid)| *pid).collect();
        kill_parallel(&pids);
        Ok(())
    }

    /// Stop every switch, of any network the configuration still names.
    ///
    /// # Errors
    /// `status` cannot be written.
    pub fn stop_all_switches(&self, verb: &str, status: &mut impl Write) -> Result<()> {
        let networks: Vec<&str> = self.compose.networks.str_keys().collect();
        self.stop_switches(networks, verb, status)
    }

    /// Stop the switches of networks none of whose VMs runs.
    ///
    /// # Errors
    /// No runtime directory, or `status` cannot be written.
    pub fn stop_idle_switches(&self, verb: &str, status: &mut impl Write) -> Result<()> {
        let mut idle = Vec::new();
        for network in self.compose.networks.str_keys() {
            let mut running = false;
            for (vm, _) in self.compose.members(network) {
                running |= matches!(self.vm_state(vm)?, VmState::Running(_));
            }
            if !running {
                idle.push(network);
            }
        }
        self.stop_switches(idle, verb, status)
    }
}

/// What a switch's gateway is called, by whether it is passt.
fn gateway_kind(passt: bool) -> &'static str {
    if passt { "passt" } else { "built in" }
}

/// Start the switch `options` describes, detached, its output in `log`
/// (the previous run's kept as `<log>.1`), and return its pid once it holds
/// its pidfile lock: once its gateway, if it has one, runs.
fn start(
    options: &Options,
    log_path: &Path,
    run_as: &RunAs,
    owner: Option<(u32, u32)>,
) -> Result<i32> {
    if let Some(dir) = log_path.parent() {
        ensure_dir(dir, owner)?;
    }
    rotate(log_path)?;
    let log = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(log_path)
        .with_context(|| format!("cannot create {}", log_path.display()))?;
    give_to_owner(log_path, owner)?;
    let mut argv = vec![SELF_EXE.to_owned()];
    argv.extend(options.args());
    let mut child = spawn(&argv, &log, Vec::new(), run_as)?;
    await_pidfile(&mut child, &options.files().pid, log_path, "the switch")
}

/// An exclusive `flock` on a switch's start lock, released when dropped.
struct StartLock {
    _file: std::fs::File,
}

impl StartLock {
    fn take(path: &Path) -> Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .with_context(|| format!("cannot open {}", path.display()))?;
        // SAFETY: flock on a descriptor this function owns; a concurrent launch holds it only while it starts the switch.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
            bail!(
                "cannot lock {}: {}",
                path.display(),
                std::io::Error::last_os_error()
            );
        }
        Ok(Self { _file: file })
    }
}

/// The parent of process `pid`, from /proc.
fn parent_pid(pid: i32) -> Option<i32> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after = &stat[stat.rfind(')')? + 2..];
    after.split_whitespace().nth(1)?.parse().ok()
}

/// The `-netdev` with id `net{iface}` in a QEMU argv.
#[must_use]
pub fn netdev(argv: &[String], iface: usize) -> Option<&str> {
    let id = format!("id=net{iface}");
    argv.windows(2)
        .filter(|pair| pair[0] == "-netdev")
        .map(|pair| pair[1].as_str())
        .find(|netdev| netdev.split(',').any(|opt| opt == id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_netdev_is_found_by_its_id() {
        let argv: Vec<String> = [
            "qemu",
            "-netdev",
            "tap,id=net0,ifname=t1",
            "-netdev",
            "dgram,id=net1,local.type=unix",
            "-device",
            "virtio-net-device,netdev=net1",
        ]
        .iter()
        .map(|word| (*word).to_owned())
        .collect();
        assert_eq!(netdev(&argv, 0), Some("tap,id=net0,ifname=t1"));
        assert_eq!(netdev(&argv, 1), Some("dgram,id=net1,local.type=unix"));
        assert_eq!(netdev(&argv, 2), None);
    }
}
