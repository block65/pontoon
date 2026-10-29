//! What each VM's QEMU is started with.

use anyhow::{Context as _, Result, anyhow};

use crate::compose::attachments;
use crate::initrd::initrd_path;
use crate::kernel::kernel_path;
use crate::project::Project;
use crate::runtime::CONSOLE_LOG;
use crate::validate::parse_memory;
use crate::vmstate::{QEMU, qemu_name};
use crate::yaml::Node;

/// The name the guest agent finds its virtio-serial port by in /sys/class/virtio-ports.
pub const AGENT_PORT_NAME: &str = "pontoon.agent";

/// QEMU's argv for `vm`. `link_fd` gives, for each link network the VM is on,
/// the descriptor number of its end of the network's socketpair.
///
/// # Errors
/// An unknown VM, a memory size that does not parse, a link network with no
/// descriptor, or no runtime or state directory.
pub fn argv(
    project: &Project,
    vm: &str,
    link_fd: &dyn Fn(&str) -> Option<String>,
) -> Result<Vec<String>> {
    let svc = project
        .compose
        .services
        .get(vm)
        .and_then(Node::as_map)
        .ok_or_else(|| anyhow!("unknown VM {}", crate::yaml::repr_str(vm)))?;
    let memory = svc
        .get("memory")
        .map_or_else(|| "256m".to_owned(), Node::to_text);
    let memory_mb =
        parse_memory(&memory).with_context(|| format!("{vm}: memory {memory} does not parse"))?;
    let cpus = svc
        .get("cpus")
        .map_or_else(|| "1".to_owned(), Node::to_text);
    let dir = project.vm_dir(vm)?;
    let state = project.vm_state_dir(vm)?;
    let path = |name: &str| dir.join(name).display().to_string();

    let netdevs = netdev_args(project, vm, svc, &state, link_fd)?;

    let mut argv: Vec<String> = [
        QEMU.to_owned(),
        "-name".to_owned(),
        format!("guest={}", qemu_name(&project.name, vm)),
        "-pidfile".to_owned(),
        path("pid"),
        "-M".to_owned(),
        "microvm,acpi=off,pit=off,pic=off,rtc=off".to_owned(),
        "-enable-kvm".to_owned(),
        "-cpu".to_owned(),
        "host".to_owned(),
        "-m".to_owned(),
        memory_mb.to_string(),
        "-smp".to_owned(),
        cpus,
        "-kernel".to_owned(),
        kernel_path(&project.compose).display().to_string(),
        "-initrd".to_owned(),
        initrd_path(&project.compose, vm).display().to_string(),
        "-nographic".to_owned(),
        "-no-reboot".to_owned(),
        // The QEMU monitor, so a hung VM can still be asked `info status`.
        "-monitor".to_owned(),
        format!("unix:{},server=on,wait=off", path("monitor.sock")),
        // Serial console (ttyS0) to a socket, and everything it prints to the console log.
        "-chardev".to_owned(),
        format!(
            "socket,id=char0,path={},server=on,wait=off,logfile={}",
            path("console.sock"),
            state.join(CONSOLE_LOG).display()
        ),
        "-serial".to_owned(),
        "chardev:char0".to_owned(),
        "-device".to_owned(),
        "virtio-serial-device".to_owned(),
        // The guest exec agent's port.
        "-chardev".to_owned(),
        format!(
            "socket,id=char2,path={},server=on,wait=off",
            path("agent.sock")
        ),
        "-device".to_owned(),
        format!("virtserialport,chardev=char2,name={AGENT_PORT_NAME}"),
        // The 9p share `pontoon cp` and the guest environment travel through.
        "-fsdev".to_owned(),
        format!("local,id=fs0,path={},security_model=none", path("share")),
        "-device".to_owned(),
        "virtio-9p-device,fsdev=fs0,mount_tag=hostshare".to_owned(),
    ]
    .into();
    argv.extend(netdevs);
    if svc.get("vsock").is_some_and(Node::truthy) {
        let cid = project.cid(vm).unwrap_or_default();
        argv.extend([
            "-device".to_owned(),
            format!("vhost-vsock-device,guest-cid={cid}"),
        ]);
    }
    argv.extend([
        "-append".to_owned(),
        kernel_cmdline(project, vm).unwrap_or_default(),
    ]);
    Ok(argv)
}

/// The `-netdev`, `-device` and capture `-object` arguments for each of a VM's interfaces, in attachment order.
fn netdev_args(
    project: &Project,
    vm: &str,
    svc: &crate::yaml::Map,
    state: &std::path::Path,
    link_fd: &dyn Fn(&str) -> Option<String>,
) -> Result<Vec<String>> {
    let mut netdevs: Vec<String> = Vec::new();
    for (iface, (net, attachment)) in attachments(svc).enumerate() {
        let id = format!("net{iface}");
        let netdev = if project.compose.link(net).is_some() {
            let fd =
                link_fd(net).with_context(|| format!("{vm}: no socket for link network {net}"))?;
            format!("stream,id={id},server=off,addr.type=fd,addr.str={fd}")
        } else {
            let tap = project.tap(vm, iface).unwrap_or_default();
            format!("tap,id={id},ifname={tap},script=no,downscript=no")
        };
        let mac = project.mac(vm, iface).unwrap_or_default();
        netdevs.extend([
            "-netdev".to_owned(),
            netdev,
            "-device".to_owned(),
            format!("virtio-net-device,netdev={id},mac={mac}"),
        ]);
        // QEMU writes every frame this NIC sends or receives, as the user it runs as.
        if let Some(capture) = attachment
            .as_map()
            .and_then(|cfg| cfg.get("capture"))
            .and_then(Node::as_map)
        {
            let file = state.join(format!("{net}.pcap"));
            let mut dump = format!(
                "filter-dump,id=capture{iface},netdev={id},file={}",
                file.display()
            );
            if let Some(snaplen) = capture.get("snaplen").filter(|snaplen| snaplen.truthy()) {
                dump = format!("{dump},maxlen={}", snaplen.to_text());
            }
            netdevs.extend(["-object".to_owned(), dump]);
        }
    }
    Ok(netdevs)
}

/// The guest kernel command line: console, hostname, addresses, gateway, then `kernel_args` in order.
///
/// Each interface is `ethN` in attachment order and takes its network's
/// prefix length (24 when the network gives no subnet).
#[must_use]
pub fn kernel_cmdline(project: &Project, vm: &str) -> Option<String> {
    let svc = project.compose.services.get(vm)?.as_map()?;
    let mut addresses = Vec::new();
    let mut gateway = None;
    for (iface, (net, attachment)) in attachments(svc).enumerate() {
        let attachment = attachment.as_map();
        let field = |key: &str| attachment.and_then(|cfg| cfg.get(key));
        let subnet = project
            .compose
            .networks
            .get(net)
            .and_then(Node::as_map)
            .and_then(|cfg| cfg.get("subnet"));
        let subnet = subnet.map(Node::to_text).unwrap_or_default();
        let prefix = subnet.split('/').nth(1).unwrap_or("24");
        if let Some(addr) = field("ipv4_address").filter(|addr| addr.truthy()) {
            addresses.push(format!("eth{iface}:{}/{prefix}", addr.to_text()));
        }
        if let Some(gw) = field("gateway") {
            gateway = Some(gw);
        }
    }
    let mut parts = vec![
        "console=ttyS0".to_owned(),
        "net.ifnames=0".to_owned(),
        "rdinit=/init".to_owned(),
        format!("net.hostname={vm}"),
    ];
    if !addresses.is_empty() {
        parts.push(format!("net.ip={}", addresses.join(",")));
    }
    if let Some(gateway) = gateway.filter(|gw| gw.truthy()) {
        parts.push(format!("net.gw={}", gateway.to_text()));
    }
    if let Some(args) = svc.get("kernel_args").and_then(Node::as_map) {
        parts.extend(
            args.iter()
                .map(|(key, value)| format!("{}={}", key.to_text(), value.to_text())),
        );
    }
    Some(parts.join(" "))
}
