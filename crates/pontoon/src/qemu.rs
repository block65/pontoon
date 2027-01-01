//! What each VM's QEMU is started with.

use anyhow::{Context as _, Result, anyhow, bail};

use crate::agent_proto::{TERM_PORT_PREFIX, TERM_PORTS};
use crate::compose::attachments;
use crate::hostnet::Cidr;
use crate::initrd::initrd_path;
use crate::kernel::kernel_path;
use crate::project::Project;
use crate::validate::{mount_tag, parse_memory};
use crate::vmstate::{QEMU, qemu_name};
use crate::yaml::{Map, Node};
use std::path::Path;

/// QEMU's `-sandbox` setting: every filter it offers turned on.
pub const SANDBOX: &str = "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny";

/// The name the guest agent finds its virtio-serial port by in /sys/class/virtio-ports.
pub const AGENT_PORT_NAME: &str = "pontoon.agent";

/// The `-add-fd` set QEMU finds the console log pipe in.
pub const CONSOLE_FDSET: u32 = 1;

/// QEMU's argv for `vm`. `console_fd` is the descriptor number of the write
/// end of the console log pipe ([`crate::consolelog`]); `link_fd` gives, for
/// each link network the VM is on, the descriptor number of its end of the
/// network's socketpair.
///
/// # Errors
/// An unknown VM, a memory size that does not parse, a link network with no
/// descriptor, a mount source that is not a directory, or no runtime or state directory.
pub fn argv(
    project: &Project,
    vm: &str,
    console_fd: &str,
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

    let netdevs = netdev_args(project, vm, svc, &dir, link_fd)?;

    let mut argv: Vec<String> = [
        QEMU.to_owned(),
        "-name".to_owned(),
        format!("guest={}", qemu_name(&project.name, vm)),
        "-pidfile".to_owned(),
        path("pid"),
        // Guest memory is never merged with other processes' pages, which
        // would let one VM time its way to another's memory, and stays out
        // of QEMU's core dumps, as the secrets delivered into it should.
        // ACPI tables describe the IOAPICs and a PCIe host bridge, so a
        // kernel needs no command-line devices or MP table. Every virtio
        // device is virtio-pci, with MSI-X: under ACPI a virtio-mmio device's
        // interrupt is a level-triggered IOAPIC line, and a line raised again
        // microseconds after the guest's ack lowered it sometimes never
        // reached the guest, so the frame behind it waited until another
        // arrived. About one TCP connection in 4,000 took a second (21 of
        // 100 runs of 1,000 stalled, with KVM's IOAPIC or QEMU's, PV EOI on
        // or off) and bulk receives stalled for seconds. MSI-X is
        // edge-triggered, a vector per queue: no run stalled, a guest
        // received at MTU 1500 at 4.6 Gbit/s, not 3.4 (with the agent's
        // NAPI deferral), and opened connections in 70 µs, not 150-250.
        // Boot takes about 60 ms more.
        "-M".to_owned(),
        "microvm,acpi=on,pcie=on,pit=off,pic=off,rtc=off,mem-merge=off,dump-guest-core=off"
            .to_owned(),
        "-enable-kvm".to_owned(),
        // The host's CPU without nested virtualisation: no guest needs to run
        // KVM of its own, and its absence keeps the host's nested-KVM code out of the guest's reach.
        "-cpu".to_owned(),
        "host,-vmx,-svm".to_owned(),
        // QEMU's seccomp filter, from start-up: no starting programs,
        // changing user, or changing scheduling priority or CPU affinity.
        "-sandbox".to_owned(),
        SANDBOX.to_owned(),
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
        // Serial console (ttyS0) to a socket, and everything it prints down
        // a pipe to the VM's console log process ([`crate::consolelog`]),
        // appending: QEMU would truncate a log it does not append to, which
        // fails on a pipe.
        "-add-fd".to_owned(),
        format!("fd={console_fd},set={CONSOLE_FDSET}"),
        "-chardev".to_owned(),
        format!(
            "socket,id=char0,path={},server=on,wait=off,logfile=/dev/fdset/{CONSOLE_FDSET},logappend=on",
            path("console.sock"),
        ),
        "-serial".to_owned(),
        "chardev:char0".to_owned(),
        "-device".to_owned(),
        "virtio-serial-pci".to_owned(),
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
        "virtio-9p-pci,fsdev=fs0,mount_tag=hostshare".to_owned(),
        // Pages the guest frees go back to the host, so a VM holds what it
        // uses rather than its high-water mark; deflate-on-oom lets the guest
        // reclaim them before its OOM killer runs.
        "-device".to_owned(),
        "virtio-balloon-pci,free-page-reporting=on,deflate-on-oom=on".to_owned(),
    ]
    .into();
    // The terminal ports, more ports of the same virtio-serial device: each
    // carries one `pontoon shell` at a time.
    for index in 0..TERM_PORTS {
        argv.extend([
            "-chardev".to_owned(),
            format!(
                "socket,id=term{index},path={},server=on,wait=off",
                path(&format!("term{index}.sock"))
            ),
            "-device".to_owned(),
            format!("virtserialport,chardev=term{index},name={TERM_PORT_PREFIX}{index}"),
        ]);
    }
    argv.extend(directories(vm, svc)?);
    argv.extend(disks(project, vm, svc, &state));
    argv.extend(netdevs);
    if svc.get("vsock").is_some_and(Node::truthy) {
        let cid = project.cid(vm).unwrap_or_default();
        argv.extend([
            "-device".to_owned(),
            format!("vhost-vsock-pci,guest-cid={cid}"),
        ]);
    }
    argv.extend([
        "-append".to_owned(),
        kernel_cmdline(project, vm)?.unwrap_or_default(),
    ]);
    Ok(argv)
}

/// Each captured attachment of a service, as validation normalised it: the
/// interface index, the network, and the snaplen ([`crate::capture::DEFAULT_SNAPLEN`] when none).
pub fn captures(svc: &Map) -> impl Iterator<Item = (usize, &str, u32)> {
    attachments(svc)
        .enumerate()
        .filter_map(|(iface, (net, attachment))| Some((iface, net, capture_snaplen(attachment)?)))
}

/// The snaplen of a captured attachment; `None` when it is not captured.
fn capture_snaplen(attachment: &Node) -> Option<u32> {
    let capture = attachment.as_map()?.get("capture")?.as_map()?;
    Some(
        capture
            .get("snaplen")
            .filter(|snaplen| snaplen.truthy())
            .and_then(|snaplen| snaplen.to_text().parse().ok())
            .unwrap_or(crate::capture::DEFAULT_SNAPLEN),
    )
}

/// The `-netdev`, `-device` and capture `-chardev` and `-object` arguments for
/// each of a VM's interfaces, in attachment order; `dir` is the VM's runtime directory.
fn netdev_args(
    project: &Project,
    vm: &str,
    svc: &Map,
    dir: &std::path::Path,
    link_fd: &dyn Fn(&str) -> Option<String>,
) -> Result<Vec<String>> {
    let mut netdevs: Vec<String> = Vec::new();
    for (iface, (net, attachment)) in attachments(svc).enumerate() {
        let id = format!("net{iface}");
        let netdev = if let Some(netdev) = netdev(project, vm, iface, net)? {
            netdev
        } else {
            let fd =
                link_fd(net).with_context(|| format!("{vm}: no socket for link network {net}"))?;
            format!("stream,id={id},server=off,addr.type=fd,addr.str={fd}")
        };
        let mac = project.mac(vm, iface).unwrap_or_default();
        // A network's mtu reaches the guest as the device's own
        // (VIRTIO_NET_F_MTU), which its driver gives the interface.
        let mtu = project
            .compose
            .network_mtu(net)
            .map_or_else(String::new, |mtu| format!(",host_mtu={mtu}"));
        netdevs.extend([
            "-netdev".to_owned(),
            netdev,
            "-device".to_owned(),
            format!("virtio-net-pci,netdev={id},mac={mac}{mtu}"),
        ]);
        // Every frame this NIC sends or receives is dumped down a pipe to the
        // VM's capture process ([`crate::capture`]), which restamps it with
        // the wall clock; filter-dump's own stamps are its virtual clock,
        // which stops whenever the host sleeps.
        if let Some(snaplen) = capture_snaplen(attachment) {
            netdevs.extend([
                "-object".to_owned(),
                format!(
                    "filter-dump,id=capture{iface},netdev={id},file={},maxlen={snaplen}",
                    dir.join(crate::capture::pipe_name(iface)).display()
                ),
            ]);
        }
    }
    // Each attachment's port on its shared project's segment, after the networks.
    for (iface, record) in crate::attach::interfaces(project, vm)? {
        let id = format!("net{iface}");
        netdevs.extend([
            "-netdev".to_owned(),
            format!(
                "dgram,id={id},local.type=unix,local.path={},remote.type=unix,remote.path={}",
                record.socket.display(),
                record.segment.display()
            ),
            "-device".to_owned(),
            format!("virtio-net-pci,netdev={id},mac={}", record.mac),
        ]);
    }
    Ok(netdevs)
}

/// The `-netdev` of `vm`'s `iface`th interface, on `net`: a TAP on a host
/// network, a datagram socket on a socket network; `None` on a link network,
/// whose descriptor is known only at launch.
///
/// # Errors
/// No runtime directory.
pub fn netdev(project: &Project, vm: &str, iface: usize, net: &str) -> Result<Option<String>> {
    let id = format!("net{iface}");
    Ok(if project.compose.link(net).is_some() {
        None
    } else if project.compose.network_flag(net, "host") {
        let tap = project.tap(vm, iface).unwrap_or_default();
        Some(format!("tap,id={id},ifname={tap},script=no,downscript=no"))
    } else {
        Some(format!(
            "dgram,id={id},local.type=unix,local.path={},remote.type=unix,remote.path={}",
            project.vm_socket(vm, iface)?.display(),
            project.peer_socket(vm, net)?.display()
        ))
    })
}

/// The VM's disks: a disk root's shared read-only image, its disk volumes,
/// and its scratch disk.
fn disks(project: &Project, vm: &str, svc: &Map, state: &Path) -> Vec<String> {
    let mut disks = Vec::new();
    for (index, mount) in mounts(svc).enumerate() {
        let Some(image) = mount.image else {
            continue;
        };
        // Kept data: guest flushes reach the host's disk (cache=writeback,
        // QEMU's default), so the journal's order holds through a host
        // crash; QEMU's lock on the image keeps a second QEMU off it. Blocks
        // the guest frees go back to the host file's holes.
        let id = format!("vol{index}");
        disks.extend([
            "-drive".to_owned(),
            format!(
                "file={},format=raw,if=none,id={id},cache=writeback,discard=unmap,detect-zeroes=unmap",
                image.replace(',', ",,")
            ),
            "-device".to_owned(),
            format!(
                "virtio-blk-pci,drive={id},serial={}",
                volume_serial(index)
            ),
        ]);
    }
    if crate::diskroot::of(svc) {
        // The service's image, shared read-only by its VMs: the host's page
        // cache holds one copy of what they read.
        let image = crate::diskroot::image_path(&project.compose, vm)
            .display()
            .to_string();
        disks.extend([
            "-drive".to_owned(),
            format!(
                "file={},format=raw,if=none,id=root,readonly=on",
                image.replace(',', ",,")
            ),
            "-device".to_owned(),
            format!(
                "virtio-blk-pci,drive=root,serial={}",
                crate::diskroot::SERIAL
            ),
        ]);
    }
    if crate::scratch::of(svc).is_some() {
        // Disposable data: no host flush (cache=unsafe), and blocks the guest
        // frees or zeroes go back to the host file's holes.
        let image = state.join(crate::scratch::IMAGE).display().to_string();
        disks.extend([
            "-drive".to_owned(),
            format!(
                "file={},format=raw,if=none,id=scratch,cache=unsafe,discard=unmap,detect-zeroes=unmap",
                image.replace(',', ",,")
            ),
            "-device".to_owned(),
            format!("virtio-blk-pci,drive=scratch,serial={}", crate::scratch::SERIAL),
        ]);
    }
    disks
}

/// The guest kernel command line: console, hostname, addresses, gateway,
/// mounts as `mount.9p=TAG:TARGET:ro|rw,...`, the writable volumes the stdlib
/// init seeds from the image while empty as `mount.seed=TAG,...`, then
/// `kernel_args` in order.
///
/// Each interface is `ethN` in attachment order and takes its network's
/// prefix length (24 when the network gives no subnet).
#[must_use]
/// The root filesystem's arguments. A tmpfs capped by
/// [`crate::doctor::root_cap_mb`], so a full root fails with ENOSPC and `df /`
/// reports it; the cap goes in `initramfs_options`, which kernels before 6.18
/// ignore, leaving tmpfs's default of half the RAM, which a small VM's image
/// overflows. Those, and a kernel whose version cannot be read, get ramfs,
/// which has no cap. Unlimited inodes: tmpfs's default, one per two pages of
/// RAM, is fewer than a Debian image's files on a small VM.
fn root_args(project: &Project, vm: &str, svc: &Map) -> Vec<String> {
    let compose = &project.compose;
    let tmpfs = compose.kernel_written.is_none()
        || crate::kernel::version(&kernel_path(compose)).is_some_and(|version| version >= (6, 18));
    if !tmpfs {
        return vec!["rootfstype=ramfs".to_owned()];
    }
    let mem_mb = svc
        .get("memory")
        .and_then(|memory| parse_memory(&memory.to_text()))
        .unwrap_or(256);
    let initrd = initrd_path(compose, vm);
    // REASON: sizes in MB are far below f64's exact integer range.
    #[allow(clippy::cast_precision_loss)]
    let rootfs_mb = crate::doctor::gzip_isize(&initrd)
        .filter(|bytes| *bytes > 0)
        .map(|bytes| bytes as f64 / f64::from(1 << 20));
    let cap = crate::doctor::root_cap_mb(mem_mb, rootfs_mb);
    vec![
        "rootfstype=tmpfs".to_owned(),
        format!("initramfs_options=size={cap}m,nr_inodes=0"),
    ]
}

/// The default route through `gateway` on `gateway_net`, and the resolver
/// a route through an egress network's own gateway brings.
fn gateway_args(project: &Project, gateway: &Node, gateway_net: Option<&str>) -> Vec<String> {
    let mut args = vec![format!("net.gw={}", gateway.to_text())];
    let through_switch = gateway_net.is_some_and(|net| {
        project.compose.routed(net) && !project.compose.network_flag(net, "host")
    });
    // The switch's gateway answers DNS at .254, carrying it to the host's
    // resolver; a host network's .254 is the host, which its egress rules
    // shut, and another gateway, a router VM, may serve no DNS. So
    // `net.dns` names a resolver only where pontoon provides one.
    let gateway_address = gateway_net
        .and_then(|net| project.compose.networks.get(net))
        .and_then(Node::as_map)
        .and_then(|cfg| cfg.get("subnet"))
        .and_then(|subnet| Cidr::parse(&subnet.to_text()))
        .map(crate::switch::gateway_address);
    if through_switch && gateway_address.is_some_and(|at| at.to_string() == gateway.to_text()) {
        args.push(format!("net.dns={}", gateway.to_text()));
    }
    args
}

/// The routes to what attached networks' `allow` opens, and its names'
/// addresses for the guest's `/etc/hosts`, as `net.route` and `net.hosts`.
/// What a network opens is reached through its gateway, which is no VM's
/// default route unless the attachment says so; a name resolves in the
/// guest to what the host resolved it to now.
fn allow_args(
    project: &Project,
    attached: &[(&str, Option<Cidr>)],
    gateway_net: Option<&str>,
) -> Result<Vec<String>> {
    let mut routes = Vec::new();
    let mut hosts = Vec::new();
    for (net, subnet) in attached {
        let resolved = project.compose.allowed(net)?;
        for (name, addresses) in &resolved.names {
            hosts.extend(
                addresses
                    .iter()
                    .map(|address| format!("{name}={}", address.address)),
            );
        }
        if let Some(subnet) = subnet.filter(|_| Some(*net) != gateway_net) {
            let via = crate::switch::gateway_address(subnet);
            routes.extend(
                resolved
                    .opened
                    .iter()
                    .map(|allow| format!("{}={via}", allow.dest)),
            );
        }
    }
    let mut args = Vec::new();
    if !routes.is_empty() {
        // The agent adds every net.route's routes, kernel_args' too.
        args.push(format!("net.route={}", routes.join(",")));
    }
    if !hosts.is_empty() {
        args.push(format!("net.hosts={}", hosts.join(",")));
    }
    Ok(args)
}

/// `vm`'s kernel command line, if it is a service.
///
/// # Errors
/// A name in an attached network's `allow` the host cannot resolve.
pub fn kernel_cmdline(project: &Project, vm: &str) -> Result<Option<String>> {
    let Some(svc) = project.compose.services.get(vm).and_then(Node::as_map) else {
        return Ok(None);
    };
    let mut addresses = Vec::new();
    let mut gateway = None;
    let mut gateway_net = None;
    let mut routed = Vec::new();
    for (iface, (net, attachment)) in attachments(svc).enumerate() {
        let attachment = attachment.as_map();
        let field = |key: &str| attachment.and_then(|cfg| cfg.get(key));
        let subnet = project
            .compose
            .networks
            .get(net)
            .and_then(Node::as_map)
            .and_then(|cfg| cfg.get("subnet"));
        let subnet = subnet.map_or_default(Node::to_text);
        let prefix = subnet.split('/').nth(1).unwrap_or("24");
        if let Some(addr) = field("ipv4_address").filter(|addr| addr.truthy()) {
            addresses.push(format!("eth{iface}:{}/{prefix}", addr.to_text()));
        }
        if let Some(gw) = field("gateway").filter(|gw| gw.truthy()) {
            gateway = Some(gw);
            gateway_net = Some(net);
        }
        routed.push((net, Cidr::parse(&subnet)));
    }
    let allow = allow_args(project, &routed, gateway_net)?;
    for (iface, record) in crate::attach::interfaces(project, vm).unwrap_or_default() {
        addresses.push(format!("eth{iface}:{}/{}", record.address, record.prefix));
    }
    let mut parts = vec![
        "console=ttyS0".to_owned(),
        "net.ifnames=0".to_owned(),
        "rdinit=/init".to_owned(),
        // Free page reporting's default order (a 4 MB block) holds back until
        // a guest has 128 MB above its low watermark, which a small VM never
        // has; at order 5 (128 KB) it reports once about 4 MB is free.
        "page_reporting.page_reporting_order=5".to_owned(),
        // A guest reboot (`reboot -f`, sysrq b, the init's boot failure)
        // resets by triple fault, which QEMU's -no-reboot turns into an exit.
        // The kernel's default falls through to the BIOS method, an indirect
        // call into real-mode code that faults on hosts enforcing IBT.
        "reboot=t".to_owned(),
        format!("net.hostname={vm}"),
    ];
    parts.splice(3..3, root_args(project, vm, svc));
    if !addresses.is_empty() {
        parts.push(format!("net.ip={}", addresses.join(",")));
    }
    if let Some(gateway) = gateway {
        parts.extend(gateway_args(project, gateway, gateway_net));
    }
    parts.extend(allow);
    parts.extend(mount_args(svc));
    if let Some((_, target)) = crate::scratch::of(svc) {
        // A disk root's boot initramfs mounts the disk under the overlay and
        // binds its data at the target; the init is not to mount it again.
        let arg = if crate::diskroot::of(svc) {
            crate::diskroot::SCRATCH_ARG
        } else {
            crate::scratch::ARG
        };
        parts.push(format!("{arg}={target}"));
    }
    let published: Vec<String> = crate::publish::ports(svc)
        .iter()
        .map(|port| port.target.to_string())
        .collect();
    if !published.is_empty() {
        // The guest agent relays these alone, whoever on the host connects.
        parts.push(format!(
            "{}={}",
            crate::agent_proto::PORTS_ARG,
            published.join(",")
        ));
    }
    if let Some(console) = svc.get("console").and_then(Node::as_map) {
        for (key, arg) in [("user", "console.user"), ("workdir", "console.dir")] {
            if let Some(value) = console.get(key).and_then(Node::as_str) {
                parts.push(format!("{arg}={value}"));
            }
        }
        if console.get("tmux").and_then(Node::as_bool) == Some(false) {
            parts.push("console.tmux=0".to_owned());
        }
    }
    if let Some(args) = svc.get("kernel_args").and_then(Node::as_map) {
        parts.extend(
            args.iter()
                .map(|(key, value)| format!("{}={}", key.key_text(), value.to_text())),
        );
    }
    Ok(Some(parts.join(" ")))
}

/// The directories of the shared volumes a service's init seeds while empty.
pub fn seeded_volumes(svc: &Map) -> impl Iterator<Item = &str> {
    mounts(svc)
        .filter(|mount| mount.volume && !mount.read_only && mount.image.is_none())
        .map(|mount| mount.source)
}

/// The kernel arguments naming a service's mounts: its 9p shares as
/// `mount.9p=TAG:TARGET:ro|rw,...`, the writable volumes the stdlib init
/// seeds from the image while empty as `mount.seed=TAG,...`, and its disk
/// volumes as `mount.disk=TAG:TARGET,...`.
fn mount_args(svc: &Map) -> Vec<String> {
    let mut parts = Vec::new();
    let mounted: Vec<String> = mounts(svc)
        .enumerate()
        .filter(|(_, mount)| mount.image.is_none())
        .map(|(index, mount)| {
            let mode = if mount.read_only { "ro" } else { "rw" };
            format!("{}:{}:{mode}", mount_tag(index), mount.target)
        })
        .collect();
    if !mounted.is_empty() {
        parts.push(format!("mount.9p={}", mounted.join(",")));
    }
    let seeded: Vec<String> = mounts(svc)
        .enumerate()
        .filter(|(_, mount)| mount.volume && !mount.read_only)
        .map(|(index, _)| mount_tag(index))
        .collect();
    if !seeded.is_empty() {
        parts.push(format!("mount.seed={}", seeded.join(",")));
    }
    // Disk volumes by their tags, which their serials carry.
    let on_disk: Vec<String> = mounts(svc)
        .enumerate()
        .filter(|(_, mount)| mount.image.is_some())
        .map(|(index, mount)| format!("{}:{}", mount_tag(index), mount.target))
        .collect();
    if !on_disk.is_empty() {
        parts.push(format!("mount.disk={}", on_disk.join(",")));
    }
    parts
}

/// The 9p devices of a service's `mounts`.
///
/// # Errors
/// A source that is not an existing directory.
fn directories(vm: &str, svc: &Map) -> Result<Vec<String>> {
    let mut argv = Vec::new();
    for (index, mount) in mounts(svc).enumerate() {
        if mount.image.is_some() {
            continue;
        }
        if !std::path::Path::new(mount.source).is_dir() {
            bail!(
                "{vm}: mount source {} is not an existing directory",
                mount.source
            );
        }
        let id = format!("mount{index}");
        argv.extend([
            "-fsdev".to_owned(),
            format!(
                "local,id={id},path={},security_model=none,readonly={}",
                mount.source,
                if mount.read_only { "on" } else { "off" }
            ),
            "-device".to_owned(),
            format!("virtio-9p-pci,fsdev={id},mount_tag={}", mount_tag(index)),
        ]);
    }
    Ok(argv)
}

/// One of a service's normalised `mounts`.
struct Mount<'a> {
    source: &'a str,
    /// A disk volume's image, which is a block device rather than a 9p share.
    image: Option<&'a str>,
    /// Whether the source is one of the project's volumes.
    volume: bool,
    target: &'a str,
    read_only: bool,
}

/// A service's mounts, in order; each one's position numbers its tag.
fn mounts(svc: &Map) -> impl Iterator<Item = Mount<'_>> {
    let items = match svc.get("mounts") {
        Some(Node::Seq(items)) => items.as_slice(),
        _ => &[],
    };
    items.iter().filter_map(Node::as_map).map(|mount| Mount {
        source: mount
            .get("source")
            .and_then(Node::as_str)
            .unwrap_or_default(),
        image: mount.get("image").and_then(Node::as_str),
        volume: mount.contains("volume"),
        target: mount
            .get("target")
            .and_then(Node::as_str)
            .unwrap_or_default(),
        read_only: mount
            .get("read_only")
            .and_then(Node::as_bool)
            .unwrap_or(false),
    })
}

/// The virtio serial of the disk volume a service mounts `index`th, by
/// which the guest finds it: `pontoon-` and its mount tag, well inside
/// virtio-blk's 20 bytes.
fn volume_serial(index: usize) -> String {
    format!("pontoon-{}", mount_tag(index))
}
