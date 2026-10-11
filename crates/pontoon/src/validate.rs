//! Checks on a pontoon.yml's networks and services, each normalising what it accepts.

use anyhow::{Result, bail};

use crate::compose::{Link, attachments};
use crate::layers::started_services;
use crate::paths::{RESERVED_NAMES, valid_hostname, valid_name};
use crate::yaml::{Kind, Map, Node, Scalar, repr_str};

const BOOT_FROM_LAYERS: &str = "each VM boots the initrd `pontoon build` makes from its layers";

/// The keys pontoon reads at each level of a pontoon.yml; any other is refused.
const TOP_KEYS: [&str; 6] = ["name", "defaults", "networks", "services", "build", "vsock"];
const DEFAULTS_KEYS: [&str; 2] = ["kernel", "alpine"];
const BUILD_KEYS: [&str; 1] = ["env"];
const VSOCK_KEYS: [&str; 1] = ["cid_base"];
const NETWORK_KEYS: [&str; 4] = ["subnet", "internal", "link", "egress"];
const SERVICE_KEYS: [&str; 10] = [
    "layers",
    "memory",
    "cpus",
    "vsock",
    "kernel_args",
    "networks",
    "environment",
    "env_file",
    "healthcheck",
    "depends_on",
];
const ATTACHMENT_KEYS: [&str; 3] = ["ipv4_address", "gateway", "capture"];
const HEALTHCHECK_KEYS: [&str; 5] = ["test", "interval", "timeout", "retries", "start_period"];
const DEPENDENCY_KEYS: [&str; 1] = ["condition"];

/// Refuse a top-level key pontoon does not read. `x-` keys are compose's
/// extension fields, kept as somewhere to hold YAML anchors.
///
/// # Errors
/// `version`, or any other key not in the top-level set.
pub fn top_level_keys(root: &Map) -> Result<()> {
    if root.contains("version") {
        bail!("version is not supported: a pontoon.yml has no format version, so remove it");
    }
    if let Some(unknown) = root.keys().find(|key| {
        key.as_str()
            .is_none_or(|key| !TOP_KEYS.contains(&key) && !key.starts_with("x-"))
    }) {
        bail!(
            "unknown key {}; the top level takes {} and x- extension fields",
            unknown.repr(),
            TOP_KEYS.join(", ")
        );
    }
    Ok(())
}

fn known_keys(map: &Map, known: &[&str], place: &str, what: &str) -> Result<()> {
    if let Some(unknown) = map
        .keys()
        .find(|key| key.as_str().is_none_or(|key| !known.contains(&key)))
    {
        bail!(
            "{place}: unknown key {}; {what} takes {}",
            unknown.repr(),
            known.join(", ")
        );
    }
    Ok(())
}

/// Refuse a key pontoon does not read in any section, rather than ignore it.
/// Mappings whose keys are the user's own (`environment`, `kernel_args`,
/// `build.env`) are not checked; sections of the wrong shape are left to the
/// checks on their shape.
///
/// # Errors
/// The first unknown key, with where it is.
pub fn section_keys(
    defaults: &Map,
    networks: &Map,
    services: &Map,
    build: &Node,
    vsock: &Node,
) -> Result<()> {
    known_keys(defaults, &DEFAULTS_KEYS, "defaults", "defaults")?;
    if let Some(build) = build.as_map() {
        known_keys(build, &BUILD_KEYS, "build", "build")?;
    }
    if let Some(vsock) = vsock.as_map() {
        known_keys(vsock, &VSOCK_KEYS, "vsock", "vsock")?;
    }
    for (net, net_cfg) in networks.iter() {
        if let Some(net_cfg) = net_cfg.as_map() {
            let place = format!("networks.{}", net.to_text());
            known_keys(net_cfg, &NETWORK_KEYS, &place, "a network")?;
        }
    }
    for (vm, svc) in services_of(services) {
        known_keys(svc, &SERVICE_KEYS, vm, "a service")?;
        for (net, attachment) in attachments(svc) {
            if let Some(attachment) = attachment.as_map() {
                let place = format!("{vm}: networks.{net}");
                known_keys(attachment, &ATTACHMENT_KEYS, &place, "a network attachment")?;
            }
        }
        if let Some(hc) = svc.get("healthcheck").and_then(Node::as_map) {
            known_keys(
                hc,
                &HEALTHCHECK_KEYS,
                &format!("{vm}: healthcheck"),
                "a healthcheck",
            )?;
        }
        if let Some(deps) = svc.get("depends_on").and_then(Node::as_map) {
            for (dep, dep_cfg) in deps.iter() {
                if let Some(dep_cfg) = dep_cfg.as_map() {
                    let place = format!("{vm}: depends_on.{}", dep.to_text());
                    known_keys(dep_cfg, &DEPENDENCY_KEYS, &place, "a dependency")?;
                }
            }
        }
    }
    Ok(())
}

/// Refuse keys pontoon no longer reads, rather than ignore them.
///
/// # Errors
/// `defaults.initrd`, `defaults.mcp`, or a service's `kernel` or `initrd`.
pub fn reject_removed(defaults: &Map, services: &Map) -> Result<()> {
    if defaults.contains("initrd") {
        bail!("defaults.initrd is no longer supported: {BOOT_FROM_LAYERS}");
    }
    if defaults.contains("mcp") {
        bail!(
            "defaults.mcp is no longer supported: its only setting, hide_tools, went with the tools it hid"
        );
    }
    for (vm, svc) in services.iter() {
        let Some(svc) = svc.as_map() else { continue };
        if svc.contains("kernel") {
            bail!(
                "{}: kernel is no longer supported: every VM boots defaults.kernel",
                vm.to_text()
            );
        }
        if svc.contains("initrd") {
            bail!(
                "{}: initrd is no longer supported: {BOOT_FROM_LAYERS}",
                vm.to_text()
            );
        }
    }
    Ok(())
}

/// Every service a mapping (null is an empty one), its networks a mapping of
/// attachments, each a mapping or null; every top-level network a mapping or null.
///
/// # Errors
/// Any of these of another type.
pub fn shapes(networks: &mut Map, services: &mut Map) -> Result<()> {
    for (net, net_cfg) in networks.iter() {
        if !(net_cfg.is_null() || net_cfg.as_map().is_some()) {
            bail!(
                "networks.{} must be a mapping, got {}",
                net.to_text(),
                net_cfg.repr()
            );
        }
    }
    for (vm, svc) in services.iter_mut() {
        if svc.is_null() {
            *svc = Node::Map(Map::new());
        }
        let Some(svc) = svc.as_map_mut() else {
            bail!(
                "{}: a service must be a mapping, got {}",
                vm.to_text(),
                svc.repr()
            );
        };
        match svc.get("networks") {
            None => {}
            Some(nets) if nets.is_null() => {}
            Some(Node::Map(nets)) => {
                for (net, attachment) in nets.iter() {
                    if !(attachment.is_null() || attachment.as_map().is_some()) {
                        bail!(
                            "{}: networks.{} must be a mapping, got {}",
                            vm.to_text(),
                            net.to_text(),
                            attachment.repr()
                        );
                    }
                }
            }
            Some(other) => bail!(
                "{}: networks must be a mapping, got {}",
                vm.to_text(),
                other.repr()
            ),
        }
    }
    Ok(())
}

/// Every service names the layers its initrd is built from: a non-empty list of layer directory names.
///
/// # Errors
/// A service with no layers, or a layer that is not a plain directory name.
pub fn layers(services: &Map) -> Result<()> {
    for (vm, svc) in services_of(services) {
        let layers = match svc.get("layers") {
            None => bail!(
                "{vm}: no layers; a VM boots the initrd `pontoon build` makes from them, \
                 so list at least one, as `layers: [base]`"
            ),
            Some(Node::Seq(layers)) if !layers.is_empty() => layers,
            Some(other) => bail!(
                "{vm}: layers must be a non-empty list of layer names, got {}",
                other.repr()
            ),
        };
        for layer in layers {
            match layer.as_str() {
                Some(name)
                    if !name.is_empty() && !name.contains('/') && name != "." && name != ".." => {}
                _ => bail!("{vm}: layer {} is not a layer directory name", layer.repr()),
            }
        }
    }
    Ok(())
}

/// Refuse service names that are not a hostname, network names that are not a plain path component,
/// and names pontoon's own files take.
///
/// # Errors
/// Every bad name, one per line.
pub fn names(networks: &Map, services: &Map) -> Result<()> {
    let mut problems = Vec::new();
    let attached = services
        .iter()
        .filter_map(|(_, svc)| svc.as_map()?.get("networks")?.as_map());
    let mut network_names: Vec<&Node> = Vec::new();
    for net in std::iter::once(networks)
        .chain(attached)
        .flat_map(Map::keys)
    {
        if !network_names.iter().any(|known| known.same_key(net)) {
            network_names.push(net);
        }
    }
    for (vm, _) in services.iter() {
        if vm.as_str().is_some_and(|vm| RESERVED_NAMES.contains(&vm)) {
            problems.push(format!(
                "service name {} is reserved for pontoon's runtime files — rename the service",
                vm.repr()
            ));
        }
    }
    for vm in services.keys() {
        if !vm.as_str().is_some_and(valid_hostname) {
            problems.push(format!(
                "invalid service name {}: it is the VM's hostname, so 1-63 lowercase letters, digits or '-', \
                 starting and ending with a letter or digit",
                vm.repr()
            ));
        }
    }
    for net in network_names {
        if !net.as_str().is_some_and(valid_name) {
            problems.push(format!(
                "invalid network name {}: must be lowercase letters, digits, '-' or '_', starting with a letter or digit",
                net.repr()
            ));
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        bail!("{}", problems.join("\n"))
    }
}

/// Every network a service attaches to is declared at the top level, where its bridge comes from.
///
/// # Errors
/// The first attachment to an undeclared network.
pub fn declared_networks(networks: &Map, services: &Map) -> Result<()> {
    for (vm, svc) in services_of(services) {
        for (net, _) in attachments(svc) {
            if !networks.contains(net) {
                bail!("{vm}: networks.{net} is not declared under the top-level networks");
            }
        }
    }
    Ok(())
}

fn services_of(services: &Map) -> impl Iterator<Item = (&str, &Map)> {
    services
        .iter()
        .filter_map(|(vm, svc)| Some((vm.as_str()?, svc.as_map()?)))
}

/// Link networks: a direct socket between exactly two VMs, the first in services order listening.
///
/// # Errors
/// A link network with other than two VMs on it.
pub fn links(networks: &Map, services: &Map) -> Result<Vec<Link>> {
    let mut links = Vec::new();
    for (net, net_cfg) in networks.iter() {
        let Some(net) = net.as_str() else { continue };
        if !net_cfg
            .as_map()
            .and_then(|cfg| cfg.get("link"))
            .is_some_and(Node::truthy)
        {
            continue;
        }
        let users: Vec<&str> = services_of(services)
            .filter(|(_, svc)| attachments(svc).any(|(n, _)| n == net))
            .map(|(vm, _)| vm)
            .collect();
        if let [listener, connector] = users[..] {
            links.push(Link {
                network: net.to_owned(),
                listener: listener.to_owned(),
                connector: connector.to_owned(),
            });
        } else {
            let listed: Vec<String> = users.iter().map(|vm| repr_str(vm)).collect();
            bail!(
                "link network {} must connect exactly 2 services, got {}: [{}]",
                repr_str(net),
                users.len(),
                listed.join(", ")
            );
        }
    }
    Ok(links)
}

/// Refuse `masquerade`: forwarding and NAT are the router image's own configuration, not pontoon's.
///
/// # Errors
/// Any attachment setting it.
pub fn reject_masquerade(services: &Map) -> Result<()> {
    for (vm, svc) in services_of(services) {
        for (net, attachment) in attachments(svc) {
            if attachment
                .as_map()
                .is_some_and(|cfg| cfg.contains("masquerade"))
            {
                bail!(
                    "{vm}: networks.{net}.masquerade is not supported; pontoon does not configure forwarding or NAT \
                     in guests. Enable them in the router's own layer, e.g. a start script run through svc.pre that \
                     sets net.ipv4.ip_forward=1 and runs `iptables -t nat -A POSTROUTING -o ethN -j MASQUERADE`, or \
                     pass kernel_args to a project-supplied init.sh"
                );
            }
        }
    }
    Ok(())
}

/// Normalise each attachment's `capture` to `{snaplen: BYTES | null}`, or drop it when off.
///
/// # Errors
/// A capture that is not true, false or `{snaplen}`, or a snaplen that is not a positive integer.
pub fn captures(services: &mut Map) -> Result<()> {
    for (vm, svc) in services.iter_mut() {
        let vm = vm.to_text();
        let Some(nets) = svc
            .as_map_mut()
            .and_then(|svc| svc.get_mut("networks"))
            .and_then(Node::as_map_mut)
        else {
            continue;
        };
        for (net, attachment) in nets.iter_mut() {
            let Some(cfg) = attachment.as_map_mut() else {
                continue;
            };
            let Some(capture) = cfg.get("capture") else {
                continue;
            };
            let place = format!("{vm}: networks.{}.capture", net.to_text());
            if capture.is_null() || capture.as_bool() == Some(false) {
                cfg.remove("capture");
                continue;
            }
            let empty = Map::new();
            let spec = match capture {
                _ if capture.as_bool() == Some(true) => &empty,
                Node::Map(spec) if spec.keys().all(|key| key.as_str() == Some("snaplen")) => spec,
                _ => bail!("{place} must be true, false or {{snaplen: BYTES}}"),
            };
            let snaplen = match spec.get("snaplen") {
                None => Node::null(),
                Some(snaplen) if snaplen.is_null() => Node::null(),
                Some(Node::Scalar(Scalar {
                    kind: Kind::Int(bytes),
                    ..
                })) if *bytes >= 1 => Node::int(*bytes),
                Some(other) => bail!(
                    "{place}.snaplen must be a positive number of bytes, got {}",
                    other.repr()
                ),
            };
            let mut normalized = Map::new();
            normalized.set("snaplen", snaplen);
            cfg.set("capture", Node::Map(normalized));
        }
    }
    Ok(())
}

/// No two VMs take the same address on one network.
///
/// # Errors
/// The first address taken twice.
pub fn addresses(services: &Map) -> Result<()> {
    let mut seen: Vec<(&str, &Node, &str)> = Vec::new();
    for (vm, svc) in services_of(services) {
        for (net, attachment) in attachments(svc) {
            let Some(addr) = attachment
                .as_map()
                .and_then(|cfg| cfg.get("ipv4_address"))
                .filter(|addr| addr.truthy())
            else {
                continue;
            };
            if let Some((_, _, owner)) = seen.iter().find(|(n, a, _)| *n == net && a.same_key(addr))
            {
                bail!(
                    "{vm}: networks.{net}.ipv4_address {} is already {owner}'s",
                    addr.to_text()
                );
            }
            seen.push((net, addr, vm));
        }
    }
    Ok(())
}

/// `vsock`, when given, is a boolean.
///
/// # Errors
/// A service whose `vsock` is anything else.
pub fn vsock(services: &Map) -> Result<()> {
    for (vm, svc) in services_of(services) {
        if let Some(vsock) = svc.get("vsock").filter(|vsock| vsock.as_bool().is_none()) {
            bail!("{vm}: vsock must be true or false, got {}", vsock.repr());
        }
    }
    Ok(())
}

/// A network's `internal`, `link` and `egress`, when given, are booleans.
///
/// # Errors
/// A network whose `internal`, `link` or `egress` is anything else.
pub fn network_flags(networks: &Map) -> Result<()> {
    for (net, net_cfg) in networks.iter() {
        let Some(net_cfg) = net_cfg.as_map() else {
            continue;
        };
        for flag in ["internal", "link", "egress"] {
            if let Some(value) = net_cfg.get(flag).filter(|value| value.as_bool().is_none()) {
                bail!(
                    "networks.{}.{flag} must be true or false, got {}",
                    net.to_text(),
                    value.repr()
                );
            }
        }
    }
    Ok(())
}

/// An egress network is a host-addressed bridge: it has a subnet and is neither internal nor a link.
///
/// # Errors
/// An egress network that is internal, a link, or has no subnet.
pub fn egress(networks: &Map) -> Result<()> {
    for (net, net_cfg) in networks.iter() {
        let Some(net_cfg) = net_cfg.as_map() else {
            continue;
        };
        let flag = |key: &str| net_cfg.get(key).and_then(Node::as_bool) == Some(true);
        if !flag("egress") {
            continue;
        }
        let net = net.to_text();
        if flag("internal") {
            bail!(
                "networks.{net}: egress and internal contradict each other; internal keeps the host, \
                 and so the internet, off the network"
            );
        }
        if flag("link") {
            bail!(
                "networks.{net}: a link network cannot have egress; it is a socket between two VMs, \
                 with no host bridge to route through"
            );
        }
        if !net_cfg.get("subnet").is_some_and(Node::truthy) {
            bail!(
                "networks.{net}: egress needs a subnet; its VMs reach the internet through the host's \
                 .254 address on it, as their gateway"
            );
        }
    }
    Ok(())
}

/// Megabytes in a memory size: `256m`, `1g`, or a plain number of megabytes.
#[must_use]
pub fn parse_memory(size: &str) -> Option<u64> {
    let size = size.trim().to_ascii_lowercase();
    let (digits, scale) = match size.as_bytes().last() {
        Some(b'm') => (&size[..size.len() - 1], 1),
        Some(b'g') => (&size[..size.len() - 1], 1024),
        _ => (size.as_str(), 1),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u64>().ok()?.checked_mul(scale)
}

/// Fields pontoon reads as text keep the text written: `memory` and each `kernel_args` value.
///
/// # Errors
/// A memory size that does not parse, or a kernel argument that is not a scalar.
pub fn scalars(services: &mut Map) -> Result<()> {
    for (vm, svc) in services.iter_mut() {
        let vm = vm.to_text();
        let Some(svc) = svc.as_map_mut() else {
            continue;
        };
        if let Some(memory) = svc.get_mut("memory") {
            match memory.scalar_text() {
                Some(text) if parse_memory(text).is_some() => *memory = Node::string(text),
                _ => bail!(
                    "{vm}: memory {} is not a size like 256m or 1g",
                    memory.repr()
                ),
            }
        }
        match svc.get_mut("kernel_args") {
            None => {}
            Some(Node::Map(args)) => {
                for (key, value) in args.iter_mut() {
                    match value {
                        Node::Scalar(scalar) => {
                            let text = if scalar.kind == Kind::Null {
                                String::new()
                            } else {
                                scalar.text.clone()
                            };
                            *value = Node::string(text);
                        }
                        other => {
                            bail!(
                                "{vm}: kernel_args.{} must be a string, number or boolean, got {}",
                                key.to_text(),
                                other.repr()
                            );
                        }
                    }
                }
            }
            Some(args) if args.is_null() => {}
            Some(other) => bail!("{vm}: kernel_args must be a mapping, got {}", other.repr()),
        }
    }
    Ok(())
}

/// Every service `svc.pre` or `svc.start` names is one of the VM's layers, whose
/// `start:` the build puts at `/svc/<name>/start.sh` for the stdlib init to run.
///
/// # Errors
/// The first service named that is not in its VM's `layers`.
pub fn started_layers_listed(services: &Map) -> Result<()> {
    for (vm, svc) in services_of(services) {
        let Some(Node::Seq(layers)) = svc.get("layers") else {
            continue;
        };
        for (key, name) in started_services(svc) {
            if !layers
                .iter()
                .any(|layer| layer.as_str() == Some(name.as_str()))
            {
                bail!(
                    "{vm}: kernel_args.{key} names {}, which is not one of its layers; the stdlib init runs \
                     /svc/{name}/start.sh, built from that layer's start:, so add {name} to layers",
                    repr_str(&name)
                );
            }
        }
    }
    Ok(())
}
