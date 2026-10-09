//! What each VM's QEMU is started with.

use crate::compose::attachments;
use crate::project::Project;
use crate::yaml::Node;

/// The guest kernel command line: console, addresses, gateway, then `kernel_args` in order.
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
        let subnet = subnet.map(Node::py_str).unwrap_or_default();
        let prefix = subnet.split('/').nth(1).unwrap_or("24");
        if let Some(addr) = field("ipv4_address").filter(|addr| addr.truthy()) {
            addresses.push(format!("eth{iface}:{}/{prefix}", addr.py_str()));
        }
        if let Some(gw) = field("gateway") {
            gateway = Some(gw);
        }
    }
    let mut parts = vec![
        "console=ttyS0".to_owned(),
        "net.ifnames=0".to_owned(),
        "rdinit=/init".to_owned(),
    ];
    if !addresses.is_empty() {
        parts.push(format!("net.ip={}", addresses.join(",")));
    }
    if let Some(gateway) = gateway.filter(|gw| gw.truthy()) {
        parts.push(format!("net.gw={}", gateway.py_str()));
    }
    if let Some(args) = svc.get("kernel_args").and_then(Node::as_map) {
        parts.extend(
            args.iter()
                .map(|(key, value)| format!("{}={}", key.py_str(), value.py_str())),
        );
    }
    Some(parts.join(" "))
}
