//! Host interface and iptables chain names, and guest MACs.
//!
//! Bridges and TAPs are scoped by project name, through a short hash of it, so
//! two projects never share one. MACs are not: each project has its own
//! bridges, so equal MACs in two projects never share an L2 segment.

use std::fmt::Write as _;
use std::path::Path;

use sha1::{Digest, Sha1};

/// Linux IFNAMSIZ is 16, so interface names are at most 15 characters.
pub const IFNAME_MAX: usize = 15;

/// Linux IFALIASZ is 256, so an interface alias is at most 255 bytes.
pub const IFALIAS_MAX: usize = 255;

/// The first word of the alias pontoon writes on every interface it creates.
pub const ALIAS_PREFIX: &str = "pontoon";

/// The first `len` hex digits of the SHA-1 of `value`.
fn short_hash(value: &str, len: usize) -> String {
    let mut hex =
        Sha1::digest(value.as_bytes())
            .iter()
            .fold(String::with_capacity(40), |mut out, byte| {
                let _ = write!(out, "{byte:02x}");
                out
            });
    hex.truncate(len);
    hex
}

/// MAC for a VM interface: the VM's position in services, then the interface's in its networks.
#[must_use]
pub fn mac(vm_index: usize, iface_index: usize) -> String {
    format!(
        "52:54:00:{:02x}:{:02x}:{iface_index:02x}",
        vm_index >> 8,
        vm_index & 0xff
    )
}

/// TAP device for a VM interface.
///
/// "t" + project hash (4) + VM name slug + "-" + VM position + "e" + interface
/// index, the slug cut to fit 15 characters. The part after the slug is unique
/// in the project.
#[must_use]
pub fn tap(project: &str, vm_index: usize, vm: &str, iface_index: usize) -> String {
    let suffix = format!("-{vm_index}e{iface_index}");
    let room = IFNAME_MAX.saturating_sub(5 + suffix.len());
    let slug: String = vm
        .chars()
        .filter(|c| c.is_alphanumeric())
        .take(room)
        .collect();
    format!("t{}{slug}{suffix}", short_hash(project, 4))
}

/// Host bridge for a network.
///
/// "pb" + project hash (4) + "-" + network, where a network name longer than 8
/// characters becomes its first 5 plus a 3-character hash.
#[must_use]
pub fn bridge(project: &str, network: &str) -> String {
    let net = if network.chars().count() <= 8 {
        network.to_owned()
    } else {
        let head: String = network.chars().take(5).collect();
        format!("{head}{}", short_hash(network, 3))
    };
    format!("pb{}-{net}", short_hash(project, 4))
}

/// One of a project's iptables chains: "PONTOON-" + `kind` + "-" + project hash (8).
///
/// The hash is longer than an interface name's: two projects sharing a chain
/// would rebuild and remove each other's rules, and no alias tells them apart.
#[must_use]
pub fn chain(project: &str, kind: &str) -> String {
    format!("PONTOON-{kind}-{}", short_hash(project, 8))
}

/// The alias written on every bridge and TAP of a project, naming its owner:
/// `pontoon <project> <compose path>`, cut to fit [`IFALIAS_MAX`].
#[must_use]
pub fn alias(project: &str, compose: &Path) -> String {
    let mut alias = format!("{ALIAS_PREFIX} {project} {}", compose.display());
    let mut end = alias.len().min(IFALIAS_MAX);
    while !alias.is_char_boundary(end) {
        end -= 1;
    }
    alias.truncate(end);
    alias
}
