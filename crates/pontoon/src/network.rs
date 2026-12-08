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

/// Each service's id: a number from 0 to 65535 for its MACs and TAPs,
/// the first 16 bits of the SHA-1 of its name. It comes from the name, not
/// the service's place in `services`, so adding, removing or reordering
/// services leaves every other VM's MACs and TAPs, and so the VMs already
/// running, as they were. Two names on one id are settled in name order:
/// the first keeps it, the next takes the next free one.
#[must_use]
pub fn vm_ids<'a>(names: impl IntoIterator<Item = &'a str>) -> Vec<(&'a str, u16)> {
    let mut names: Vec<&str> = names.into_iter().collect();
    names.sort_unstable();
    names.dedup();
    let mut taken = std::collections::BTreeSet::new();
    names
        .into_iter()
        .map(|name| {
            let digest = Sha1::digest(name.as_bytes());
            let mut id = u16::from_be_bytes([digest[0], digest[1]]);
            while !taken.insert(id) {
                id = id.wrapping_add(1);
            }
            (name, id)
        })
        .collect()
}

/// `vm`'s id among `names`; see [`vm_ids`].
#[must_use]
pub fn vm_id<'a>(names: impl IntoIterator<Item = &'a str>, vm: &str) -> Option<u16> {
    vm_ids(names)
        .into_iter()
        .find(|(name, _)| *name == vm)
        .map(|(_, id)| id)
}

/// MAC for a VM interface: the VM's id, then the interface's place in its networks.
#[must_use]
pub fn mac(vm_id: u16, iface_index: usize) -> String {
    let [high, low] = vm_id.to_be_bytes();
    format!("52:54:00:{high:02x}:{low:02x}:{iface_index:02x}")
}

/// TAP device for a VM interface.
///
/// "t" + project hash (4) + VM name slug + "-" + VM id (hex) + "e" +
/// interface index, the slug cut to fit 15 characters. The part after the
/// slug is unique in the project.
#[must_use]
pub fn tap(project: &str, vm_id: u16, vm: &str, iface_index: usize) -> String {
    let suffix = format!("-{vm_id:x}e{iface_index}");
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

#[cfg(test)]
mod tests {
    use super::*;

    fn id(names: &[&str], vm: &str) -> u16 {
        vm_id(names.iter().copied(), vm).unwrap()
    }

    #[test]
    fn a_vm_keeps_its_id_when_services_are_added_removed_or_reordered() {
        let alone = id(&["runner-1"], "runner-1");
        for names in [
            &["cache", "runner-1", "runner-2"][..],
            &["runner-2", "runner-1"],
            &["runner-1", "zz"],
        ] {
            assert_eq!(id(names, "runner-1"), alone, "{names:?}");
        }
    }

    #[test]
    fn two_names_on_one_hash_get_two_ids_the_first_by_name_keeping_its_own() {
        let hash = |name: &str| {
            let digest = Sha1::digest(name.as_bytes());
            u16::from_be_bytes([digest[0], digest[1]])
        };
        let mut seen = std::collections::BTreeMap::new();
        let (first, second) = (0..)
            .map(|n| format!("vm{n}"))
            .find_map(|name| {
                seen.insert(hash(&name), name.clone()).map(|other| {
                    if other < name {
                        (other, name)
                    } else {
                        (name, other)
                    }
                })
            })
            .unwrap();
        for names in [[first.as_str(), &second], [&second, &first]] {
            assert_eq!(id(&names, &first), hash(&first));
            assert_ne!(id(&names, &second), id(&names, &first));
        }
    }

    #[test]
    fn a_tap_name_fits_ifnamsiz_with_the_widest_id() {
        let name = tap("project", u16::MAX, "a-very-long-service-name", 9);
        assert!(name.len() <= IFNAME_MAX, "{name}");
        assert!(name.ends_with("-ffffe9"), "{name}");
        assert_eq!(mac(0x1234, 2), "52:54:00:12:34:02");
    }
}
