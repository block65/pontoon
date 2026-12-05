//! A service's boot windows (pontoon.yml `boot:`): commands the guest init
//! runs at boot, each in its own window of the tmux session `main` that
//! `pontoon console` lands in, as the console user in its workdir.
//!
//! Each travels to the guest as a file in the share, `.pontoon-boot/NN`:
//! the window's name on its first line, its command after. The init moves
//! them out of the share before it starts the session.

use std::path::Path;

use anyhow::{Context as _, Result, bail};

use crate::paths::{ensure_dir, give_to_owner};
use crate::project::Project;
use crate::share::remove_entry;
use crate::yaml::{Map, Node};

/// The directory in the VM's share holding its boot windows for this boot.
pub const GUEST_BOOT: &str = ".pontoon-boot";
/// The longest window name.
const NAME_MAX: usize = 32;
const WINDOW_KEYS: [&str; 2] = ["name", "run"];

/// A window the session opens at boot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Window {
    /// The tmux window's name.
    pub name: String,
    /// The shell command it runs.
    pub run: String,
}

/// The windows `svc` opens at boot, in order. A plain string is a command
/// whose window is named for its program: `cargo leptos watch` → `cargo`.
#[must_use]
pub fn windows(svc: &Map) -> Vec<Window> {
    let Some(Node::Seq(entries)) = svc.get("boot") else {
        return Vec::new();
    };
    entries
        .iter()
        .filter_map(|entry| match entry {
            Node::Map(map) => Some(Window {
                name: map.get("name").and_then(Node::as_str)?.to_owned(),
                run: map.get("run").and_then(Node::as_str)?.to_owned(),
            }),
            other => {
                let run = other.as_str()?.to_owned();
                Some(Window {
                    name: default_name(&run),
                    run,
                })
            }
        })
        .collect()
}

/// A command's program, as a window name: its first word's last path
/// component, cut to the characters a name allows.
fn default_name(run: &str) -> String {
    let program = run.split_whitespace().next().unwrap_or_default();
    let base = program.rsplit('/').next().unwrap_or_default();
    let name: String = base
        .chars()
        .filter(|&c| name_char(c))
        .take(NAME_MAX)
        .collect();
    if name.is_empty() {
        "boot".to_owned()
    } else {
        name
    }
}

fn name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || "_.-".contains(c)
}

/// Check every service's `boot:`: a list of commands or `{name, run}`.
///
/// # Errors
/// A `boot:` that is not a list, an entry that is neither, an empty
/// command, or a name of other characters.
pub fn validate(services: &Map) -> Result<()> {
    for (vm, svc) in services.iter() {
        let (Some(vm), Some(svc)) = (vm.as_str(), svc.as_map()) else {
            continue;
        };
        let Some(boot) = svc.get("boot") else {
            continue;
        };
        let Node::Seq(entries) = boot else {
            bail!("{vm}: boot must be a list of commands, got {}", boot.repr());
        };
        for entry in entries {
            let run = match entry {
                Node::Map(map) => {
                    crate::validate::known_keys(
                        map,
                        &WINDOW_KEYS,
                        &format!("{vm}: boot"),
                        "a boot window",
                    )?;
                    let name = map.get("name").and_then(Node::as_str).unwrap_or_default();
                    if name.is_empty() || name.len() > NAME_MAX || !name.chars().all(name_char) {
                        bail!(
                            "{vm}: boot window name must be 1 to {NAME_MAX} letters, digits, _ . and -, got {}",
                            map.get("name")
                                .map_or_else(|| "nothing".to_owned(), Node::repr)
                        );
                    }
                    map.get("run").and_then(Node::as_str)
                }
                other => other.as_str(),
            };
            if run.is_none_or(|run| run.trim().is_empty()) {
                bail!(
                    "{vm}: each boot entry must be a command, or {{name, run}} with one, got {}",
                    entry.repr()
                );
            }
        }
    }
    Ok(())
}

/// Stage `vm`'s boot windows in its share for this boot, replacing any a
/// previous launch left; none clears them.
///
/// # Errors
/// The share cannot be written.
pub fn write_guest_boot(project: &Project, vm: &str, owner: Option<(u32, u32)>) -> Result<()> {
    let dir = project.vm_dir(vm)?.join("share").join(GUEST_BOOT);
    remove_entry(&dir).with_context(|| format!("cannot clear {}", dir.display()))?;
    let windows = project
        .compose
        .services
        .get(vm)
        .and_then(Node::as_map)
        .map_or_default(windows);
    if windows.is_empty() {
        return Ok(());
    }
    ensure_dir(&dir, owner)?;
    for (index, window) in windows.iter().enumerate() {
        let path = dir.join(format!("{:02}", index + 1));
        write_window(&path, window, owner)?;
    }
    Ok(())
}

fn write_window(path: &Path, window: &Window, owner: Option<(u32, u32)>) -> Result<()> {
    std::fs::write(path, format!("{}\n{}\n", window.name, window.run))
        .with_context(|| format!("cannot write {}", path.display()))?;
    give_to_owner(path, owner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_plain_command_is_named_for_its_program() {
        assert_eq!(default_name("claude"), "claude");
        assert_eq!(default_name("cargo leptos watch"), "cargo");
        assert_eq!(default_name("/usr/bin/env FOO=1 x"), "env");
        assert_eq!(default_name("  'odd'  "), "odd");
        assert_eq!(default_name("$(x)"), "x");
        assert_eq!(default_name("&&"), "boot");
    }
}
