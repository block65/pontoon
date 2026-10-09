//! Project scoping: the project's name, where its files live, and its vsock CIDs.
//!
//! As docker compose does, every host resource a project creates is namespaced
//! by its project name, so projects run side by side and `down` in one never
//! touches another.

use std::path::{Path, PathBuf};

use anyhow::{Result, bail};

use crate::compose::{Compose, attachments};
use crate::environ::Environ;
use crate::network;
use crate::paths::{LINKS_DIR_NAME, resolve, runtime_root, state_root, valid_name};
use crate::yaml::{Kind, Node, Scalar, py_repr_str};

/// The variable naming the project when `-p` does not.
pub const ENV_PROJECT_NAME: &str = "PONTOON_PROJECT_NAME";
/// The variable setting the project's first vsock CID.
pub const ENV_CID_BASE: &str = "PONTOON_CID_BASE";
/// CIDs 0 (hypervisor), 1 (local) and 2 (host) are reserved; guests start at 3.
pub const VSOCK_CID_BASE: i64 = 3;
/// `AF_UNIX` `sun_path` is 108 bytes including the terminating NUL.
pub const UNIX_PATH_MAX: usize = 107;

/// A loaded topology scoped to its project.
#[derive(Debug, Clone)]
pub struct Project {
    /// The project's name.
    pub name: String,
    /// The topology.
    pub compose: Compose,
    /// The first vsock CID; each service's is this plus its position.
    pub cid_base: i64,
    /// The project's runtime directory: sockets, pidfiles, shares.
    pub run_dir: Result<PathBuf, String>,
    /// The project's state directory: logs and captures.
    pub state_dir: Result<PathBuf, String>,
}

/// Directory name → project name, as compose derives one: lowercase, only `[a-z0-9_-]`, no leading `-` or `_`.
#[must_use]
pub fn normalize_name(raw: &str) -> String {
    let kept: String = raw
        .to_lowercase()
        .chars()
        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '_' || *c == '-')
        .collect();
    kept.trim_start_matches(['_', '-']).to_owned()
}

/// The project name by compose's precedence: `-p`, then the environment, then `name:`, then the directory name.
///
/// # Errors
/// The chosen name is invalid, or none is given and the directory gives none.
pub fn resolve_project_name(
    cli: Option<&str>,
    env: Option<&str>,
    yml: Option<&Node>,
    compose_path: &Path,
) -> Result<String> {
    let invalid = |shown: String, source: &str| {
        anyhow::anyhow!(
            "invalid project name {shown} from {source}: must be lowercase letters, digits, '-' or '_', starting with a letter or digit"
        )
    };
    for (source, value) in [("-p/--project-name", cli), (ENV_PROJECT_NAME, env)] {
        match value {
            None | Some("") => {}
            Some(name) if valid_name(name) => return Ok(name.to_owned()),
            Some(name) => return Err(invalid(py_repr_str(name), source)),
        }
    }
    match yml {
        None => {}
        Some(node) if node.is_null() || node.as_str() == Some("") => {}
        Some(node) => match node.as_str() {
            Some(name) if valid_name(name) => return Ok(name.to_owned()),
            _ => return Err(invalid(node.py_repr(), "name:")),
        },
    }
    let resolved = resolve(compose_path);
    let directory = resolved
        .parent()
        .and_then(Path::file_name)
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let name = normalize_name(&directory);
    if name.is_empty() {
        bail!(
            "cannot derive a project name from directory {} — pass -p",
            py_repr_str(&directory)
        );
    }
    Ok(name)
}

/// The project's first vsock CID: `PONTOON_CID_BASE`, then `vsock.cid_base`, then 3.
///
/// # Errors
/// The value is not an integer of at least 3.
pub fn resolve_cid_base(env: Option<&str>, vsock: &Node) -> Result<i64> {
    let configured = vsock.as_map().and_then(|vsock| vsock.get("cid_base"));
    let (base, shown) = match (env.filter(|value| !value.is_empty()), configured) {
        (Some(value), _) => (parse_int(value), py_repr_str(value)),
        (None, Some(node)) => (node_int(node), node.py_repr()),
        (None, None) => (Some(VSOCK_CID_BASE), String::new()),
    };
    match base {
        Some(base) if base >= VSOCK_CID_BASE => Ok(base),
        _ => bail!("vsock CID base {shown} must be an integer >= {VSOCK_CID_BASE}"),
    }
}

/// An integer as Python's `int()` reads a string: surrounding whitespace, a sign, `_` between digits.
fn parse_int(text: &str) -> Option<i64> {
    let text = text.trim();
    let digits = text.strip_prefix(['-', '+']).unwrap_or(text);
    let well_formed = !digits.is_empty()
        && !digits.starts_with('_')
        && !digits.ends_with('_')
        && !digits.contains("__")
        && digits.bytes().all(|b| b.is_ascii_digit() || b == b'_');
    if !well_formed {
        return None;
    }
    text.replace('_', "").parse().ok()
}

fn node_int(node: &Node) -> Option<i64> {
    match node {
        Node::Scalar(Scalar {
            kind: Kind::Int(value),
            ..
        }) => Some(*value),
        // REASON: int() truncates a float toward zero.
        #[allow(clippy::cast_possible_truncation)]
        Node::Scalar(Scalar {
            kind: Kind::Float(value),
            ..
        }) if value.is_finite() => Some(value.trunc() as i64),
        Node::Scalar(Scalar {
            kind: Kind::Bool(value),
            ..
        }) => Some(i64::from(*value)),
        Node::Scalar(Scalar {
            kind: Kind::Str,
            text,
        }) => parse_int(text),
        _ => None,
    }
}

impl Project {
    /// Scope a topology to its project.
    ///
    /// When no runtime or state directory can be found, commands that need
    /// none (config, build) still run; the rest fail on first use with the reason.
    ///
    /// # Errors
    /// An invalid project name or CID base, or names, MACs or socket paths that clash or run too long.
    pub fn new(compose: Compose, cli_name: Option<&str>, env: &Environ) -> Result<Self> {
        let name = resolve_project_name(
            cli_name,
            env.get(ENV_PROJECT_NAME),
            compose.name_key.as_ref(),
            &compose.path,
        )?;
        let cid_base = resolve_cid_base(env.get(ENV_CID_BASE), &compose.vsock)?;
        let run_dir = runtime_root(env)
            .map(|root| root.join(&name))
            .map_err(|error| error.to_string());
        let state_dir = state_root(env)
            .map(|root| root.join(&name))
            .map_err(|error| error.to_string());
        let project = Self {
            name,
            compose,
            cid_base,
            run_dir,
            state_dir,
        };
        project.check_names()?;
        Ok(project)
    }

    /// A service's vsock CID: the base plus its position, whether or not the services before it use vsock.
    #[must_use]
    pub fn cid(&self, vm: &str) -> Option<i64> {
        self.compose
            .service_index(vm)
            .and_then(|index| i64::try_from(index).ok())
            .map(|index| self.cid_base + index)
    }

    /// The MAC of a VM's `iface`th interface.
    #[must_use]
    pub fn mac(&self, vm: &str, iface: usize) -> Option<String> {
        Some(network::mac(self.compose.service_index(vm)?, iface))
    }

    /// The TAP of a VM's `iface`th interface.
    #[must_use]
    pub fn tap(&self, vm: &str, iface: usize) -> Option<String> {
        Some(network::tap(
            &self.name,
            self.compose.service_index(vm)?,
            vm,
            iface,
        ))
    }

    /// The host bridge of a network.
    #[must_use]
    pub fn bridge(&self, network: &str) -> String {
        network::bridge(&self.name, network)
    }

    /// The alias marking a host interface as this project's.
    #[must_use]
    pub fn alias(&self) -> String {
        network::alias(&self.name, &self.compose.path)
    }

    /// Interface names and MACs must be unique within a project; socket paths must fit `sun_path`.
    fn check_names(&self) -> Result<()> {
        let mut seen: Vec<(String, String)> = Vec::new();
        let mut problems = Vec::new();
        let mut claim = |name: String, label: String, what: &str, problems: &mut Vec<String>| {
            if let Some((_, owner)) = seen.iter().find(|(taken, _)| *taken == name) {
                problems.push(format!("{what} {name} is shared by {owner} and {label}"));
            }
            seen.push((name, label));
        };
        let run_dir = self.run_dir.as_ref().ok();
        for (index, (vm, svc)) in self.compose.services().enumerate() {
            for (iface, (net, _)) in attachments(svc).enumerate() {
                let label = format!("{vm} interface {iface}");
                claim(
                    network::mac(index, iface),
                    label.clone(),
                    "MAC",
                    &mut problems,
                );
                if self.compose.link(net).is_none() {
                    claim(
                        network::tap(&self.name, index, vm, iface),
                        label,
                        "TAP name",
                        &mut problems,
                    );
                }
            }
            if let Some(run_dir) = run_dir {
                for socket in ["console.sock", "agent.sock"] {
                    let path = run_dir.join(vm).join(socket);
                    if path.as_os_str().len() > UNIX_PATH_MAX {
                        problems.push(format!(
                            "socket path {} exceeds {UNIX_PATH_MAX} bytes — use a shorter project or VM name",
                            path.display()
                        ));
                    }
                }
            }
        }
        if let Some(run_dir) = run_dir {
            for link in &self.compose.links {
                let path = run_dir
                    .join(LINKS_DIR_NAME)
                    .join(format!("{}.sock", link.network));
                if path.as_os_str().len() > UNIX_PATH_MAX {
                    problems.push(format!(
                        "socket path {} exceeds {UNIX_PATH_MAX} bytes — use a shorter project or network name",
                        path.display()
                    ));
                }
            }
        }
        for net in self.compose.bridged_networks() {
            claim(
                self.bridge(net),
                format!("network {net}"),
                "bridge name",
                &mut problems,
            );
        }
        if problems.is_empty() {
            Ok(())
        } else {
            bail!("{}", problems.join("\n"))
        }
    }
}
