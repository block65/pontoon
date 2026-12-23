//! Project scoping: the project's name, where its files live, and its vsock CIDs.
//!
//! As docker compose does, every host resource a project creates is namespaced
//! by its project name, so projects run side by side and `down` in one never
//! touches another.

use std::path::{Path, PathBuf};

use anyhow::{Result, bail};

use crate::compose::{Compose, attachments};
use crate::environ::Environ;
use crate::global::{Grants, Host, Mapping};
use crate::network;
use crate::paths::{resolve, runtime_root, state_root, valid_name};
use crate::yaml::{Kind, Node, Scalar, repr_str};

/// The variable naming the project when `-p` does not.
pub const ENV_PROJECT_NAME: &str = "PONTOON_PROJECT_NAME";
/// The variable setting the project's first vsock CID.
pub const ENV_CID_BASE: &str = "PONTOON_CID_BASE";
/// CIDs 0 (hypervisor), 1 (local) and 2 (host) are reserved; guests start at 3.
pub const VSOCK_CID_BASE: i64 = 3;
/// The largest CID a guest may have: the one above is the wildcard address.
pub const VSOCK_CID_MAX: i64 = 0xFFFF_FFFE;
/// The project's runtime file recording the CID base a launch picked.
pub const CID_BASE_FILE: &str = "cid_base";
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
    /// Whether neither `PONTOON_CID_BASE` nor `vsock.cid_base` sets the base,
    /// so a launch picks a free block and records it in [`CID_BASE_FILE`].
    pub cid_auto: bool,
    /// The project's runtime directory: sockets, pidfiles, shares.
    pub run_dir: Result<PathBuf, String>,
    /// The project's state directory: logs, captures and volumes.
    pub state_dir: Result<PathBuf, String>,
    /// What the host's selected profile grants; only launching and `config` need it.
    pub grants: Result<Grants, String>,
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
            Some(name) => return Err(invalid(repr_str(name), source)),
        }
    }
    match yml {
        None => {}
        Some(node) if node.is_null() || node.as_str() == Some("") => {}
        Some(node) => match node.as_str() {
            Some(name) if valid_name(name) => return Ok(name.to_owned()),
            _ => return Err(invalid(node.repr(), "name:")),
        },
    }
    let resolved = resolve(compose_path);
    let directory = resolved
        .parent()
        .and_then(Path::file_name)
        .map_or_default(|name| name.to_string_lossy().into_owned());
    let name = normalize_name(&directory);
    if name.is_empty() {
        bail!(
            "cannot derive a project name from directory {} — pass -p",
            repr_str(&directory)
        );
    }
    Ok(name)
}

/// The project's first vsock CID: `PONTOON_CID_BASE`, then `vsock.cid_base`, then 3.
///
/// # Errors
/// The value is not a whole number of at least 3.
pub fn resolve_cid_base(env: Option<&str>, vsock: &Node) -> Result<i64> {
    let configured = vsock.as_map().and_then(|vsock| vsock.get("cid_base"));
    let (base, shown) = match (env.filter(|value| !value.is_empty()), configured) {
        (Some(value), _) => (parse_int(value), repr_str(value)),
        (None, Some(node)) => (node_int(node), node.repr()),
        (None, None) => (Some(VSOCK_CID_BASE), String::new()),
    };
    match base {
        Some(base) if base >= VSOCK_CID_BASE => Ok(base),
        _ => bail!("vsock CID base {shown} must be an integer >= {VSOCK_CID_BASE}"),
    }
}

/// An integer written as a string: surrounding whitespace, a sign, `_` between digits.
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
        // REASON: a whole value within i64's range converts exactly.
        #[allow(clippy::cast_possible_truncation)]
        Node::Scalar(Scalar {
            kind: Kind::Float(value),
            ..
        }) if value.fract() == 0.0 && value.abs() < 9.0e15 => Some(*value as i64),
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
        let grants = Grants::resolve(env).map_err(|error| format!("{error:#}"));
        Self::scoped(name, compose, grants, env)
    }

    /// Scope the global project `mapping` instantiates to its instance: the
    /// instance names it, and the mapping's profile grants it.
    ///
    /// `-p` and `PONTOON_PROJECT_NAME` may repeat the instance's name, never
    /// give another, as `PONTOON_PROFILE` may only repeat the mapping's profile.
    ///
    /// # Errors
    /// A conflicting name or profile, or as [`Project::new`].
    pub fn mapped(
        compose: Compose,
        host: &Host,
        mapping: &Mapping,
        cli_name: Option<&str>,
        env: &Environ,
    ) -> Result<Self> {
        for (source, value) in [
            ("-p/--project-name", cli_name),
            (ENV_PROJECT_NAME, env.get(ENV_PROJECT_NAME)),
        ] {
            if let Some(name) = value.filter(|name| !name.is_empty() && *name != mapping.instance) {
                bail!(
                    "{source} names project {}, but {} maps {} to instance {}; the mapping \
                     names it, so drop {source} or pass -f to use a pontoon.yml instead",
                    repr_str(name),
                    host.config.display(),
                    mapping.written,
                    mapping.instance
                );
            }
        }
        // As PONTOON_PROFILE's own: only commands that read grants fail on a conflict.
        let grants = host
            .mapped_grants(mapping, env)
            .map_err(|error| format!("{error:#}"));
        Self::scoped(mapping.instance.clone(), compose, grants, env)
    }

    /// The shared project `provider` names: a global project with exports,
    /// run as the one instance its name names, with no profile's grants.
    ///
    /// # Errors
    /// As [`Compose::global`] and [`Project::new`].
    pub fn provider(
        host: &Host,
        provider: &Mapping,
        env: &Environ,
        warnings: &mut Vec<String>,
    ) -> Result<Self> {
        let compose = Compose::global(host, provider, env, warnings)?;
        Self::scoped(
            provider.instance.clone(),
            compose,
            Ok(host.provider_grants()),
            env,
        )
    }

    fn scoped(
        name: String,
        mut compose: Compose,
        grants: Result<Grants, String>,
        env: &Environ,
    ) -> Result<Self> {
        let state_dir = state_root(env)
            .map(|root| root.join(&name))
            .map_err(|error| error.to_string());
        compose.place(&name, state_dir.as_deref().map_err(String::as_str))?;
        let mut cid_base = resolve_cid_base(env.get(ENV_CID_BASE), &compose.vsock)?;
        let cid_auto = env.get(ENV_CID_BASE).is_none_or(str::is_empty)
            && compose
                .vsock
                .as_map()
                .and_then(|vsock| vsock.get("cid_base"))
                .is_none();
        let run_dir = runtime_root(env)
            .map(|root| root.join(&name))
            .map_err(|error| error.to_string());
        if cid_auto
            && let Ok(dir) = &run_dir
            && let Some(recorded) = std::fs::read_to_string(dir.join(CID_BASE_FILE))
                .ok()
                .and_then(|text| text.trim().parse::<i64>().ok())
                .filter(|base| *base >= VSOCK_CID_BASE)
        {
            cid_base = recorded;
        }
        let services = compose.services.len();
        let last_index = i64::try_from(services.saturating_sub(1)).unwrap_or(i64::MAX);
        if last_index > VSOCK_CID_MAX - cid_base {
            bail!(
                "vsock CID base {cid_base} is too high: the last of {services} services would \
                 take a CID above {VSOCK_CID_MAX}, the largest"
            );
        }
        let project = Self {
            name,
            compose,
            cid_base,
            cid_auto,
            run_dir,
            state_dir,
            grants,
        };
        project.check_names()?;
        Ok(project)
    }

    /// What the host's selected profile grants this project.
    ///
    /// # Errors
    /// A profile is selected and cannot be read from the host's configuration.
    pub fn grants(&self) -> Result<&Grants> {
        self.grants
            .as_ref()
            .map_err(|error| anyhow::anyhow!("{error}"))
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
        Some(network::mac(self.compose.service_id(vm)?, iface))
    }

    /// The TAP of a VM's `iface`th interface.
    #[must_use]
    pub fn tap(&self, vm: &str, iface: usize) -> Option<String> {
        Some(network::tap(
            &self.name,
            self.compose.service_id(vm)?,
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
        let ids = network::vm_ids(self.compose.service_names());
        for (vm, svc) in self.compose.services() {
            let id = ids
                .iter()
                .find(|(name, _)| *name == vm)
                .map_or(0, |(_, id)| *id);
            for (iface, (net, _)) in attachments(svc).enumerate() {
                let label = format!("{vm} interface {iface}");
                claim(network::mac(id, iface), label.clone(), "MAC", &mut problems);
                if self.compose.network_flag(net, "host") {
                    claim(
                        network::tap(&self.name, id, vm, iface),
                        label,
                        "TAP name",
                        &mut problems,
                    );
                }
            }
            if let Some(run_dir) = run_dir {
                let attached = match svc.get("attachments") {
                    Some(Node::Seq(names)) => names.len(),
                    _ => 0,
                };
                let networks = attachments(svc).count();
                let interfaces = attachments(svc)
                    .enumerate()
                    .filter(|(_, (net, _))| {
                        self.compose.link(net).is_none() && !self.compose.network_flag(net, "host")
                    })
                    .map(|(iface, _)| iface)
                    .chain(networks..networks + attached)
                    .filter_map(|iface| self.vm_socket(vm, iface).ok());
                for path in ["console.sock", "agent.sock"]
                    .into_iter()
                    .map(|socket| run_dir.join(vm).join(socket))
                    .chain(interfaces)
                {
                    if path.as_os_str().len() > UNIX_PATH_MAX {
                        problems.push(format!(
                            "socket path {} exceeds {UNIX_PATH_MAX} bytes — use a shorter project or VM name",
                            path.display()
                        ));
                    }
                }
            }
        }
        if run_dir.is_some() {
            for net in self.switched_networks() {
                let path = self.switch_files(net)?.socket;
                if path.as_os_str().len() > UNIX_PATH_MAX {
                    problems.push(format!(
                        "socket path {} exceeds {UNIX_PATH_MAX} bytes — use a shorter project or network name",
                        path.display()
                    ));
                }
            }
        }
        for net in self.compose.host_networks() {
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
