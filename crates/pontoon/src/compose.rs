//! pontoon.yml: loading, interpolation, validation and normalisation.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};

use crate::depends::{normalize_depends_on, resolve_launch_order};
use crate::environ::Environ;
use crate::environment::{ProjectVars, service_environment};
use crate::healthcheck::normalize_healthchecks;
use crate::initrd;
use crate::interpolate::{interpolate_map, unset_warnings};
use crate::paths::resolve;
use crate::validate;
use crate::yaml::{self, Map, Node};

/// A link network: a socketpair between exactly two VMs instead of a bridge.
#[derive(Debug, Clone, PartialEq)]
pub struct Link {
    /// The network's name.
    pub network: String,
    /// Its first VM in services order.
    pub listener: String,
    /// Its second VM in services order.
    pub connector: String,
}

/// A validated, normalised pontoon.yml.
///
/// The sections are kept as YAML trees, normalised as `pontoon config` shows
/// them: environment resolved, healthchecks and `depends_on` in long form,
/// captures as `{snaplen}`, and every name a valid path component.
#[derive(Debug, Clone)]
pub struct Compose {
    /// The compose file, symlinks resolved.
    pub path: PathBuf,
    /// The directory holding the compose file, as given (made absolute).
    pub base: PathBuf,
    /// `name:` as written, if given.
    pub name_key: Option<Node>,
    /// `defaults:`, with `kernel` resolved to an absolute path.
    pub defaults: Map,
    /// `networks:`.
    pub networks: Map,
    /// `services:`, keyed by valid names, each a mapping.
    pub services: Map,
    /// `build:`, passed through.
    pub build: Node,
    /// `vsock:`, a mapping or null.
    pub vsock: Node,
    /// Link networks in declaration order.
    pub links: Vec<Link>,
    /// Services in `depends_on` tiers; each tier needs only earlier ones.
    pub launch_order: Vec<Vec<String>>,
}

impl Compose {
    /// Load and validate a pontoon.yml, resolving paths relative to its directory.
    ///
    /// Warnings (variables interpolated as blank) are appended to `warnings`
    /// as they arise, so they precede any error that follows them.
    ///
    /// # Errors
    /// Unreadable or malformed YAML, a failed interpolation, or a topology that
    /// does not validate. Several problems found together come one per line.
    pub fn load(path: &Path, env: &Environ, warnings: &mut Vec<String>) -> Result<Self> {
        let file = if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()
                .context("cannot read the current directory")?
                .join(path)
        };
        let base = file
            .parent()
            .map_or_else(|| PathBuf::from("/"), Path::to_path_buf);
        let text = std::fs::read_to_string(&file)
            .map_err(|error| anyhow!("{}: {error}", file.display()))?;
        let mut root =
            match yaml::parse(&text).map_err(|error| anyhow!("{}:{error}", file.display()))? {
                None => bail!("{}: the file is empty", file.display()),
                Some(Node::Map(root)) => root,
                Some(_) => bail!("{}: the top level must be a mapping", file.display()),
            };
        validate::top_level_keys(&root)?;

        let vars = ProjectVars::load(&base, env)?;
        let mut unset = BTreeSet::new();
        interpolate_map(&mut root, &|name| vars.get(name), &mut unset, "")?;
        warnings.extend(unset_warnings(&unset));

        let mut compose = Self {
            path: resolve(&file),
            defaults: section(&mut root, "defaults")?,
            networks: section(&mut root, "networks")?,
            services: section(&mut root, "services")?,
            build: root
                .remove("build")
                .unwrap_or_else(|| Node::Map(Map::new())),
            vsock: root
                .remove("vsock")
                .unwrap_or_else(|| Node::Map(Map::new())),
            name_key: root.remove("name"),
            base,
            links: Vec::new(),
            launch_order: Vec::new(),
        };
        if !(compose.vsock.is_null() || compose.vsock.as_map().is_some()) {
            bail!("vsock must be a mapping");
        }

        validate::reject_removed(&compose.defaults, &compose.services)?;
        compose.normalize_defaults()?;
        validate::shapes(&mut compose.networks, &mut compose.services)?;
        validate::reject_masquerade(&compose.services)?;
        validate::section_keys(
            &compose.defaults,
            &compose.networks,
            &compose.services,
            &compose.build,
            &compose.vsock,
        )?;
        validate::network_flags(&compose.networks)?;
        validate::egress(&compose.networks)?;
        validate::names(&compose.networks, &compose.services)?;
        validate::layers(&compose.services)?;
        validate::declared_networks(&compose.networks, &compose.services)?;
        compose.resolve_environments(&vars)?;
        compose.links = validate::links(&compose.networks, &compose.services)?;
        validate::captures(&mut compose.services)?;
        validate::addresses(&compose.services)?;
        validate::vsock(&compose.services)?;
        normalize_healthchecks(&mut compose.services)?;
        normalize_depends_on(&mut compose.services)?;
        compose.launch_order = resolve_launch_order(&compose.services)?;
        validate::scalars(&mut compose.services)?;
        // A project's own init reads its kernel_args its own way.
        if matches!(
            initrd::resolve_init(&compose.base),
            initrd::Source::Embedded(_)
        ) {
            validate::started_layers_listed(&compose.services)?;
        }
        Ok(compose)
    }

    fn normalize_defaults(&mut self) -> Result<()> {
        if let Some(kernel) = self.defaults.get_mut("kernel") {
            let Some(rel) = kernel.as_str() else {
                bail!("defaults.kernel must be a path, got {}", kernel.repr());
            };
            *kernel = Node::string(resolve(&self.base.join(rel)).to_string_lossy());
        }
        if let Some(alpine) = self.defaults.get_mut("alpine") {
            match alpine.scalar_text() {
                Some(text) => *alpine = Node::string(text),
                None => bail!(
                    "defaults.alpine must be an Alpine release, got {}",
                    alpine.repr()
                ),
            }
        }
        Ok(())
    }

    /// Replace each service's `environment` and `env_file` with the one environment its VM gets.
    fn resolve_environments(&mut self, vars: &ProjectVars) -> Result<()> {
        for (vm, svc) in self.services.iter_mut() {
            let vm = vm.to_text();
            let svc = svc
                .as_map_mut()
                .ok_or_else(|| anyhow!("{vm}: a service must be a mapping"))?;
            let env = service_environment(svc, &self.base, vars, &vm)?;
            svc.remove("env_file");
            svc.remove("environment");
            if !env.is_empty() {
                svc.set(
                    "environment",
                    Node::Map(
                        env.into_iter()
                            .map(|(k, v)| (Node::string(k), Node::string(v)))
                            .collect(),
                    ),
                );
            }
        }
        Ok(())
    }

    /// Service names in services order: positions number MACs, TAPs and CIDs.
    pub fn service_names(&self) -> impl Iterator<Item = &str> {
        self.services.str_keys()
    }

    /// Services in order.
    pub fn services(&self) -> impl Iterator<Item = (&str, &Map)> {
        self.services
            .iter()
            .filter_map(|(name, svc)| Some((name.as_str()?, svc.as_map()?)))
    }

    /// A service's position in services.
    #[must_use]
    pub fn service_index(&self, vm: &str) -> Option<usize> {
        self.services.position(vm)
    }

    /// The link network named `network`, if it is one.
    #[must_use]
    pub fn link(&self, network: &str) -> Option<&Link> {
        self.links.iter().find(|link| link.network == network)
    }

    /// Networks given a host bridge: every declared network but the links.
    pub fn bridged_networks(&self) -> impl Iterator<Item = &str> {
        self.networks
            .str_keys()
            .filter(|net| self.link(net).is_none())
    }

    /// The service named `name_or_ip`, else the one with that `ipv4_address` on any of its networks.
    #[must_use]
    pub fn find_vm(&self, name_or_ip: &str) -> Option<&str> {
        let mut services = self.services();
        if let Some(index) = self.service_index(name_or_ip) {
            return services.nth(index).map(|(vm, _)| vm);
        }
        services
            .find(|(_, svc)| {
                attachments(svc).any(|(_, attachment)| {
                    attachment
                        .as_map()
                        .and_then(|attachment| attachment.get("ipv4_address"))
                        .and_then(Node::scalar_text)
                        == Some(name_or_ip)
                })
            })
            .map(|(vm, _)| vm)
    }
}

/// The networks a service attaches to, in the order its interfaces are numbered.
pub fn attachments(svc: &Map) -> impl Iterator<Item = (&str, &Node)> {
    svc.get("networks")
        .and_then(Node::as_map)
        .into_iter()
        .flat_map(Map::iter)
        .filter_map(|(net, attachment)| Some((net.as_str()?, attachment)))
}

/// A top-level section that must be a mapping; absent or null is empty.
fn section(root: &mut Map, key: &str) -> Result<Map> {
    match root.remove(key) {
        None => Ok(Map::new()),
        Some(Node::Map(map)) => Ok(map),
        Some(node) if node.is_null() => Ok(Map::new()),
        Some(node) => bail!("{key} must be a mapping, got {}", node.repr()),
    }
}
