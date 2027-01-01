//! pontoon.yml: loading, interpolation, validation and normalisation.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};

use crate::depends::{normalize_depends_on, resolve_launch_order};
use crate::environ::Environ;
use crate::environment::{ENV_PROJECT_DIR, ProjectVars, service_environment};
use crate::export::{self, Export, Output, Request};
use crate::global::{Host, Mapping};
use crate::healthcheck::normalize_healthchecks;
use crate::initrd;
use crate::interpolate::{interpolate_map, unset_warnings};
use crate::kernel::kernel_path;
use crate::paths::{cache_root, resolve, state_root};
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

/// Where a global project's definition came from, and the directory that selected it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Global {
    /// The definition's name under `projects` in `config.yml`.
    pub project: String,
    /// The mapped directory: the instance's workspace, wherever under it pontoon runs.
    pub directory: PathBuf,
    /// Whether a `directories:` entry selected it, not a shared project's name.
    pub mapped: bool,
}

/// A validated, normalised project: a pontoon.yml, or a global project a directory mapping instantiates.
///
/// The sections are kept as YAML trees, normalised as `pontoon config` shows
/// them: environment resolved, healthchecks and `depends_on` in long form,
/// captures as `{snaplen}`, mounts with absolute sources, and every name a
/// valid path component.
#[derive(Debug, Clone)]
pub struct Compose {
    /// The file that defines the project, symlinks resolved: the pontoon.yml,
    /// or the `config.yml` holding a global project. It owns the project's runtime directory.
    pub path: PathBuf,
    /// The directory relative paths resolve from: the pontoon.yml's (as given,
    /// made absolute), or the one holding `config.yml`.
    pub base: PathBuf,
    /// The definition and mapped directory of a global project; none for a pontoon.yml.
    pub global: Option<Global>,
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
    /// `defaults.kernel` made absolute but with its links unresolved, as the
    /// path to check against writable mounts; `defaults.kernel` holds it resolved.
    pub kernel_written: Option<PathBuf>,
    /// What a global project offers other projects, by name; each export's
    /// service and network are already in `services` and `networks`.
    pub exports: BTreeMap<String, Export>,
    /// `attachments:`: what this project asks of other projects' exports, by name.
    pub requests: BTreeMap<String, Request>,
    /// The environment variables services take from their attachments, set at launch.
    pub outputs: Vec<Output>,
    /// The guest directory named for the project, once [`Compose::place`] knows its name.
    pub project_dir: Option<String>,
    /// `volumes:`: the project's volumes by name, each a directory or a disk
    /// image in its state directory.
    pub volumes: BTreeMap<String, validate::Volume>,
    /// The path and input mount sources, as written, which [`Compose::place`]
    /// checks the volumes' directories against.
    mount_sources: Vec<validate::Source>,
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
        let root =
            match yaml::parse(&text).map_err(|error| anyhow!("{}:{error}", file.display()))? {
                None => bail!("{}: the file is empty", file.display()),
                Some(Node::Map(root)) => root,
                Some(_) => bail!("{}: the top level must be a mapping", file.display()),
            };
        validate::top_level_keys(&root)?;
        let vars = ProjectVars::load(&base, env)?;
        let mut compose = Self::from_root(
            root,
            resolve(&file),
            base,
            &vars,
            &BTreeMap::new(),
            false,
            warnings,
        )?;
        compose.name_default_kernel(env)?;
        Ok(compose)
    }

    /// The global project `mapping` instantiates, from the host's `config.yml`.
    ///
    /// Relative paths resolve from the directory holding `config.yml`; values
    /// interpolate from pontoon's own environment only, since a `.env` in the
    /// mapped directory is the workspace's to write. Without `build.directory`,
    /// images go to `$XDG_CACHE_HOME/pontoon/build/<project>`.
    ///
    /// # Errors
    /// As [`Compose::load`], each problem prefixed with where in `config.yml` it is;
    /// also `name:`, which the mapping's instance replaces, and a mount or share
    /// that would expose pontoon's configuration directory to a guest.
    pub fn global(
        host: &Host,
        mapping: &Mapping,
        env: &Environ,
        warnings: &mut Vec<String>,
    ) -> Result<Self> {
        let place = format!("{}: projects.{}", host.config.display(), mapping.project);
        let mut root = host
            .project(&mapping.project)
            .cloned()
            .with_context(|| format!("{place} is not defined"))?;
        let check = |root: &mut Map| -> Result<BTreeMap<String, Export>> {
            if root.contains("name") {
                bail!(
                    "name is not read in a global project; each directory mapping names its \
                     instance with instance:"
                );
            }
            root.remove("inputs");
            let exports = export::parse_exports(root.get("exports"), "exports")?;
            root.remove("exports");
            validate::top_level_keys(root)?;
            default_build_directory(root, env, &mapping.project)?;
            let state_dir = state_root(env)?.join(&mapping.instance);
            for export in exports.values() {
                provide(root, export, &state_dir)?;
            }
            Ok(exports)
        };
        let exports = check(&mut root).map_err(|error| anyhow!("{place}: {error:#}"))?;
        let vars = ProjectVars::shell(env);
        let mut compose = Self::from_root(
            root,
            resolve(&host.config),
            host.base(),
            &vars,
            &mapping.inputs,
            true,
            warnings,
        )
        .map_err(|error| anyhow!("{place}: {error:#}"))?;
        compose
            .name_default_kernel(env)
            .map_err(|error| anyhow!("{place}: {error:#}"))?;
        compose.global = Some(Global {
            project: mapping.project.clone(),
            directory: mapping.directory.clone(),
            mapped: mapping.mapped,
        });
        compose.exports = exports;
        let state_dir = state_root(env)
            .map(|root| root.join(&mapping.instance))
            .map_err(|error| format!("{error:#}"));
        compose
            .place(
                &mapping.instance,
                state_dir.as_deref().map_err(String::as_str),
            )
            .map_err(|error| anyhow!("{place}: {error:#}"))?;
        let check = |compose: &Self| -> Result<()> {
            let kernel = kernel_path(compose);
            let written = compose.kernel_written.as_deref().unwrap_or(&kernel);
            validate::host_file_unreachable("the kernel", written, &compose.services)?;
            let mut protected = vec![resolve(&kernel)];
            for file in host.secret_files() {
                validate::host_file_unreachable("secret file", &file, &compose.services)?;
                protected.push(resolve(&file));
            }
            validate::unexposed(&compose.services, &resolve(&host.base()), &protected)
        };
        check(&compose).map_err(|error| anyhow!("{place}: {error:#}"))?;
        Ok(compose)
    }

    /// The guest init: a pontoon.yml project's own `vm/init.sh` or `init.sh`,
    /// else the stdlib one, which every global project boots.
    #[must_use]
    pub fn init(&self) -> initrd::Source {
        if self.global.is_some() {
            return initrd::stdlib_init_source();
        }
        initrd::resolve_init(&self.base)
    }

    /// The directory the project is for: the mapped directory of a global
    /// project, else the one holding its pontoon.yml.
    #[must_use]
    pub fn workspace(&self) -> &Path {
        self.global
            .as_ref()
            .map_or(&self.base, |global| &global.directory)
    }

    /// Interpolate, validate and normalise a project's top-level mapping,
    /// whose keys [`validate::top_level_keys`] has checked.
    fn from_root(
        mut root: Map,
        path: PathBuf,
        base: PathBuf,
        vars: &ProjectVars,
        inputs: &BTreeMap<String, PathBuf>,
        global: bool,
        warnings: &mut Vec<String>,
    ) -> Result<Self> {
        let mut unset = BTreeSet::new();
        interpolate_map(&mut root, &|name| vars.get(name), &mut unset, "")?;
        warnings.extend(unset_warnings(&unset));

        let mut compose = Self {
            path,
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
            requests: export::parse_requests(root.get("attachments"), "attachments")?,
            exports: BTreeMap::new(),
            outputs: Vec::new(),
            base,
            global: None,
            links: Vec::new(),
            launch_order: Vec::new(),
            kernel_written: None,
            project_dir: None,
            volumes: validate::volumes(root.remove("volumes"))?,
            mount_sources: Vec::new(),
        };
        if !(compose.vsock.is_null() || compose.vsock.as_map().is_some()) {
            bail!("vsock must be a mapping");
        }

        for (vm, svc) in compose.services.iter_mut() {
            let vm = vm.to_text();
            if let Some(svc) = svc.as_map_mut() {
                let outputs = export::take_outputs(&vm, svc, &compose.requests)?;
                compose.outputs.extend(outputs);
            }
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
        compose.mount_sources = validate::mounts(
            &mut compose.services,
            &compose.base,
            inputs,
            &compose.volumes,
        )?;
        validate::kernel_args(&compose.services)?;
        validate::secrets(&compose.services)?;
        validate::declared_networks(&compose.networks, &compose.services)?;
        compose.resolve_environments(vars)?;
        compose.links = validate::links(&compose.networks, &compose.services)?;
        validate::captures(&mut compose.services)?;
        validate::subnets(&compose.networks)?;
        validate::addresses(&compose.networks, &compose.services)?;
        validate::gateways(&compose.services)?;
        validate::cpus(&compose.services)?;
        validate::console(&compose.services)?;
        validate::scratch(&mut compose.services)?;
        validate::root(&compose.services)?;
        crate::boot::validate(&compose.services)?;
        validate::vsock(&compose.services)?;
        crate::publish::normalize(&mut compose.services)?;
        validate::transports(&compose.services)?;
        normalize_healthchecks(&mut compose.services)?;
        normalize_depends_on(&mut compose.services)?;
        compose.launch_order = resolve_launch_order(&compose.services)?;
        validate::scalars(&mut compose.services)?;
        // A project's own init reads its kernel_args its own way. A global
        // project is known only after this, but its init is the stdlib one.
        if global || matches!(compose.init(), initrd::Source::Embedded(_)) {
            validate::started_layers_listed(&compose.services)?;
        }
        Ok(compose)
    }

    /// Fill `defaults.kernel`, when the project names none, with the kernel
    /// every such project shares: this pontoon's, in the user's cache.
    fn name_default_kernel(&mut self, env: &Environ) -> Result<()> {
        let named = self
            .defaults
            .get("kernel")
            .and_then(Node::as_str)
            .is_some_and(|kernel| !kernel.is_empty());
        if !named {
            let kernel = crate::kernel::default_kernel(env).context(
                "defaults.kernel names no kernel, and there is no cache directory for the \
                 shared one",
            )?;
            self.defaults
                .set("kernel", Node::string(kernel.to_string_lossy()));
        }
        Ok(())
    }

    fn normalize_defaults(&mut self) -> Result<()> {
        // An empty kernel, as an unset `${KERNEL:-}` leaves, names none.
        if self.defaults.get("kernel").and_then(Node::as_str) == Some("") {
            self.defaults.remove("kernel");
        }
        if let Some(kernel) = self.defaults.get_mut("kernel") {
            let Some(rel) = kernel.as_str() else {
                bail!("defaults.kernel must be a path, got {}", kernel.repr());
            };
            let written = self.base.join(rel);
            *kernel = Node::string(resolve(&written).to_string_lossy());
            self.kernel_written = Some(written);
        }
        normalize_base(&mut self.defaults, "defaults.")?;
        for (vm, svc) in self.services.iter_mut() {
            let place = format!("{}: ", vm.to_text());
            if let Some(svc) = svc.as_map_mut() {
                normalize_base(svc, &place)?;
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

    /// Scope the project to its name `name` and its host `state_dir`: mounts
    /// without a target go under `/<name>`, every service's environment says
    /// where, as `PONTOON_PROJECT_DIR`, and each volume mount takes its
    /// directory under `state_dir`. Once placed, a project stays placed.
    ///
    /// # Errors
    /// A default mount target that is unusable or overlaps another, a scratch
    /// disk that overlaps a mount, a volume mount with no state directory or
    /// reached through a writable mount, or a service that sets
    /// `PONTOON_PROJECT_DIR` itself.
    pub fn place(&mut self, name: &str, state_dir: Result<&Path, &str>) -> Result<()> {
        let dir = format!("/{name}");
        match &self.project_dir {
            Some(placed) if *placed == dir => return Ok(()),
            Some(placed) => bail!("the project is already placed at {placed}, not {dir}"),
            None => {}
        }
        validate::place_mounts(&mut self.services, name)?;
        validate::scratch_clear_of_mounts(&self.services)?;
        validate::place_volumes(
            &mut self.services,
            &self.volumes,
            state_dir,
            &self.mount_sources,
        )?;
        if let Some(output) = self
            .outputs
            .iter()
            .find(|output| output.variable == ENV_PROJECT_DIR)
        {
            bail!(
                "{}.environment: {ENV_PROJECT_DIR} is pontoon's own, set to {dir}",
                output.vm
            );
        }
        for (vm, svc) in self.services.iter_mut() {
            let vm = vm.to_text();
            let Some(svc) = svc.as_map_mut() else {
                continue;
            };
            let mut env = Map::new();
            env.set(ENV_PROJECT_DIR, Node::string(dir.clone()));
            if let Some(Node::Map(given)) = svc.get("environment") {
                if given.contains(ENV_PROJECT_DIR) {
                    bail!("{vm}.environment: {ENV_PROJECT_DIR} is pontoon's own, set to {dir}");
                }
                for (key, value) in given.iter() {
                    env.insert(key.clone(), value.clone());
                }
            }
            svc.set("environment", Node::Map(env));
        }
        self.project_dir = Some(dir);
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

    /// A service's id for its MACs and TAPs; see [`crate::network::vm_ids`].
    #[must_use]
    pub fn service_id(&self, vm: &str) -> Option<u16> {
        crate::network::vm_id(self.service_names(), vm)
    }

    /// The secrets `vm` asks for, in its order; the host's profile grants them or not.
    pub fn service_secrets(&self, vm: &str) -> impl Iterator<Item = &str> {
        self.services
            .get(vm)
            .and_then(Node::as_map)
            .and_then(|svc| svc.get("secrets"))
            .into_iter()
            .filter_map(|listed| match listed {
                Node::Seq(names) => Some(names.iter().filter_map(Node::as_str)),
                _ => None,
            })
            .flatten()
    }

    /// The host directories `vm` mounts, in its order.
    pub fn mount_sources(&self, vm: &str) -> impl Iterator<Item = &str> {
        self.mounts(vm)
            .filter_map(|mount| mount.get("source")?.as_str())
    }

    /// The directories of the volumes `vm` mounts over 9p, in its order.
    pub fn volume_dirs(&self, vm: &str) -> impl Iterator<Item = &str> {
        self.mounts(vm)
            .filter(|mount| mount.contains("volume"))
            .filter_map(|mount| mount.get("source")?.as_str())
    }

    /// Whether `vm` mounts anything writable: a share, a volume or a disk.
    #[must_use]
    pub fn writes_mounts(&self, vm: &str) -> bool {
        self.mounts(vm)
            .any(|mount| mount.get("read_only").and_then(Node::as_bool) == Some(false))
    }

    /// The disk volumes `vm` mounts, in its order: (name, image, bytes).
    pub fn volume_disks(&self, vm: &str) -> impl Iterator<Item = (&str, &str, u64)> {
        self.mounts(vm).filter_map(|mount| {
            let name = mount.get("volume")?.as_str()?;
            let image = mount.get("image")?.as_str()?;
            match self.volumes.get(name)? {
                validate::Volume::Disk { bytes } => Some((name, image, *bytes)),
                validate::Volume::Directory => None,
            }
        })
    }

    /// `vm`'s normalised mounts, in its order.
    fn mounts(&self, vm: &str) -> impl Iterator<Item = &Map> {
        self.services
            .get(vm)
            .and_then(Node::as_map)
            .and_then(|svc| svc.get("mounts"))
            .into_iter()
            .filter_map(|mounts| match mounts {
                Node::Seq(mounts) => Some(mounts.iter()),
                _ => None,
            })
            .flatten()
            .filter_map(Node::as_map)
    }

    /// The link network named `network`, if it is one.
    #[must_use]
    pub fn link(&self, network: &str) -> Option<&Link> {
        self.links.iter().find(|link| link.network == network)
    }

    /// What `network`'s `allow` opens, names resolved by the host's
    /// resolver now, and each name with its addresses.
    ///
    /// # Errors
    /// A name the host cannot resolve.
    pub fn allowed(&self, network: &str) -> Result<crate::egress::Resolved> {
        crate::egress::resolve_all(&self.allow(network))
            .map_err(|error| anyhow!("networks.{network}.allow: {error}"))
    }

    /// `network`'s `allow` entries as written.
    #[must_use]
    pub fn allow(&self, network: &str) -> Vec<crate::egress::AllowEntry> {
        self.networks
            .get(network)
            .and_then(Node::as_map)
            .and_then(|cfg| cfg.get("allow"))
            .map_or_default(|entries| match entries {
                Node::Seq(entries) => entries
                    .iter()
                    .filter_map(|entry| crate::egress::AllowEntry::parse(&entry.to_text()))
                    .collect(),
                _ => Vec::new(),
            })
    }

    /// Whether `network` is routed out through a gateway: it has `egress`,
    /// or destinations its `allow` opens.
    #[must_use]
    pub fn routed(&self, network: &str) -> bool {
        self.network_flag(network, "egress") || !self.allow(network).is_empty()
    }

    /// Whether `network` sets `flag` (`host`, `egress`, `internal`) to true.
    #[must_use]
    pub fn network_flag(&self, network: &str, flag: &str) -> bool {
        self.networks
            .get(network)
            .and_then(Node::as_map)
            .and_then(|cfg| cfg.get(flag))
            .and_then(Node::as_bool)
            == Some(true)
    }

    /// `network`'s `mtu`, when it sets one (validated to [`crate::validate::MTU_RANGE`]).
    #[must_use]
    pub fn network_mtu(&self, network: &str) -> Option<u16> {
        self.networks
            .get(network)
            .and_then(Node::as_map)
            .and_then(|cfg| cfg.get("mtu"))
            .and_then(|mtu| mtu.to_text().parse().ok())
    }

    /// Networks given a host bridge and TAPs: those with `host: true`.
    pub fn host_networks(&self) -> impl Iterator<Item = &str> {
        self.networks
            .str_keys()
            .filter(|net| self.network_flag(net, "host"))
    }

    /// Networks carried between QEMUs over Unix sockets: neither links nor host networks.
    pub fn socket_networks(&self) -> impl Iterator<Item = &str> {
        self.networks
            .str_keys()
            .filter(|net| self.link(net).is_none() && !self.network_flag(net, "host"))
    }

    /// The VMs attached to `network`, in services order, each with its interface's position.
    #[must_use]
    pub fn members(&self, network: &str) -> Vec<(&str, usize)> {
        self.services()
            .filter_map(|(vm, svc)| {
                let iface = attachments(svc).position(|(net, _)| net == network)?;
                Some((vm, iface))
            })
            .collect()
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

/// Give a global project without `build.directory` one of its own under the
/// user's cache, so global projects' images never overwrite each other's.
/// A `build` of the wrong shape is left for validation to refuse.
fn default_build_directory(root: &mut Map, env: &Environ, project: &str) -> Result<()> {
    let build = match root.get_mut("build") {
        None => {
            root.set("build", Node::Map(Map::new()));
            root.get_mut("build").and_then(Node::as_map_mut)
        }
        Some(node) if node.is_null() => {
            *node = Node::Map(Map::new());
            node.as_map_mut()
        }
        Some(node) => node.as_map_mut(),
    };
    if let Some(build) = build
        && !build.contains("directory")
    {
        let directory = cache_root(env)?.join("build").join(project);
        // Escaped: the definition is interpolated after this.
        let text = directory.to_string_lossy().replace('$', "$$");
        build.set("directory", Node::string(text));
    }
    Ok(())
}

/// The provider's state subdirectory holding each export's files.
pub const EXPORTS_DIR: &str = "exports";
/// The directory, under an export's, of the CA its proxy keeps.
pub const CA_DIR: &str = "ca";
/// The provider's state subdirectory holding the logs that are no one VM's.
pub const LOGS_DIR: &str = "logs";

/// The access log directory of `export`'s proxy, in the provider's `state_dir`.
#[must_use]
pub fn access_log_dir(state_dir: &Path, export: &str) -> PathBuf {
    state_dir.join(LOGS_DIR).join(format!("access-{export}"))
}

/// Give an export's service what serving consumers takes: an interface on the
/// export's segment at its proxy address, and for an `http-proxy` export the
/// CA directory mounted writable (the proxy creates its CA there on first
/// start), the address to listen on, the `http-proxy` layer started, and,
/// unless it has one, a healthcheck that passes once the proxy listens. A
/// `tcp` export's service must have its own healthcheck, which consumers'
/// launches wait on.
fn provide(root: &mut Map, export: &Export, state_dir: &Path) -> Result<()> {
    let network = export.network();
    let place = format!("exports.{}", export.name);
    let networks = entry(root, "networks")?;
    if networks.contains(&network) {
        bail!("{place}: networks.{network} is the export's own segment; rename that network");
    }
    let mut segment = Map::new();
    segment.set("subnet", Node::string(export.subnet.to_string()));
    networks.set(&network, Node::Map(segment));
    let services = entry(root, "services")?;
    // The segment's switch takes its one VM port to be the proxy's; any other
    // VM on it would be a port it does not isolate.
    if let Some((intruder, _)) = services.iter().find(|(name, svc)| {
        name.as_str() != Some(export.service.as_str())
            && svc
                .as_map()
                .and_then(|svc| svc.get("networks"))
                .and_then(Node::as_map)
                .is_some_and(|networks| networks.contains(&network))
    }) {
        bail!(
            "{place}: service {} joins networks.{network}, the export's own segment; only {} is \
             on it, and consumers attach with attachments",
            intruder.to_text(),
            export.service
        );
    }
    let Some(svc) = services.get_mut(&export.service).and_then(Node::as_map_mut) else {
        bail!(
            "{place}.service names {}, which services does not define",
            export.service
        );
    };
    let mut address = Map::new();
    address.set(
        "ipv4_address",
        Node::string(export.proxy_address().to_string()),
    );
    entry(svc, "networks")?.set(&network, Node::Map(address));
    if export.kind == export::Kind::Tcp {
        if svc.get("healthcheck").is_none_or(Node::is_null) {
            bail!(
                "{place}: service {} needs a healthcheck: consumers' launches wait until it \
                 passes, so their first connection finds the service listening",
                export.service
            );
        }
        return Ok(());
    }
    serve_proxy(svc, export, state_dir, &place)
}

/// Give an `http-proxy` export's service its layer started, the export's CA
/// and access log directories under `state_dir`, the address to listen on,
/// and a healthcheck unless it has one.
fn serve_proxy(svc: &mut Map, export: &Export, state_dir: &Path, place: &str) -> Result<()> {
    let layered = matches!(svc.get("layers"), Some(Node::Seq(layers))
        if layers.iter().any(|layer| layer.as_str() == Some(export::PROXY_LAYER)));
    if !layered {
        bail!(
            "{place}: service {} must list the {} layer, which runs the proxy",
            export.service,
            export::PROXY_LAYER
        );
    }
    let ca_dir = state_dir.join(EXPORTS_DIR).join(&export.name).join(CA_DIR);
    for (dir, target) in [
        (ca_dir, export::GUEST_CA_DIR),
        (
            access_log_dir(state_dir, &export.name),
            export::GUEST_ACCESS_LOG_DIR,
        ),
    ] {
        let mut mount = Map::new();
        mount.set(
            "source",
            Node::string(dir.to_string_lossy().replace('$', "$$")),
        );
        mount.set("target", Node::string(target));
        mount.set("read_only", Node::bool(false));
        match svc.get_mut("mounts") {
            Some(Node::Seq(mounts)) => mounts.push(Node::Map(mount)),
            _ => svc.set("mounts", Node::Seq(vec![Node::Map(mount)])),
        }
    }
    let environment = entry(svc, "environment")?;
    environment.set(
        "PROXY_LISTEN",
        Node::string(format!("{}:{}", export.proxy_address(), export.port)),
    );
    // Set here, not by the definition: a consumer is logged where its grant says.
    environment.set(
        "PROXY_ACCESS_LOG",
        Node::string(export::GUEST_ACCESS_LOG_DIR),
    );
    let args = entry(svc, "kernel_args")?;
    let started = ["svc.pre", "svc.start"].iter().any(|key| {
        args.get(key).is_some_and(|value| {
            value
                .to_text()
                .split(|c: char| c == ',' || c.is_whitespace())
                .any(|name| name == export::PROXY_LAYER)
        })
    });
    if !started {
        let start = match args.get("svc.start").map(Node::to_text) {
            Some(existing) if !existing.trim().is_empty() => {
                format!("{existing},{}", export::PROXY_LAYER)
            }
            _ => export::PROXY_LAYER.to_owned(),
        };
        args.set("svc.start", Node::string(start));
    }
    if !svc.contains("healthcheck") {
        let mut check = Map::new();
        check.set(
            "test",
            Node::Seq(
                ["CMD", "test", "-e", export::GUEST_READY]
                    .into_iter()
                    .map(Node::string)
                    .collect(),
            ),
        );
        check.set("interval", Node::string("1s"));
        check.set("retries", Node::int(30));
        svc.set("healthcheck", Node::Map(check));
    }
    Ok(())
}

/// The mapping at `key` in `map`, made one when absent or null.
fn entry<'a>(map: &'a mut Map, key: &str) -> Result<&'a mut Map> {
    if map.get(key).is_none_or(Node::is_null) {
        map.set(key, Node::Map(Map::new()));
    }
    match map.get_mut(key) {
        Some(Node::Map(inner)) => Ok(inner),
        Some(other) => bail!("{key} must be a mapping, got {}", other.repr()),
        None => bail!("{key} is missing"),
    }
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

/// Hold the release `map` names its base by (`alpine` or `debian`), which
/// YAML may have read as a number (`3.20`, `13`), as the text written, and
/// check it can name a release. `place` prefixes the key in errors.
///
/// # Errors
/// A release that is not a scalar or cannot name one, or both keys at once.
fn normalize_base(map: &mut Map, place: &str) -> Result<()> {
    let mut named: Option<&str> = None;
    for key in crate::initrd::BASE_KEYS {
        let Some(node) = map.get_mut(key) else {
            continue;
        };
        let Some(text) = node.scalar_text().filter(|_| !node.is_null()) else {
            bail!(
                "{place}{key} must be {}, got {}",
                crate::initrd::release_kind(key),
                node.repr()
            );
        };
        crate::initrd::Base::new(key, text).with_context(|| format!("{place}{key}"))?;
        *node = Node::string(text);
        if let Some(other) = named {
            bail!("{place}{other} and {key} both name a base; a VM is built on one");
        }
        named = Some(key);
    }
    Ok(())
}
