//! Layers: the layer.yml definitions a VM's rootfs is composed from.

use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};

use crate::assets::{self, Asset, STDLIB_LAYERS};
use crate::validate::parse_memory;
use crate::yaml::{self, Map, Node, repr_str};

/// The keys a layer.yml may hold.
pub const LAYER_KEYS: [&str; 9] = [
    "alpine",
    "debian",
    "packages",
    "run",
    "sources",
    "configs",
    "start",
    "binary",
    "runtime_memory",
];

/// Where a layer's `run` commands find its `sources`, during the build only.
pub const SOURCES_MOUNT: &str = "/layer";

/// Where a layer's files come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LayerSource {
    /// The project's `layers/<name>` directory.
    Local(PathBuf),
    /// The stdlib layer of that name, embedded in pontoon.
    Stdlib(String),
}

/// A layer as its layer.yml defines it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Layer {
    /// The base (`alpine` or `debian`, and its release) the layer builds
    /// on, which every VM naming it is built on.
    pub base: Option<crate::initrd::Base>,
    /// Packages to install, by the base distribution's names.
    pub packages: Vec<String>,
    /// Commands the image build runs after installing packages, in order.
    pub run: Vec<String>,
    /// Files from the layer directory its `run` commands read at
    /// [`SOURCES_MOUNT`], which the image does not get.
    pub sources: Vec<String>,
    /// Files copied from the layer directory to the same path under `/`.
    pub configs: Vec<String>,
    /// The service start script's body.
    pub start: Option<String>,
    /// `HOST_PATH -> /GUEST/PATH`: a host file put in the image, executable.
    pub binary: Option<String>,
    /// Memory the started service takes once running, in MB.
    pub runtime_memory: Option<u64>,
}

impl LayerSource {
    /// The project's `layers/<name>` when that directory exists, else the stdlib layer `name`.
    ///
    /// # Errors
    /// Neither exists.
    pub fn find(base: &Path, name: &str) -> Result<Self> {
        let local = base.join("layers").join(name);
        if local.is_dir() {
            return Ok(Self::Local(local));
        }
        if assets::get(&format!("{STDLIB_LAYERS}/{name}/layer.yml")).is_some() {
            return Ok(Self::Stdlib(name.to_owned()));
        }
        bail!(
            "layer {}: no directory {} and no stdlib layer of that name",
            repr_str(name),
            local.display()
        )
    }

    /// The layer's file at `rel`, as messages name it.
    #[must_use]
    pub fn describe(&self, rel: &str) -> String {
        match self {
            Self::Local(dir) => dir.join(rel).display().to_string(),
            Self::Stdlib(name) => format!("stdlib layer {name}: {rel}"),
        }
    }

    /// The embedded file at `rel` in a stdlib layer; `None` for a local layer or a missing file.
    #[must_use]
    pub fn embedded(&self, rel: &str) -> Option<&'static Asset> {
        match self {
            Self::Local(_) => None,
            Self::Stdlib(name) => assets::get(&format!("{STDLIB_LAYERS}/{name}/{rel}")),
        }
    }

    /// Read and parse the layer's layer.yml.
    ///
    /// # Errors
    /// The file cannot be read or does not define a layer.
    pub fn load(&self) -> Result<Layer> {
        let origin = self.describe("layer.yml");
        let text = match self {
            Self::Local(dir) => std::fs::read_to_string(dir.join("layer.yml"))
                .with_context(|| format!("cannot read {origin}"))?,
            Self::Stdlib(_) => {
                let asset = self
                    .embedded("layer.yml")
                    .ok_or_else(|| anyhow!("{origin} is not embedded"))?;
                String::from_utf8(asset.data.to_vec()).with_context(|| origin.clone())?
            }
        };
        Layer::parse(&text).with_context(|| origin)
    }
}

impl Layer {
    /// Parse a layer.yml.
    ///
    /// # Errors
    /// Malformed YAML, an unknown key, or a value of the wrong shape.
    pub fn parse(text: &str) -> Result<Self> {
        let root = match yaml::parse(text)? {
            None => return Ok(Self::default()),
            Some(Node::Map(root)) => root,
            Some(other) => bail!("a layer must be a mapping, got {}", other.repr()),
        };
        if let Some(unknown) = root
            .keys()
            .find(|key| key.as_str().is_none_or(|key| !LAYER_KEYS.contains(&key)))
        {
            bail!(
                "unknown key {}; a layer takes {}",
                unknown.repr(),
                LAYER_KEYS.join(", ")
            );
        }
        let configs = strings(&root, "configs")?;
        for conf in &configs {
            check_relative(conf).with_context(|| format!("configs: {}", repr_str(conf)))?;
        }
        let sources = strings(&root, "sources")?;
        for source in &sources {
            check_relative(source).with_context(|| format!("sources: {}", repr_str(source)))?;
        }
        if !sources.is_empty() && strings(&root, "run")?.is_empty() {
            bail!("sources are read only by run commands, and this layer has none");
        }
        let runtime_memory = match root.get("runtime_memory") {
            None => None,
            Some(size) => Some(parse_memory(&size.to_text()).ok_or_else(|| {
                anyhow!(
                    "runtime_memory must be a size like 50m, got {}",
                    size.repr()
                )
            })?),
        };
        let mut base = None;
        for key in crate::initrd::BASE_KEYS {
            let Some(node) = root.get(key) else { continue };
            let text = node
                .scalar_text()
                .filter(|_| !node.is_null())
                .ok_or_else(|| {
                    anyhow!(
                        "{key} must be {}, got {}",
                        crate::initrd::release_kind(key),
                        node.repr()
                    )
                })?;
            if let Some(other) = &base {
                bail!(
                    "{} and {key} both name a base; a layer builds on one",
                    crate::initrd::Base::key(other)
                );
            }
            base = Some(crate::initrd::Base::new(key, text).context(key)?);
        }
        Ok(Self {
            base,
            packages: strings(&root, "packages")?,
            run: strings(&root, "run")?,
            sources,
            configs,
            start: text_value(&root, "start")?,
            binary: text_value(&root, "binary")?,
            runtime_memory,
        })
    }
}

/// A list of scalars, as text; absent or null is empty.
fn strings(root: &Map, key: &str) -> Result<Vec<String>> {
    match root.get(key) {
        None => Ok(Vec::new()),
        Some(node) if node.is_null() => Ok(Vec::new()),
        Some(Node::Seq(items)) => items
            .iter()
            .map(|item| {
                item.scalar_text()
                    .filter(|_| !item.is_null())
                    .map(str::to_owned)
                    .ok_or_else(|| anyhow!("{key}: {} is not a string", item.repr()))
            })
            .collect(),
        Some(other) => bail!("{key} must be a list, got {}", other.repr()),
    }
}

/// A string value; absent, null or empty is `None`.
fn text_value(root: &Map, key: &str) -> Result<Option<String>> {
    match root.get(key) {
        None => Ok(None),
        Some(node) if node.is_null() => Ok(None),
        Some(node) => match node.as_str() {
            Some("") => Ok(None),
            Some(text) => Ok(Some(text.to_owned())),
            None => bail!("{key} must be a string, got {}", node.repr()),
        },
    }
}

/// Refuse a path that is empty, absolute, leaves its directory, or would break a Dockerfile line.
fn check_relative(path: &str) -> Result<()> {
    if path.is_empty() || path.chars().any(char::is_whitespace) {
        bail!("must be a path with no whitespace");
    }
    if !Path::new(path)
        .components()
        .all(|part| matches!(part, Component::Normal(_) | Component::CurDir))
    {
        bail!("must be a relative path inside the layer directory");
    }
    Ok(())
}

/// Each service the stdlib init starts, with the `kernel_args` key naming it, in the order named.
///
/// The init splits each value on commas and whitespace.
#[must_use]
pub fn started_services(svc: &Map) -> Vec<(&'static str, String)> {
    let Some(kernel_args) = svc.get("kernel_args").and_then(Node::as_map) else {
        return Vec::new();
    };
    ["svc.pre", "svc.start"]
        .into_iter()
        .filter_map(|key| Some((key, kernel_args.get(key)?.to_text())))
        .flat_map(|(key, value)| {
            value
                .split(|c: char| c == ',' || c.is_whitespace())
                .filter(|name| !name.is_empty())
                .map(|name| (key, name.to_owned()))
                .collect::<Vec<_>>()
        })
        .collect()
}

/// The VM's layers whose start script its init runs, through `svc.pre` or `svc.start`, in `layers` order.
#[must_use]
pub fn started_layers(svc: &Map) -> Vec<String> {
    let named = started_services(svc);
    let Some(Node::Seq(layers)) = svc.get("layers") else {
        return Vec::new();
    };
    layers
        .iter()
        .map(Node::to_text)
        .filter(|layer| named.iter().any(|(_, name)| name == layer))
        .collect()
}

/// Memory each started layer declares its service takes once running, beyond the image's own files.
///
/// A layer that cannot be found or read declares nothing; `pontoon build` reports it.
///
/// # Errors
/// A layer.yml that does not parse.
pub fn runtime_memory_mb(base: &Path, svc: &Map) -> Result<Vec<(String, u64)>> {
    let mut declared = Vec::new();
    for name in started_layers(svc) {
        let Ok(source) = LayerSource::find(base, &name) else {
            continue;
        };
        if let LayerSource::Local(dir) = &source
            && !dir.join("layer.yml").is_file()
        {
            continue;
        }
        if let Some(mb) = source.load()?.runtime_memory {
            declared.push((name, mb));
        }
    }
    Ok(declared)
}
