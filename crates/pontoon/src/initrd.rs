//! `pontoon build`: compose each VM's layers into a Docker build, export its rootfs, and pack it as an initrd.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::File;
use std::io::Write;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, anyhow, bail};

use crate::assets::{self, AGENT_CONTEXT, Asset, PROXY_CONTEXT, STDLIB_INIT};
use crate::compose::Compose;
use crate::environ::Environ;
use crate::imagelock::{Pin, Record};
use crate::interpolate::interpolate;
use crate::layers::{Layer, LayerSource, SOURCES_MOUNT};
use crate::yaml::{Map, Node, repr_str};

/// Where every initrd carries the guest exec agent; the stdlib init starts it.
pub const AGENT_GUEST_PATH: &str = "/sbin/pontoon-agent";
/// The Alpine release images build on unless `defaults` names another base.
pub const DEFAULT_ALPINE: &str = "3.21";

/// The keys that name a VM's base, each a distribution: in `defaults`, a
/// service, or a layer.
pub const BASE_KEYS: [&str; 2] = ["alpine", "debian"];

/// The distribution and release a VM's image builds on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Base {
    /// An Alpine release, such as `3.21` or `edge`: `FROM alpine:<release>`.
    Alpine(String),
    /// A Debian release, such as `trixie` or `13`: `FROM debian:<release>-slim`.
    Debian(String),
}

/// What a release under `key` (one of [`BASE_KEYS`]) is, for errors.
#[must_use]
pub fn release_kind(key: &str) -> &'static str {
    if key == "debian" {
        "a Debian release"
    } else {
        "an Alpine release"
    }
}

impl Base {
    /// The base `key` (one of [`BASE_KEYS`]) names with `release`.
    ///
    /// # Errors
    /// `key` names no distribution, or `release` cannot be a tag's release.
    pub fn new(key: &str, release: &str) -> Result<Self> {
        let example = match key {
            "alpine" => "an Alpine release such as 3.21 or edge",
            "debian" => "a Debian release such as trixie or 13",
            _ => bail!("{key} names no base distribution"),
        };
        if release.is_empty()
            || !release
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            bail!("must be {example}, got {}", repr_str(release));
        }
        Ok(if key == "alpine" {
            Self::Alpine(release.to_owned())
        } else {
            Self::Debian(release.to_owned())
        })
    }

    /// The base `map` names under one of [`BASE_KEYS`], which normalising
    /// has checked; None when it names none.
    #[must_use]
    pub fn named(map: &Map) -> Option<Self> {
        BASE_KEYS.iter().find_map(|key| {
            let release = map.get(key)?.as_str()?;
            Self::new(key, release).ok()
        })
    }

    /// The key that names this base.
    #[must_use]
    pub fn key(&self) -> &'static str {
        match self {
            Self::Alpine(_) => "alpine",
            Self::Debian(_) => "debian",
        }
    }

    /// The release, without the distribution.
    #[must_use]
    pub fn release(&self) -> &str {
        match self {
            Self::Alpine(release) | Self::Debian(release) => release,
        }
    }

    /// The image reference the Dockerfile starts from.
    #[must_use]
    pub fn image(&self) -> String {
        match self {
            Self::Alpine(release) => format!("alpine:{release}"),
            Self::Debian(release) => format!("debian:{release}-slim"),
        }
    }
}

impl std::fmt::Display for Base {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Alpine(release) => write!(f, "Alpine {release}"),
            Self::Debian(release) => write!(f, "Debian {release}"),
        }
    }
}

/// Where `pontoon build` writes its contexts, rootfs tars and initrds.
#[must_use]
pub fn build_dir(compose: &Compose) -> PathBuf {
    let directory = compose
        .build
        .as_map()
        .and_then(|build| build.get("directory"))
        .and_then(Node::as_str)
        .unwrap_or("vm/build");
    compose.base.join(directory)
}

/// The initrd `pontoon build` makes for `vm`, which `up` boots.
#[must_use]
pub fn initrd_path(compose: &Compose, vm: &str) -> PathBuf {
    build_dir(compose).join(format!("initrd-{vm}.gz"))
}

/// What an initrd's size is padded to a multiple of: a page.
///
/// QEMU's microvm machine loads an ELF kernel's initrd (the PVH boot path) to
/// end in the last page of low memory, where it also keeps its ACPI tables,
/// and reserves nothing for them; where the initrd ends in that page depends
/// on its size. With PCI Express the tables reach down to that page's first
/// KiB, the initrd overwrites the DSDT, and the kernel hangs parsing it. An
/// initrd a whole number of pages long ends at the page's start instead.
/// A bzImage kernel's initrd is loaded below a gap and needs none of this.
const INITRD_PAGE: u64 = 4096;

/// Pad `initrd` with NUL bytes to a whole number of pages; the kernel's
/// initramfs unpacker skips NULs between and after archives.
///
/// # Errors
/// The file cannot be opened or extended.
pub fn pad_initrd(initrd: &Path) -> Result<()> {
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(initrd)
        .with_context(|| format!("cannot open {}", initrd.display()))?;
    let len = file
        .metadata()
        .with_context(|| format!("cannot read {}", initrd.display()))?
        .len();
    file.set_len(len.next_multiple_of(INITRD_PAGE))
        .with_context(|| format!("cannot pad {}", initrd.display()))
}

/// Whether `initrd` is a whole number of pages long, as `pad_initrd` leaves it;
/// one an older pontoon wrote may not be.
fn is_padded(initrd: &Path) -> bool {
    std::fs::metadata(initrd).is_ok_and(|meta| meta.len() % INITRD_PAGE == 0)
}

/// A file a VM's build context holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// A file embedded in pontoon.
    Embedded(&'static Asset),
    /// A host file, copied with its mode.
    Host(PathBuf),
    /// Text pontoon generates.
    Text(String),
}

/// One VM's Docker build context: its files by context path, and its Dockerfile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildContext {
    /// Context-relative path → where its contents come from.
    pub files: Vec<(String, Source)>,
    /// The generated Dockerfile.
    pub dockerfile: String,
    /// The programs pontoon builds from embedded source that the context copies in.
    pub programs: Vec<&'static Program>,
    /// The base image it starts from.
    pub base: Base,
}

/// A program pontoon builds from source it embeds, which a stdlib layer's
/// `binary:` names in place of a host path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Program {
    /// Its name: the binary's file name, and what `binary:` writes.
    pub name: &'static str,
    /// Its embedded Docker build context.
    pub context: &'static str,
}

/// The programs a stdlib layer may name.
pub const PROGRAMS: [Program; 1] = [Program {
    name: "pontoon-proxy",
    context: PROXY_CONTEXT,
}];

/// A file the image gets, and whether it is made executable.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Copy {
    src: String,
    dest: String,
    executable: bool,
}

/// The guest init: the project's `vm/init.sh` or `init.sh` beside pontoon.yml, else the stdlib one.
#[must_use]
pub fn resolve_init(base: &Path) -> Source {
    [base.join("vm").join("init.sh"), base.join("init.sh")]
        .into_iter()
        .find(|candidate| candidate.is_file())
        .map_or_else(|| Source::Embedded(stdlib_init()), Source::Host)
}

/// The stdlib guest init.
#[must_use]
pub fn stdlib_init_source() -> Source {
    Source::Embedded(stdlib_init())
}

fn stdlib_init() -> &'static Asset {
    // INVARIANT: build.rs embeds the whole stdlib profile, init.sh included.
    assets::get(STDLIB_INIT).expect("the stdlib init is embedded")
}

/// The `FROM` line for `base`, at its locked digest when `pin` gives one.
fn from_line(base: &Base, pin: Option<&Pin>) -> String {
    match pin {
        Some(pin) => format!("FROM {}@{}", base.image(), pin.digest),
        None => format!("FROM {}", base.image()),
    }
}

/// The end of the package step: it records when the base was refreshed,
/// so a refresh, changing that, runs the step again rather than reuse it
/// from Docker's cache.
fn refreshed_suffix(pin: Option<&Pin>) -> String {
    pin.map_or_else(String::new, |pin| {
        format!(
            " && \\\n        echo {} > /etc/pontoon-refreshed",
            pin.refreshed
        )
    })
}

/// An Alpine image's first instructions: its release, the `pontoon` user,
/// and the package step, which upgrades the base's packages and adds
/// `packages`.
fn alpine_head(base: &Base, pin: Option<&Pin>, packages: &BTreeSet<String>) -> Vec<String> {
    // A BuildKit cache mount rather than --no-cache: apk otherwise fetches
    // both APKINDEX files for every VM. The cache stays out of the image.
    // apk finds the cache through the /etc/apk/cache link, which every apk
    // honours; --cache-dir came later, and Alpine 3.1's apk rejects it. The
    // link goes again so the VM's own apk keeps no cache.
    // -U fetches current indexes, which apk before 2.10 needs for add too.
    let mut step = "RUN --mount=type=cache,target=/var/cache/apk,sharing=locked \\\n        \
                    ln -s /var/cache/apk /etc/apk/cache && \\\n        \
                    apk -U upgrade"
        .to_owned();
    if !packages.is_empty() {
        let names: Vec<&str> = packages.iter().map(String::as_str).collect();
        let _ = write!(
            step,
            " && \\\n        apk add \\\n        {}",
            names.join(" \\\n        ")
        );
    }
    step.push_str(" && \\\n        rm /etc/apk/cache");
    step.push_str(&refreshed_suffix(pin));
    vec![
        from_line(base, pin),
        "RUN mkdir -p /mnt/share /svc && adduser -D pontoon".to_owned(),
        step,
    ]
}

/// A Debian image's first instructions: its slim release, the `pontoon`
/// user (uid 1000, as Alpine's first user is), and the package step, which
/// upgrades the base's packages and installs `packages`. The stdlib init
/// runs on the image's own dash, coreutils and util-linux, so nothing is
/// added for it.
///
/// apt's package cache and lists are `BuildKit` cache mounts, kept out of the
/// image; the image's own `docker-clean` hook would empty the cache after
/// every install, so it goes. A layer's `run` that installs more runs
/// `apt-get update` first.
fn debian_head(base: &Base, pin: Option<&Pin>, packages: &BTreeSet<String>) -> Vec<String> {
    let mut step = "RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \\\n        \
                    --mount=type=cache,target=/var/lib/apt/lists,sharing=locked \\\n        \
                    rm -f /etc/apt/apt.conf.d/docker-clean && apt-get update && \\\n        \
                    DEBIAN_FRONTEND=noninteractive apt-get dist-upgrade -y --no-install-recommends"
        .to_owned();
    if !packages.is_empty() {
        let names: Vec<&str> = packages.iter().map(String::as_str).collect();
        let _ = write!(
            step,
            " && \\\n        DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \\\n        {}",
            names.join(" \\\n        ")
        );
    }
    step.push_str(&refreshed_suffix(pin));
    vec![
        from_line(base, pin),
        "RUN mkdir -p /mnt/share /svc && useradd -m -u 1000 -U -s /bin/sh pontoon".to_owned(),
        step,
    ]
}

/// Stable instructions come first for Docker's cache: packages, then run
/// commands, then configs, start scripts, and the rest (init, agent, binaries).
fn dockerfile(
    base: &Base,
    pin: Option<&Pin>,
    packages: &BTreeSet<String>,
    run: &[String],
    copies: &[Copy],
) -> String {
    let mut lines = match base {
        Base::Alpine(_) => alpine_head(base, pin, packages),
        Base::Debian(_) => debian_head(base, pin, packages),
    };
    lines.extend(run.iter().map(|cmd| format!("RUN {cmd}")));
    let group = |copy: &Copy| {
        if copy.src.starts_with("configs/") {
            0
        } else if copy.src.starts_with("services/") {
            1
        } else {
            2
        }
    };
    let mut ordered: Vec<&Copy> = copies.iter().collect();
    ordered.sort_by_key(|copy| group(copy));
    for copy in ordered {
        let chmod = if copy.executable { "--chmod=755 " } else { "" };
        lines.push(format!("COPY {chmod}{} {}", copy.src, copy.dest));
    }
    let mut text = lines.join("\n");
    text.push('\n');
    text
}

/// Expand `${VAR}` in a layer's `binary:` path from the shell, then `build.env`, and resolve it against `base`.
fn binary_path(
    raw: &str,
    base: &Path,
    env: &Environ,
    build_env: Option<&crate::yaml::Map>,
) -> Result<PathBuf> {
    let lookup = |name: &str| {
        env.get(name).map(str::to_owned).or_else(|| {
            build_env
                .and_then(|vars| vars.get(name))
                .and_then(Node::scalar_text)
                .map(str::to_owned)
        })
    };
    let mut unset = BTreeSet::new();
    let expanded = interpolate(raw, &lookup, Some(&mut unset))?;
    if let Some(name) = unset.first() {
        bail!("${{{name}}} is not set; set it in the shell or under build.env in pontoon.yml");
    }
    Ok(crate::paths::resolve(&base.join(expanded)))
}

/// What a layer's `binary:` puts in the image.
struct LayerBinary {
    /// The host file.
    path: PathBuf,
    /// Its name.
    file_name: String,
    /// Where the image has it.
    dest: String,
    /// The program pontoon builds to make it, if it is one.
    program: Option<&'static Program>,
}

impl LayerBinary {
    /// Resolve `binary`, `HOST_PATH -> /GUEST/PATH`, of the layer at `source`;
    /// a program pontoon builds is taken from `build_dir`.
    fn resolve(
        binary: &str,
        source: &LayerSource,
        build_dir: &Path,
        base: &Path,
        env: &Environ,
        build_env: Option<&crate::yaml::Map>,
    ) -> Result<Self> {
        let (src, dest) = split_binary(binary)?;
        let program = program_named(source, src);
        let path = if let Some(program) = program {
            build_dir.join(program.name)
        } else {
            let path = binary_path(src, base, env, build_env)?;
            if !path.is_file() {
                bail!("{} not found", path.display());
            }
            path
        };
        let file_name = path
            .file_name()
            .ok_or_else(|| anyhow!("{} names no file", path.display()))?
            .to_string_lossy()
            .into_owned();
        Ok(Self {
            path,
            file_name,
            dest: dest.to_owned(),
            program,
        })
    }
}

/// The program a stdlib layer's `binary:` names in place of a host path, if it names one.
fn program_named(source: &LayerSource, src: &str) -> Option<&'static Program> {
    matches!(source, LayerSource::Stdlib(_))
        .then(|| PROGRAMS.iter().find(|program| program.name == src))
        .flatten()
}

/// Split `HOST -> /GUEST` and check the guest side is an absolute path a Dockerfile line can hold.
fn split_binary(binary: &str) -> Result<(&str, &str)> {
    let shape = || {
        anyhow!(
            "binary must be `HOST_PATH -> /GUEST/PATH`, got {}",
            repr_str(binary)
        )
    };
    let (src, dest) = binary.split_once("->").ok_or_else(shape)?;
    let (src, dest) = (src.trim(), dest.trim());
    if src.is_empty()
        || !dest.starts_with('/')
        || dest.contains("->")
        || dest.chars().any(char::is_whitespace)
    {
        return Err(shape());
    }
    Ok((src, dest))
}

/// The packages pontoon adds for what `svc` asks of the guest: tmux, for
/// its boot windows, which run in the console's tmux session.
fn pontoon_packages(svc: &Map) -> BTreeSet<String> {
    (!crate::boot::windows(svc).is_empty())
        .then(|| "tmux".to_owned())
        .into_iter()
        .collect()
}

/// The file at `rel` in the layer `name` at `source`, which names it as a `kind`.
///
/// # Errors
/// A local layer has no such file, or a stdlib layer does not embed it.
fn layer_file(vm: &str, name: &str, source: &LayerSource, rel: &str, kind: &str) -> Result<Source> {
    match source {
        LayerSource::Local(dir) => {
            let path = dir.join(rel);
            if !path.is_file() {
                bail!("{vm}: layer {name}: {kind} {} not found", path.display());
            }
            Ok(Source::Host(path))
        }
        LayerSource::Stdlib(_) => source
            .embedded(rel)
            .map(Source::Embedded)
            .ok_or_else(|| anyhow!("{vm}: {} is not embedded", source.describe(rel))),
    }
}

/// The base `vm` builds on: the one its layers name in `pins` (base,
/// layer), else its service's, else `defaults`', else Alpine
/// [`DEFAULT_ALPINE`].
///
/// # Errors
/// Two layers name different bases, or the service names another than its layers.
fn base_of(compose: &Compose, vm: &str, svc: &Map, pins: &[(Base, String)]) -> Result<Base> {
    let pinned = pins.first();
    if let (Some((first, by)), Some((base, name))) = (
        pinned,
        pins.iter()
            .find(|(base, _)| Some(base) != pinned.map(|p| &p.0)),
    ) {
        bail!(
            "{vm}: layer {name} builds on {base}, but layer {by} on {first}; \
             a VM is built on one base, so they need separate VMs"
        );
    }
    let chosen = Base::named(svc);
    if let (Some(chosen), Some((base, by))) = (&chosen, pinned)
        && chosen != base
    {
        bail!(
            "{vm}: {} is {}, but its layer {by} builds on {base}",
            chosen.key(),
            chosen.release()
        );
    }
    Ok(pinned
        .map(|(base, _)| base.clone())
        .or(chosen)
        .or_else(|| Base::named(&compose.defaults))
        .unwrap_or_else(|| Base::Alpine(DEFAULT_ALPINE.to_owned())))
}

/// The layers `svc` names, in order.
fn layer_names(svc: &Map) -> Vec<String> {
    match svc.get("layers") {
        Some(Node::Seq(layers)) => layers.iter().map(Node::to_text).collect(),
        _ => Vec::new(),
    }
}

/// The context file that records what the binaries pontoon builds were built
/// from. No image gets it.
const EMBEDDED_SOURCES: &str = "embedded-sources";

/// A digest of the embedded sources of the guest agent and of each of
/// `programs`, a line each. The context holds the binaries a build left in
/// the build directory, which say nothing of the pontoon that will build
/// next; with this, a context of a pontoon whose sources differ is another
/// context, and its initrd out of date.
fn embedded_sources(programs: &[&'static Program]) -> Source {
    let mut text = format!("pontoon-agent {}\n", assets::digest(AGENT_CONTEXT));
    for program in programs {
        let _ = writeln!(text, "{} {}", program.name, assets::digest(program.context));
    }
    Source::Text(text)
}

/// Plan `vm`'s build context: every layer resolved, every file it copies found.
///
/// `agent` is the guest agent binary the context will copy in.
///
/// # Errors
/// An unknown VM, a layer that cannot be found or does not parse, or a file it names that does not exist.
pub fn plan(compose: &Compose, vm: &str, env: &Environ, agent: &Path) -> Result<BuildContext> {
    let svc = compose
        .services
        .get(vm)
        .and_then(Node::as_map)
        .ok_or_else(|| anyhow!("unknown VM {}", repr_str(vm)))?;
    let names = layer_names(svc);
    let build_env = compose
        .build
        .as_map()
        .and_then(|build| build.get("env"))
        .and_then(Node::as_map);

    let mut files = vec![
        ("init".to_owned(), compose.init()),
        (
            "pontoon-agent".to_owned(),
            Source::Host(agent.to_path_buf()),
        ),
    ];
    let mut copies = vec![
        Copy {
            src: "init".to_owned(),
            dest: "/init".to_owned(),
            executable: true,
        },
        Copy {
            src: "pontoon-agent".to_owned(),
            dest: AGENT_GUEST_PATH.to_owned(),
            executable: true,
        },
    ];
    let mut packages = pontoon_packages(svc);
    let mut run = Vec::new();
    let mut programs: Vec<&'static Program> = Vec::new();
    let build_dir = agent.parent().unwrap_or(agent);
    // Guest path → its copy; a later layer's file replaces an earlier one's.
    let mut by_dest: BTreeMap<String, (String, bool)> = BTreeMap::new();
    // Each base a layer builds on, with the layer.
    let mut pins: Vec<(Base, String)> = Vec::new();

    for name in &names {
        let source = LayerSource::find(&compose.base, name).with_context(|| vm.to_owned())?;
        let layer: Layer = source
            .load()
            .with_context(|| format!("{vm}: layer {name}"))?;
        if let Some(base) = layer.base {
            pins.push((base, name.clone()));
        }
        packages.extend(layer.packages);
        for rel in &layer.sources {
            files.push((
                format!("sources/{name}/{rel}"),
                layer_file(vm, name, &source, rel, "source")?,
            ));
        }
        run.extend(layer.run.into_iter().map(|cmd| {
            if layer.sources.is_empty() {
                cmd
            } else {
                format!("--mount=type=bind,source=sources/{name},target={SOURCES_MOUNT},rw {cmd}")
            }
        }));
        for conf in &layer.configs {
            let ctx_rel = format!("configs/{name}/{conf}");
            files.push((
                ctx_rel.clone(),
                layer_file(vm, name, &source, conf, "config")?,
            ));
            by_dest.insert(format!("/{conf}"), (ctx_rel, false));
        }
        if let Some(start) = &layer.start {
            let ctx_rel = format!("services/{name}/start.sh");
            files.push((ctx_rel.clone(), Source::Text(format!("#!/bin/sh\n{start}"))));
            by_dest.insert(format!("/svc/{name}/start.sh"), (ctx_rel, true));
        }
        if let Some(binary) = &layer.binary {
            let found =
                LayerBinary::resolve(binary, &source, build_dir, &compose.base, env, build_env)
                    .with_context(|| format!("{vm}: layer {name}: binary"))?;
            if let Some(program) = found.program
                && !programs.contains(&program)
            {
                programs.push(program);
            }
            let ctx_rel = format!("binaries/{name}/{}", found.file_name);
            files.push((ctx_rel.clone(), Source::Host(found.path)));
            by_dest.insert(found.dest, (ctx_rel, true));
        }
    }
    copies.extend(by_dest.into_iter().map(|(dest, (src, executable))| Copy {
        src,
        dest,
        executable,
    }));
    files.push((EMBEDDED_SOURCES.to_owned(), embedded_sources(&programs)));
    let base = base_of(compose, vm, svc, &pins)?;
    let locked = crate::imagelock::read(build_dir);
    Ok(BuildContext {
        dockerfile: dockerfile(&base, locked.get(&base.image()), &packages, &run, &copies),
        files,
        programs,
        base,
    })
}

impl BuildContext {
    /// Write the context into `dir`, emptied first.
    ///
    /// # Errors
    /// A file cannot be copied or written.
    pub fn write(&self, dir: &Path) -> Result<()> {
        remove_dir(dir)?;
        std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
        for (rel, source) in &self.files {
            let dest = dir.join(rel);
            if let Some(parent) = dest.parent() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("cannot create {}", parent.display()))?;
            }
            match source {
                Source::Embedded(asset) => asset.write_to(&dest)?,
                Source::Host(path) => {
                    std::fs::copy(path, &dest).with_context(|| {
                        format!("cannot copy {} to {}", path.display(), dest.display())
                    })?;
                }
                Source::Text(text) => std::fs::write(&dest, text)
                    .with_context(|| format!("cannot write {}", dest.display()))?,
            }
        }
        std::fs::write(dir.join("Dockerfile"), &self.dockerfile)
            .with_context(|| format!("cannot write {}", dir.join("Dockerfile").display()))
    }
}

impl BuildContext {
    /// Whether `dir`, the context the last build wrote, differs from this
    /// one: a file or the Dockerfile changed, appeared or went, or a file
    /// copied with its mode has another.
    #[must_use]
    pub fn differs_from(&self, dir: &Path) -> bool {
        let same =
            |rel: &str, want: &[u8]| std::fs::read(dir.join(rel)).is_ok_and(|got| got == want);
        let mode = |path: &Path| {
            std::fs::metadata(path)
                .ok()
                .map(|meta| meta.mode() & 0o7777)
        };
        if !same("Dockerfile", self.dockerfile.as_bytes()) {
            return true;
        }
        for (rel, source) in &self.files {
            let matches = match source {
                Source::Embedded(asset) => same(rel, asset.data),
                Source::Text(text) => same(rel, text.as_bytes()),
                Source::Host(path) => {
                    mode(path) == mode(&dir.join(rel))
                        && std::fs::read(path).is_ok_and(|want| same(rel, &want))
                }
            };
            if !matches {
                return true;
            }
        }
        count_files(dir) != self.files.len() + 1
    }
}

/// The regular files under `dir`, at any depth.
fn count_files(dir: &Path) -> usize {
    std::fs::read_dir(dir).map_or(0, |entries| {
        entries
            .filter_map(Result::ok)
            .map(|entry| match entry.file_type() {
                Ok(kind) if kind.is_dir() => count_files(&entry.path()),
                Ok(kind) if kind.is_file() => 1,
                _ => 0,
            })
            .sum()
    })
}

/// The context `vm`'s initrd was built from, kept to tell when a build
/// would make another.
fn context_dir(build_dir: &Path, vm: &str) -> PathBuf {
    build_dir.join(format!("ctx-{vm}"))
}

/// The context a build of `vm` under way works from. It takes
/// [`context_dir`]'s place only once the initrd built from it is in place,
/// so while it is there the initrd is not known to match either.
fn building_dir(build_dir: &Path, vm: &str) -> PathBuf {
    build_dir.join(format!("ctx-{vm}.building"))
}

/// Of `vms`, those whose initrd is missing, or was built from a context
/// other than the one a build would make now: a layer, `boot:` or
/// pontoon's own init changed since, or a build of it never finished. An
/// initrd whose context is gone is taken as current.
///
/// # Errors
/// A VM's context cannot be planned.
pub fn unbuilt(compose: &Compose, vms: &[String], env: &Environ) -> Result<Vec<String>> {
    let build_dir = build_dir(compose);
    let agent = build_dir.join("pontoon-agent");
    let mut unbuilt = Vec::new();
    for vm in vms {
        let context = context_dir(&build_dir, vm);
        // A disk-root VM's image is beside its boot initrd; a RAM-root VM has none.
        let disk = compose
            .services
            .get(vm)
            .and_then(Node::as_map)
            .is_some_and(crate::diskroot::of);
        let initrd = initrd_path(compose, vm);
        let stale = !initrd.is_file()
            || !is_padded(&initrd)
            || crate::diskroot::image_path(compose, vm).is_file() != disk
            || building_dir(&build_dir, vm).exists()
            || (context.is_dir() && plan(compose, vm, env, &agent)?.differs_from(&context));
        if stale {
            unbuilt.push(vm.clone());
        }
    }
    Ok(unbuilt)
}

/// The file in a build directory whose `flock` a build of it holds.
const BUILD_LOCK: &str = "build.lock";

/// An exclusive `flock` on a directory's [`BUILD_LOCK`], released when
/// dropped, or when the process ends however it ends.
#[derive(Debug)]
pub struct BuildLock {
    _file: File,
}

impl BuildLock {
    /// Take the lock of `dir`, which exists, waiting while another process
    /// holds it, with a line on `status` from `verb` to say so.
    ///
    /// # Errors
    /// The lock file cannot be opened or locked.
    pub fn take(dir: &Path, verb: &str, status: &mut impl Write) -> Result<Self> {
        let path = dir.join(BUILD_LOCK);
        // Close-on-exec, so no docker or gzip started under the lock holds
        // it past this process.
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .custom_flags(libc::O_CLOEXEC)
            .open(&path)
            .with_context(|| format!("cannot open {}", path.display()))?;
        let mut how = libc::LOCK_EX | libc::LOCK_NB;
        // SAFETY: flock on a descriptor this function owns.
        while unsafe { libc::flock(file.as_raw_fd(), how) } != 0 {
            let error = std::io::Error::last_os_error();
            match error.kind() {
                std::io::ErrorKind::WouldBlock => {
                    writeln!(
                        status,
                        "{verb}: another pontoon is building in {}; waiting for it",
                        dir.display()
                    )?;
                    how = libc::LOCK_EX;
                }
                std::io::ErrorKind::Interrupted => {}
                _ => return Err(error).with_context(|| format!("cannot lock {}", path.display())),
            }
        }
        Ok(Self { _file: file })
    }

    /// Whether a build holds the lock of `dir` now.
    #[must_use]
    pub fn held(dir: &Path) -> bool {
        let Ok(file) = File::open(dir.join(BUILD_LOCK)) else {
            return false;
        };
        // SAFETY: flock on a descriptor this function owns.
        let taken = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0;
        !taken && std::io::Error::last_os_error().kind() == std::io::ErrorKind::WouldBlock
    }
}

fn remove_dir(dir: &Path) -> Result<()> {
    match std::fs::remove_dir_all(dir) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            Err(error).with_context(|| format!("cannot remove {}", dir.display()))
        }
        _ => Ok(()),
    }
}

/// A directory removed, with everything in it, when dropped.
#[derive(Debug)]
pub struct TempDir(PathBuf);

impl TempDir {
    /// A new, empty directory `<parent>/<prefix><random>`.
    ///
    /// # Errors
    /// It cannot be created.
    pub fn new(parent: &Path, prefix: &str) -> Result<Self> {
        let path = parent.join(format!("{prefix}{}", crate::random::hex::<6>()?));
        std::fs::create_dir(&path).with_context(|| format!("cannot create {}", path.display()))?;
        Ok(Self(path))
    }

    /// The directory.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Run a command to completion, its output sent to stderr as status.
fn run_status(command: &mut Command) -> Result<()> {
    let program = command.get_program().to_string_lossy().into_owned();
    let status = command
        .stdin(Stdio::null())
        .stdout(std::io::stderr())
        .status()
        .with_context(|| format!("cannot run {program}"))?;
    if !status.success() {
        bail!("`{}` failed ({status})", shown(command));
    }
    Ok(())
}

fn shown(command: &Command) -> String {
    std::iter::once(command.get_program())
        .chain(command.get_args())
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join(" ")
}

/// `docker build --output <output> <context>`, with any extra arguments before them.
///
/// # Errors
/// Docker cannot run or the build fails.
pub fn docker_build(extra: &[&str], output: &str, context: &Path) -> Result<()> {
    let mut command = Command::new("docker");
    command
        .arg("build")
        .args(extra)
        .arg("--output")
        .arg(output)
        .arg(context);
    run_status(&mut command)
}

/// The `--output` of a build exported as files into `dir`.
#[must_use]
pub fn local_output(dir: &Path) -> String {
    format!("type=local,dest={}", dir.display())
}

/// Build the guest exec agent from its embedded source into `build_dir/pontoon-agent`. Docker caches it after once.
///
/// # Errors
/// The build fails or its output is missing.
pub fn build_agent(build_dir: &Path) -> Result<PathBuf> {
    build_embedded(
        build_dir,
        &Program {
            name: "pontoon-agent",
            context: AGENT_CONTEXT,
        },
    )
    .context("building the guest agent")
}

/// Build `program` from its embedded source into `build_dir`. Docker caches it after once.
///
/// # Errors
/// The build fails or its output is missing.
pub fn build_embedded(build_dir: &Path, program: &Program) -> Result<PathBuf> {
    let work = TempDir::new(build_dir, &format!(".build-{}-", program.name))?;
    let context = work.path().join("context");
    let out = work.path().join("out");
    assets::materialise(program.context, &context)?;
    docker_build(&["-q"], &local_output(&out), &context)?;
    let built = build_dir.join(program.name);
    std::fs::rename(out.join(program.name), &built).with_context(|| {
        format!(
            "the build of {} left no {}",
            program.name,
            out.join(program.name).display()
        )
    })?;
    Ok(built)
}

/// Pack the rootfs tar `rootfs` into a gzip-compressed newc cpio at `initrd`, owners and modes as the image has them.
///
/// # Errors
/// The tar cannot be read or repacked, or gzip cannot start or fails.
pub fn pack_initrd(rootfs: &Path, initrd: &Path) -> Result<()> {
    let mut tar = std::io::BufReader::new(
        File::open(rootfs).with_context(|| format!("cannot open {}", rootfs.display()))?,
    );
    let out =
        File::create(initrd).with_context(|| format!("cannot create {}", initrd.display()))?;
    let mut gzip = Command::new("gzip")
        .arg("-1")
        .stdin(Stdio::piped())
        .stdout(out)
        .spawn()
        .context("cannot run gzip")?;
    let stdin = gzip.stdin.take().context("gzip has no stdin")?;
    let mut writer = std::io::BufWriter::new(stdin);
    let written = crate::newc::tar_to_newc(&mut tar, &mut writer)
        .and_then(|()| writer.flush().map_err(Into::into));
    // Closes gzip's input, so it finishes rather than waits.
    drop(writer);
    let status = gzip.wait().context("gzip")?;
    // gzip failing explains a write that failed under it.
    if !status.success() {
        bail!("packing {}: gzip failed ({status})", initrd.display());
    }
    written.with_context(|| format!("packing {} into {}", rootfs.display(), initrd.display()))?;
    pad_initrd(initrd)
}

/// Pack a VM's rootfs tar: for a disk root, its EROFS image and the boot
/// initrd of the agent alone; otherwise the initrd of the whole rootfs, and
/// no image left from an earlier disk root.
fn pack_vm(
    build_dir: &Path,
    rootfs: &Path,
    disk: bool,
    initrd: &Path,
    root_image: &Path,
    agent: &Path,
) -> Result<()> {
    if disk {
        crate::diskroot::build_image(build_dir, rootfs, root_image)
            .context("the disk root image")?;
        crate::diskroot::write_boot_initrd(agent, initrd)?;
    } else {
        let mut partial = initrd.as_os_str().to_owned();
        partial.push(".partial");
        let partial = PathBuf::from(partial);
        let packed = pack_initrd(rootfs, &partial).and_then(|()| {
            std::fs::rename(&partial, initrd)
                .with_context(|| format!("cannot move {} into place", partial.display()))
        });
        if packed.is_err() {
            let _ = std::fs::remove_file(&partial);
        }
        packed?;
        match std::fs::remove_file(root_image) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                return Err(error)
                    .with_context(|| format!("cannot remove {}", root_image.display()));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Pin the base images of `contexts` in the build directory's lock: those
/// not yet pinned, or, with `refresh`, every one, to the digest each
/// resolves to now. Whether the lock changed.
///
/// # Errors
/// With `refresh`, a base whose digest cannot be resolved; without, an
/// unpinned base stays unpinned, with a warning.
fn pin_bases(
    build_dir: &Path,
    contexts: &[(&str, BuildContext)],
    refresh: bool,
    status: &mut impl Write,
) -> Result<bool> {
    let mut pins = crate::imagelock::read(build_dir);
    let images: BTreeSet<String> = contexts
        .iter()
        .map(|(_, context)| context.base.image())
        .collect();
    let now = crate::imagelock::now();
    let mut changed = false;
    for image in images {
        if !refresh && pins.contains_key(&image) {
            continue;
        }
        match crate::imagelock::resolve(&image) {
            Ok(digest) => {
                let short = digest.trim_start_matches("sha256:").get(..12).unwrap_or("");
                writeln!(status, "build: {image} is {short}, packages refreshed now")?;
                pins.insert(
                    image,
                    Pin {
                        digest,
                        refreshed: now,
                    },
                );
                changed = true;
            }
            Err(error) if refresh => return Err(error),
            Err(error) => writeln!(
                status,
                "build: warning: {error:#}; building from the unpinned {image}"
            )?,
        }
    }
    if changed {
        crate::imagelock::write(build_dir, &pins)?;
    }
    Ok(changed)
}

/// A digest of the installed-package database in the rootfs tar at `rootfs`:
/// dpkg's on Debian, apk's on Alpine.
fn packages_digest(rootfs: &Path) -> Option<String> {
    use sha2::Digest as _;
    let mut tar = std::io::BufReader::new(File::open(rootfs).ok()?);
    let data = ["var/lib/dpkg/status", "lib/apk/db/installed"]
        .iter()
        .find_map(|path| {
            std::io::Seek::rewind(&mut tar).ok()?;
            crate::newc::read_file(&mut tar, path).ok().flatten()
        })?;
    let hash = sha2::Sha256::digest(&data);
    Some(hash.iter().fold(String::new(), |mut hex, byte| {
        let _ = write!(hex, "{byte:02x}");
        hex
    }))
}

/// Build the initrds of `vms` (every VM when empty), writing status to
/// `status`. With `refresh`, their base images are resolved again and
/// their packages upgraded against current indexes, rather than reused
/// from the lock and Docker's cache.
///
/// Every VM's layers and files are checked before anything is built. One
/// process builds in a project's build directory at a time; another waits.
///
/// # Errors
/// An unknown VM, a layer or file that cannot be used, or a build step failing.
pub fn build(
    compose: &Compose,
    vms: &[String],
    env: &Environ,
    refresh: bool,
    status: &mut impl Write,
) -> Result<()> {
    let _lock = lock_build_dir(compose, status)?;
    build_locked(compose, vms, env, refresh, status)
}

/// Build the initrds of those of `vms` that [`unbuilt`] names once no other
/// process is building: a build waited for may have built them.
///
/// # Errors
/// As [`build`].
pub fn build_unbuilt(
    compose: &Compose,
    vms: &[String],
    env: &Environ,
    status: &mut impl Write,
) -> Result<()> {
    let _lock = lock_build_dir(compose, status)?;
    let unbuilt = unbuilt(compose, vms, env)?;
    if unbuilt.is_empty() {
        return Ok(());
    }
    build_locked(compose, &unbuilt, env, false, status)
}

/// The project's build directory, made if need be, locked.
fn lock_build_dir(compose: &Compose, status: &mut impl Write) -> Result<BuildLock> {
    let build_dir = build_dir(compose);
    std::fs::create_dir_all(&build_dir)
        .with_context(|| format!("cannot create {}", build_dir.display()))?;
    BuildLock::take(&build_dir, "build", status)
}

/// [`build`], by the holder of the build directory's lock.
fn build_locked(
    compose: &Compose,
    vms: &[String],
    env: &Environ,
    refresh: bool,
    status: &mut impl Write,
) -> Result<()> {
    let build_dir = build_dir(compose);
    let agent = build_dir.join("pontoon-agent");
    let targets: Vec<String> = if vms.is_empty() {
        compose.service_names().map(str::to_owned).collect()
    } else {
        vms.to_vec()
    };
    let plan_all = || {
        targets
            .iter()
            .map(|vm| Ok((vm.as_str(), plan(compose, vm, env, &agent)?)))
            .collect::<Result<Vec<_>>>()
    };
    let mut contexts = plan_all()?;
    if contexts.is_empty() {
        return Ok(());
    }
    if pin_bases(&build_dir, &contexts, refresh, status)? {
        contexts = plan_all()?;
    }
    writeln!(status, "build: guest agent")?;
    build_agent(&build_dir)?;
    let mut programs: Vec<&Program> = Vec::new();
    for (_, context) in &contexts {
        for program in &context.programs {
            if !programs.contains(program) {
                programs.push(program);
            }
        }
    }
    for program in programs {
        writeln!(status, "build: {}", program.name)?;
        build_embedded(&build_dir, program)
            .with_context(|| format!("building {}", program.name))?;
    }

    for (vm, context) in &contexts {
        let names = compose
            .services
            .get(vm)
            .and_then(Node::as_map)
            .map_or_else(Vec::new, layer_names);
        writeln!(status, "build: [{vm}] layers {}", names.join(", "))?;
        let ctx_dir = building_dir(&build_dir, vm);
        context.write(&ctx_dir)?;
        // A tar, not a local export: that drops every owner, and adds the
        // image's files without pruning a dropped layer's.
        let rootfs = build_dir.join(format!("rootfs-{vm}.tar"));
        docker_build(
            &[],
            &format!("type=tar,dest={}", rootfs.display()),
            &ctx_dir,
        )
        .with_context(|| format!("{vm}: image build"))?;
        let initrd = initrd_path(compose, vm);
        let root_image = crate::diskroot::image_path(compose, vm);
        let disk = compose
            .services
            .get(vm)
            .and_then(Node::as_map)
            .is_some_and(crate::diskroot::of);
        pack_vm(&build_dir, &rootfs, disk, &initrd, &root_image, &agent)
            .with_context(|| format!("{vm}: packing"))?;
        let image = context.base.image();
        let record = Record {
            pin: crate::imagelock::read(&build_dir).remove(&image),
            base: image,
            built: crate::imagelock::now(),
            packages: packages_digest(&rootfs),
        };
        let previous = Record::read(&build_dir, vm).and_then(|record| record.packages);
        record.write(&build_dir, vm)?;
        // Last, and the old context first: a build that stops anywhere
        // before the rename leaves the context being built, on which the
        // VM is out of date.
        let built_from = context_dir(&build_dir, vm);
        remove_dir(&built_from)?;
        std::fs::rename(&ctx_dir, &built_from)
            .with_context(|| format!("cannot move {} into place", ctx_dir.display()))?;
        let shown = if disk { &root_image } else { &initrd };
        let size_kb = std::fs::metadata(shown).map_or(0, |meta| meta.len() / 1024);
        let packages = match (&previous, &record.packages) {
            (Some(before), Some(after)) if before == after => ", packages unchanged",
            (Some(_), Some(_)) => ", packages changed",
            _ => "",
        };
        writeln!(
            status,
            "  [{vm}] → {} ({size_kb} KB{packages})",
            shown.display()
        )?;
    }
    writeln!(status, "build: done")?;
    Ok(())
}
