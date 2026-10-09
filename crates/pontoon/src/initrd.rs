//! `pontoon build`: compose each VM's layers into a Docker build, export its rootfs, and pack it as an initrd.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use anyhow::{Context, Result, anyhow, bail};

use crate::assets::{self, AGENT_CONTEXT, Asset, STDLIB_INIT};
use crate::compose::Compose;
use crate::environ::Environ;
use crate::interpolate::interpolate;
use crate::layers::{Layer, LayerSource};
use crate::yaml::{Node, py_repr_str};

/// Where every initrd carries the guest exec agent; the stdlib init starts it.
pub const AGENT_GUEST_PATH: &str = "/sbin/pontoon-agent";
/// The Alpine release images build on unless `defaults.alpine` names another.
pub const DEFAULT_ALPINE: &str = "3.21";

/// Where `pontoon build` writes its contexts, rootfs trees and initrds.
#[must_use]
pub fn build_dir(compose: &Compose) -> PathBuf {
    compose.base.join("vm").join("build")
}

/// The initrd `pontoon build` makes for `vm`, which `up` boots.
#[must_use]
pub fn initrd_path(compose: &Compose, vm: &str) -> PathBuf {
    build_dir(compose).join(format!("initrd-{vm}.gz"))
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
}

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

fn stdlib_init() -> &'static Asset {
    // INVARIANT: build.rs embeds the whole stdlib profile, init.sh included.
    assets::get(STDLIB_INIT).expect("the stdlib init is embedded")
}

/// The Dockerfile for these packages, run commands and copies.
///
/// Stable instructions come first for Docker's cache: packages, then run
/// commands, then configs, start scripts, and the rest (init, agent, binaries).
fn dockerfile(
    alpine: &str,
    packages: &BTreeSet<String>,
    run: &[String],
    copies: &[Copy],
) -> String {
    let mut lines = vec![
        format!("FROM alpine:{alpine}"),
        "RUN mkdir -p /mnt/share /svc && adduser -D pontoon".to_owned(),
    ];
    if !packages.is_empty() {
        let names: Vec<&str> = packages.iter().map(String::as_str).collect();
        // A BuildKit cache mount rather than --no-cache: apk otherwise fetches
        // both APKINDEX files for every VM. The cache stays out of the image.
        lines.push(format!(
            "RUN --mount=type=cache,target=/var/cache/apk,sharing=locked \\\n        \
             apk add --cache-dir=/var/cache/apk \\\n        {}",
            names.join(" \\\n        ")
        ));
    }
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

/// Split `HOST -> /GUEST` and check the guest side is an absolute path a Dockerfile line can hold.
fn split_binary(binary: &str) -> Result<(&str, &str)> {
    let shape = || {
        anyhow!(
            "binary must be `HOST_PATH -> /GUEST/PATH`, got {}",
            py_repr_str(binary)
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
        .ok_or_else(|| anyhow!("unknown VM {}", py_repr_str(vm)))?;
    let names: Vec<String> = match svc.get("layers") {
        Some(Node::Seq(layers)) => layers.iter().map(Node::py_str).collect(),
        _ => Vec::new(),
    };
    let build_env = compose
        .build
        .as_map()
        .and_then(|build| build.get("env"))
        .and_then(Node::as_map);

    let mut files = vec![
        ("init".to_owned(), resolve_init(&compose.base)),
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
    let mut packages = BTreeSet::new();
    let mut run = Vec::new();
    // Guest path → its copy; a later layer's file replaces an earlier one's.
    let mut by_dest: BTreeMap<String, (String, bool)> = BTreeMap::new();

    for name in &names {
        let source = LayerSource::find(&compose.base, name).with_context(|| vm.to_owned())?;
        let layer: Layer = source
            .load()
            .with_context(|| format!("{vm}: layer {name}"))?;
        packages.extend(layer.packages);
        run.extend(layer.run);
        for conf in &layer.configs {
            let ctx_rel = format!("configs/{name}/{conf}");
            let file = match &source {
                LayerSource::Local(dir) => {
                    let path = dir.join(conf);
                    if !path.is_file() {
                        bail!("{vm}: layer {name}: config {} not found", path.display());
                    }
                    Source::Host(path)
                }
                LayerSource::Stdlib(_) => {
                    Source::Embedded(source.embedded(conf).ok_or_else(|| {
                        anyhow!("{vm}: {} is not embedded", source.describe(conf))
                    })?)
                }
            };
            files.push((ctx_rel.clone(), file));
            by_dest.insert(format!("/{conf}"), (ctx_rel, false));
        }
        if let Some(start) = &layer.start {
            let ctx_rel = format!("services/{name}/start.sh");
            files.push((ctx_rel.clone(), Source::Text(format!("#!/bin/sh\n{start}"))));
            by_dest.insert(format!("/svc/{name}/start.sh"), (ctx_rel, true));
        }
        if let Some(binary) = &layer.binary {
            let context = || format!("{vm}: layer {name}: binary");
            let (src, dest) = split_binary(binary).with_context(context)?;
            let path = binary_path(src, &compose.base, env, build_env).with_context(context)?;
            if !path.is_file() {
                bail!("{}: {} not found", context(), path.display());
            }
            let file_name = path
                .file_name()
                .ok_or_else(|| anyhow!("{}: {} names no file", context(), path.display()))?
                .to_string_lossy();
            let ctx_rel = format!("binaries/{name}/{file_name}");
            files.push((ctx_rel.clone(), Source::Host(path.clone())));
            by_dest.insert(dest.to_owned(), (ctx_rel, true));
        }
    }
    copies.extend(by_dest.into_iter().map(|(dest, (src, executable))| Copy {
        src,
        dest,
        executable,
    }));
    let alpine = compose
        .defaults
        .get("alpine")
        .and_then(Node::as_str)
        .unwrap_or(DEFAULT_ALPINE);
    Ok(BuildContext {
        dockerfile: dockerfile(alpine, &packages, &run, &copies),
        files,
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

/// `docker build --output type=local,dest=<out> <context>`, with any extra arguments before them.
///
/// # Errors
/// Docker cannot run or the build fails.
pub fn docker_build(extra: &[&str], out: &Path, context: &Path) -> Result<()> {
    let mut command = Command::new("docker");
    command
        .arg("build")
        .args(extra)
        .arg("--output")
        .arg(format!("type=local,dest={}", out.display()))
        .arg(context);
    run_status(&mut command)
}

/// Build the guest exec agent from its embedded source into `build_dir/pontoon-agent`. Docker caches it after once.
///
/// # Errors
/// The build fails or its output is missing.
pub fn build_agent(build_dir: &Path) -> Result<PathBuf> {
    let work = TempDir::new(build_dir, ".build-agent-")?;
    let context = work.path().join("context");
    let out = work.path().join("out");
    assets::materialise(AGENT_CONTEXT, &context)?;
    docker_build(&["-q"], &out, &context).context("building the guest agent")?;
    let agent = build_dir.join("pontoon-agent");
    std::fs::rename(out.join("pontoon-agent"), &agent).with_context(|| {
        format!(
            "the agent build left no {}",
            out.join("pontoon-agent").display()
        )
    })?;
    Ok(agent)
}

/// Pack `rootfs` into a gzip-compressed newc cpio at `initrd`, every file owned by root.
///
/// As `find . | cpio -o -H newc --owner 0:0 | gzip -1`, every stage's exit status checked.
///
/// # Errors
/// A stage cannot start or fails.
pub fn pack_initrd(rootfs: &Path, initrd: &Path) -> Result<()> {
    let out =
        File::create(initrd).with_context(|| format!("cannot create {}", initrd.display()))?;
    let mut stages = Vec::new();
    let spawned = spawn_pack(rootfs, out, &mut stages);
    let mut failures = Vec::new();
    for (name, mut child) in stages {
        match child.wait() {
            Ok(status) if status.success() => {}
            Ok(status) => failures.push(format!("{name} failed ({status})")),
            Err(error) => failures.push(format!("{name}: {error}")),
        }
    }
    spawned.with_context(|| format!("packing {}", initrd.display()))?;
    if let Some(first) = failures.first() {
        bail!("packing {}: {first}", initrd.display());
    }
    Ok(())
}

/// Start the pack pipeline's stages into `stages`.
///
/// Each `Command` is a temporary, so the parent keeps no pipe end: a stage
/// whose reader exits gets EPIPE rather than blocking on a full pipe.
fn spawn_pack(rootfs: &Path, out: File, stages: &mut Vec<(&'static str, Child)>) -> Result<()> {
    let mut find = Command::new("find")
        .arg(".")
        .current_dir(rootfs)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .context("cannot run find")?;
    let find_out = find.stdout.take().context("find has no stdout")?;
    stages.push(("find", find));
    let mut cpio = Command::new("cpio")
        .args(["-o", "-H", "newc", "--quiet", "--owner", "0:0"])
        .current_dir(rootfs)
        .stdin(find_out)
        .stdout(Stdio::piped())
        .spawn()
        .context("cannot run cpio")?;
    let cpio_out = cpio.stdout.take().context("cpio has no stdout")?;
    stages.push(("cpio", cpio));
    let gzip = Command::new("gzip")
        .arg("-1")
        .stdin(cpio_out)
        .stdout(out)
        .spawn()
        .context("cannot run gzip")?;
    stages.push(("gzip", gzip));
    Ok(())
}

/// Build the initrds of `vms` (every VM when empty), writing status to `status`.
///
/// Every VM's layers and files are checked before anything is built.
///
/// # Errors
/// An unknown VM, a layer or file that cannot be used, or a build step failing.
pub fn build(
    compose: &Compose,
    vms: &[String],
    env: &Environ,
    status: &mut impl Write,
) -> Result<()> {
    let build_dir = build_dir(compose);
    let agent = build_dir.join("pontoon-agent");
    let targets: Vec<String> = if vms.is_empty() {
        compose.service_names().map(str::to_owned).collect()
    } else {
        vms.to_vec()
    };
    let contexts = targets
        .iter()
        .map(|vm| Ok((vm.as_str(), plan(compose, vm, env, &agent)?)))
        .collect::<Result<Vec<_>>>()?;
    if contexts.is_empty() {
        return Ok(());
    }
    std::fs::create_dir_all(&build_dir)
        .with_context(|| format!("cannot create {}", build_dir.display()))?;
    writeln!(status, "build: guest agent")?;
    build_agent(&build_dir)?;

    for (vm, context) in &contexts {
        let names: Vec<String> = compose
            .services
            .get(vm)
            .and_then(Node::as_map)
            .and_then(|svc| svc.get("layers"))
            .and_then(|layers| match layers {
                Node::Seq(items) => Some(items.iter().map(Node::py_str).collect()),
                _ => None,
            })
            .unwrap_or_default();
        writeln!(status, "build: [{vm}] layers {}", names.join(", "))?;
        let ctx_dir = build_dir.join(format!("ctx-{vm}"));
        context.write(&ctx_dir)?;
        // A local export adds the image's files but never prunes old ones, so
        // a dropped layer's files would otherwise stay in the initrd.
        let rootfs = build_dir.join(format!("rootfs-{vm}"));
        remove_dir(&rootfs)?;
        docker_build(&[], &rootfs, &ctx_dir).with_context(|| format!("{vm}: image build"))?;
        // The export leaves the tree's root 0700; the guest's / must be 0755.
        assets::set_mode(&rootfs, 0o755)?;
        let initrd = initrd_path(compose, vm);
        let partial = build_dir.join(format!(".initrd-{vm}.gz.partial"));
        let packed = pack_initrd(&rootfs, &partial).and_then(|()| {
            std::fs::rename(&partial, &initrd)
                .with_context(|| format!("cannot move {} into place", partial.display()))
        });
        if packed.is_err() {
            let _ = std::fs::remove_file(&partial);
        }
        packed?;
        let size_kb = std::fs::metadata(&initrd).map_or(0, |meta| meta.len() / 1024);
        writeln!(status, "  [{vm}] → {} ({size_kb} KB)", initrd.display())?;
    }
    writeln!(status, "build: done")?;
    Ok(())
}
