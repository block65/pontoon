//! The host's own configuration, `$XDG_CONFIG_HOME/pontoon/config.yml`: the
//! secrets the host holds, the profiles that grant them to projects, the
//! project definitions it keeps, and the directories it maps to them.
//!
//! A project names the secrets it wants; only a profile grants one, and only
//! the host selects a profile: a directory mapping's `profile`, or else
//! `PONTOON_PROFILE`. Nothing a project contains (`pontoon.yml`, `.env`, `-f`)
//! can define a secret's source, select a profile or map a directory.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, anyhow, bail};

use crate::environ::Environ;
use crate::environment::is_exportable;
use crate::export::{self, Export};
use crate::paths::{
    config_root, expand_home, has_dot_component, owner_home, owner_uid, resolve, valid_name,
};
use crate::project::normalize_name;
use crate::yaml::{self, Map, Node, repr_str};

/// The variable selecting the profile whose grants apply outside a mapped directory.
pub const ENV_PROFILE: &str = "PONTOON_PROFILE";
/// The configuration file's name in pontoon's configuration directory.
pub const FILE_NAME: &str = "config.yml";

const TOP_KEYS: [&str; 5] = ["version", "secrets", "profiles", "projects", "directories"];
const SOURCES: [&str; 3] = ["keychain", "file", "environment"];
const PROFILE_KEYS: [&str; 2] = ["grants", "attachments"];
const GRANT_KEYS: [&str; 1] = ["secret"];
const MAPPING_KEYS: [&str; 4] = ["project", "instance", "profile", "inputs"];
const INPUT_TYPES: [&str; 1] = ["directory"];

/// Where a secret's bytes come from on the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// A Secret Service item matching these attributes and `application=pontoon`.
    Keychain(Vec<(String, String)>),
    /// A file, by absolute path.
    File(PathBuf),
    /// A variable in pontoon's own environment.
    Environment(String),
}

impl Source {
    /// The source's kind, as `config.yml` names it.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Keychain(_) => "keychain",
            Self::File(_) => "file",
            Self::Environment(_) => "environment",
        }
    }
}

/// One secret a profile grants: the host secret that fills a name a project asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    /// The secret's name in `config.yml`.
    pub secret: String,
    /// Where its bytes come from.
    pub source: Source,
}

/// What the selected profile grants, by the names projects ask for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Grants {
    /// The configuration file the profile was read from; none when no profile is selected.
    pub config: Option<PathBuf>,
    /// The selected profile, if any.
    pub profile: Option<String>,
    /// The mapped directory that selected the profile, if a mapping did.
    pub directory: Option<PathBuf>,
    secrets: BTreeMap<String, Grant>,
    attachments: BTreeMap<String, AttachmentGrant>,
}

/// What the selected profile grants a consumer of one export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachmentGrant {
    /// Each of the export's credentials the consumer may use, and the secret bound to it.
    pub bindings: BTreeMap<String, Grant>,
    /// What the export's proxy logs of the consumer's requests.
    pub access_log: export::AccessLogGrant,
}

impl Grants {
    /// The grants of the profile `PONTOON_PROFILE` selects; none when it is unset or empty.
    ///
    /// # Errors
    /// A profile is selected and the configuration file is missing, unsafe,
    /// malformed, or has no such profile.
    pub fn resolve(env: &Environ) -> Result<Self> {
        // Without a profile, nothing here needs a home directory.
        let Some(profile) = env.non_empty(ENV_PROFILE) else {
            return Ok(Self::default());
        };
        let config = config_root(env)?.join(FILE_NAME);
        let Some(text) = read_private(&config, owner_uid(env))? else {
            bail!(
                "{ENV_PROFILE} selects a profile, but {} does not exist",
                config.display()
            );
        };
        Self::from_text(&text, &config, owner_home(env).as_deref(), profile)
    }

    /// The grants of `profile` in configuration text read from `config`, `~`
    /// in it meaning `home`.
    ///
    /// # Errors
    /// The text does not validate, or has no such profile.
    pub fn from_text(
        text: &str,
        config: &Path,
        home: Option<&Path>,
        profile: &str,
    ) -> Result<Self> {
        Host::from_text(text, config, home)?.profile(profile)
    }

    /// The grant filling the secret a project asks for as `name`, if there is one.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&Grant> {
        self.secrets.get(name)
    }

    /// What the profile grants consumers of export `key` (`<project>.<export>`), if anything.
    #[must_use]
    pub fn attachment(&self, key: &str) -> Option<&AttachmentGrant> {
        self.attachments.get(key)
    }

    /// The attachment grant for `key`.
    ///
    /// # Errors
    /// No profile is selected, or it grants nothing for `key`.
    pub fn require_attachment(&self, key: &str) -> Result<&AttachmentGrant> {
        let Some(grant) = self.attachments.get(key) else {
            return Err(match (&self.profile, &self.config) {
                (Some(profile), Some(config)) => anyhow!(
                    "export {key} is not granted: profile {profile} in {} has no attachments.{key}",
                    config.display()
                ),
                _ => anyhow!(
                    "export {key} is not granted: no profile is selected; map the directory with a \
                     profile, or set {ENV_PROFILE} to one whose attachments grant it"
                ),
            });
        };
        Ok(grant)
    }

    /// As [`Grants::get`], refusing a name the selected profile does not grant.
    ///
    /// # Errors
    /// No profile is selected, or it does not grant `name`.
    pub fn require(&self, name: &str) -> Result<&Grant> {
        self.get(name).ok_or_else(|| {
            match (&self.profile, &self.config, &self.directory) {
                (Some(profile), Some(config), _) => anyhow!(
                    "secret {name} is not granted: profile {profile} in {} has no grants.{name}",
                    config.display()
                ),
                (None, Some(config), Some(directory)) => anyhow!(
                    "secret {name} is not granted: {} maps {} without a profile; give that \
                     mapping a profile that grants it",
                    config.display(),
                    directory.display()
                ),
                _ => anyhow!(
                    "secret {name} is not granted: no profile is selected; set {ENV_PROFILE} to a \
                     profile in $XDG_CONFIG_HOME/pontoon/{FILE_NAME} (~/.config/pontoon/{FILE_NAME}) \
                     that grants it"
                ),
            }
        })
    }
}

/// A directory the host maps to one of its project definitions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mapping {
    /// The directory, made absolute with symlinks resolved; it and everything under it map here.
    pub directory: PathBuf,
    /// The directory, or the pattern that matched it, as `config.yml` writes it, for messages.
    pub written: String,
    /// The project definition under `projects` it instantiates.
    pub project: String,
    /// The instance's name: its project name for runtime files, state, networks and CIDs.
    pub instance: String,
    /// The profile whose grants the instance gets, if any.
    pub profile: Option<String>,
    /// The value of each input the definition declares: an absolute directory.
    pub inputs: BTreeMap<String, PathBuf>,
    /// Whether a `directories:` entry selected it; a shared project selected
    /// by name is for no directory.
    pub mapped: bool,
}

/// A `directories` key with one `*` in its last component: each directory it
/// matches maps to its own instance, named from the part `*` matched.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Pattern {
    /// The directory the matched ones are in, symlinks resolved.
    parent: PathBuf,
    /// The last component before and after the `*`.
    prefix: String,
    suffix: String,
    /// The key as written.
    written: String,
    project: String,
    /// The instance name with `{name}` where the matched part goes, normalised.
    instance: String,
    profile: Option<String>,
    /// Each input's value with `{dir}` where the matched directory goes.
    inputs: BTreeMap<String, String>,
}

impl Pattern {
    /// The pattern `written`, split as `glob`, with its mapping `value`'s other fields.
    fn new(
        (parent, prefix, suffix): (PathBuf, String, String),
        written: &str,
        value: &Map,
        project: String,
        profile: Option<String>,
        inputs: BTreeMap<String, String>,
    ) -> Result<Self> {
        let template = value
            .get("instance")
            .and_then(Node::as_str)
            .unwrap_or(NAME_PLACEHOLDER);
        if template.matches(NAME_PLACEHOLDER).count() != 1
            || !valid_name(&template.replace(NAME_PLACEHOLDER, "x"))
        {
            bail!(
                "instance must be a name holding {NAME_PLACEHOLDER} once, where the part * \
                 matched goes, got {}",
                value
                    .get("instance")
                    .map_or_else(|| "nothing".to_owned(), Node::repr)
            );
        }
        Ok(Self {
            parent: resolve(&parent),
            prefix,
            suffix,
            written: written.to_owned(),
            project,
            instance: template.to_owned(),
            profile,
            inputs,
        })
    }

    /// The part of `name`, a directory in [`Pattern::parent`], that `*`
    /// matches; a hidden directory matches nothing, as in a shell glob.
    fn matched<'a>(&self, name: &'a str) -> Option<&'a str> {
        if name.starts_with('.') {
            return None;
        }
        let middle = name
            .strip_prefix(&self.prefix)?
            .strip_suffix(&self.suffix)?;
        (!middle.is_empty()).then_some(middle)
    }

    /// The mapping for `directory`, a directory this pattern matched by `part`.
    fn instantiate(&self, directory: &Path, part: &str) -> Result<Mapping> {
        let name = normalize_name(part);
        let instance = self.instance.replace(NAME_PLACEHOLDER, &name);
        if name.is_empty() || !valid_name(&instance) {
            bail!(
                "directories {} matches {}, but {} gives no valid instance name from it; rename \
                 the directory or map it on its own",
                repr_str(&self.written),
                directory.display(),
                repr_str(part)
            );
        }
        let text = directory.to_string_lossy();
        let inputs = self
            .inputs
            .iter()
            .map(|(input, value)| {
                (
                    input.clone(),
                    PathBuf::from(value.replace(DIR_PLACEHOLDER, &text)),
                )
            })
            .collect();
        Ok(Mapping {
            directory: directory.to_path_buf(),
            written: self.written.clone(),
            project: self.project.clone(),
            instance,
            profile: self.profile.clone(),
            inputs,
            mapped: true,
        })
    }

    /// Every existing directory the pattern matches, each with the part `*` matched.
    fn matches(&self) -> Vec<(PathBuf, String)> {
        let Ok(entries) = std::fs::read_dir(&self.parent) else {
            return Vec::new();
        };
        let mut found: Vec<(PathBuf, String)> = entries
            .filter_map(Result::ok)
            // A symlink resolves elsewhere, where the pattern does not reach.
            .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
            .filter_map(|entry| {
                let name = entry.file_name().to_str()?.to_owned();
                let part = self.matched(&name)?.to_owned();
                Some((self.parent.join(&name), part))
            })
            .collect();
        found.sort();
        found
    }
}

/// Where a pattern mapping's instance name takes the part `*` matched.
const NAME_PLACEHOLDER: &str = "{name}";
/// Where a pattern mapping's input values take the matched directory.
const DIR_PLACEHOLDER: &str = "{dir}";

/// The host's configuration file, validated.
#[derive(Debug, Clone)]
pub struct Host {
    /// Where it was read from.
    pub config: PathBuf,
    secrets: BTreeMap<String, Source>,
    profiles: BTreeMap<String, Profile>,
    projects: BTreeMap<String, Map>,
    exports: BTreeMap<String, BTreeMap<String, Export>>,
    directories: Vec<Mapping>,
    patterns: Vec<Pattern>,
}

/// A profile as written: its secret grants and its attachment grants.
#[derive(Debug, Clone, Default)]
struct Profile {
    secrets: BTreeMap<String, String>,
    attachments: BTreeMap<String, export::Grant>,
}

impl Host {
    /// The host's configuration file, if there is one.
    ///
    /// # Errors
    /// The file exists and is unsafe, unreadable or malformed.
    pub fn load(env: &Environ) -> Result<Option<Self>> {
        // No home directory, no configuration in it.
        let Ok(root) = config_root(env) else {
            return Ok(None);
        };
        let config = root.join(FILE_NAME);
        match read_private(&config, owner_uid(env))? {
            Some(text) => Self::from_text(&text, &config, owner_home(env).as_deref()).map(Some),
            None => Ok(None),
        }
    }

    /// Configuration text read from `config`, validated, `~` in its directory
    /// mappings meaning `home`: the owner's, from the password database.
    ///
    /// # Errors
    /// The text does not validate.
    pub fn from_text(text: &str, config: &Path, home: Option<&Path>) -> Result<Self> {
        parse(text, config, home).map_err(|error| anyhow!("{}: {error:#}", config.display()))
    }

    /// The directory `config.yml` sits in, from which a global project's relative paths resolve.
    #[must_use]
    pub fn base(&self) -> PathBuf {
        self.config
            .parent()
            .map_or_else(|| PathBuf::from("/"), Path::to_path_buf)
    }

    /// Every `file` secret's source, as written: what no guest may be given or redirect.
    #[must_use]
    pub fn secret_files(&self) -> Vec<PathBuf> {
        self.secrets
            .values()
            .filter_map(|source| match source {
                Source::File(path) => Some(path.clone()),
                _ => None,
            })
            .collect()
    }

    /// The mapping for `dir`: the one whose directory is `dir` or its nearest
    /// ancestor. A directory a pattern matches is as near as one written out;
    /// where both map the same directory, the one written out wins.
    ///
    /// # Errors
    /// Two patterns match the nearest directory, or the instance a pattern
    /// derives is invalid or another mapping's.
    pub fn mapping(&self, dir: &Path) -> Result<Option<Mapping>> {
        let dir = resolve(dir);
        let exact = self
            .directories
            .iter()
            .filter(|mapping| dir.starts_with(&mapping.directory))
            .max_by_key(|mapping| mapping.directory.components().count());
        let mut matched: Vec<(&Pattern, PathBuf, String)> = Vec::new();
        for pattern in &self.patterns {
            for ancestor in dir.ancestors() {
                if ancestor.parent() != Some(pattern.parent.as_path()) {
                    continue;
                }
                let name = ancestor.file_name().and_then(|name| name.to_str());
                if let Some(part) = name.and_then(|name| pattern.matched(name)) {
                    matched.push((pattern, ancestor.to_path_buf(), part.to_owned()));
                }
            }
        }
        let depth = |path: &Path| path.components().count();
        let nearest = matched.iter().map(|(_, root, _)| depth(root)).max();
        let exact_depth = exact.map(|mapping| depth(&mapping.directory));
        match (nearest, exact_depth) {
            (None, _) => return Ok(exact.cloned()),
            (Some(found), Some(written)) if written >= found => return Ok(exact.cloned()),
            _ => {}
        }
        matched.retain(|(_, root, _)| Some(depth(root)) == nearest);
        if let [(first, root, _), (second, ..), ..] = matched.as_slice() {
            bail!(
                "{}: directories {} and {} both match {}; make the patterns distinct or map it \
                 on its own",
                self.config.display(),
                repr_str(&first.written),
                repr_str(&second.written),
                root.display()
            );
        }
        let Some((pattern, root, part)) = matched.into_iter().next() else {
            return Ok(exact.cloned());
        };
        let mapping = pattern
            .instantiate(&root, &part)
            .map_err(|error| anyhow!("{}: {error:#}", self.config.display()))?;
        self.check_unique(&mapping)?;
        Ok(Some(mapping))
    }

    /// A pattern-derived instance must be no other mapping's, and no provider's.
    fn check_unique(&self, mapping: &Mapping) -> Result<()> {
        let clash = |other: &str| {
            anyhow!(
                "{}: directories {} gives {} instance {}, which {other} already names; change \
                 the pattern's instance or map one of them on its own",
                self.config.display(),
                repr_str(&mapping.written),
                mapping.directory.display(),
                mapping.instance
            )
        };
        if self.exports.contains_key(&mapping.instance) {
            return Err(clash(&format!("the shared project {}", mapping.instance)));
        }
        if let Some(other) = self
            .directories
            .iter()
            .find(|other| other.instance == mapping.instance)
        {
            return Err(clash(&format!("directories {}", repr_str(&other.written))));
        }
        for other in self.pattern_mappings() {
            if other.instance == mapping.instance && other.directory != mapping.directory {
                return Err(clash(&other.directory.display().to_string()));
            }
        }
        Ok(())
    }

    /// The mappings every pattern derives for the directories that exist now; any it cannot derive are left out.
    fn pattern_mappings(&self) -> Vec<Mapping> {
        self.patterns
            .iter()
            .flat_map(|pattern| {
                pattern
                    .matches()
                    .into_iter()
                    .filter_map(|(dir, part)| pattern.instantiate(&dir, &part).ok())
            })
            .collect()
    }

    /// The mapping whose instance is `name`: one written out, or one a pattern derives for a directory that exists.
    #[must_use]
    pub fn instance(&self, name: &str) -> Option<Mapping> {
        self.directories
            .iter()
            .find(|mapping| mapping.instance == name)
            .cloned()
            .or_else(|| {
                self.pattern_mappings()
                    .into_iter()
                    .find(|mapping| mapping.instance == name)
            })
    }

    /// The project definition named `name` under `projects`, as written.
    #[must_use]
    pub fn project(&self, name: &str) -> Option<&Map> {
        self.projects.get(name)
    }

    /// The exports of the project `name`, if it is defined and exports anything.
    #[must_use]
    pub fn exports(&self, name: &str) -> Option<&BTreeMap<String, Export>> {
        self.exports.get(name)
    }

    /// The shared project `name`, one that exports: it runs as the single
    /// instance its name names, for no directory, with no profile.
    #[must_use]
    pub fn provider(&self, name: &str) -> Option<Mapping> {
        self.exports.contains_key(name).then(|| Mapping {
            directory: self.base(),
            written: format!("projects.{name}"),
            project: name.to_owned(),
            instance: name.to_owned(),
            profile: None,
            inputs: BTreeMap::new(),
            mapped: false,
        })
    }

    /// The grants `profile` gives, selected by `PONTOON_PROFILE`.
    ///
    /// # Errors
    /// There is no such profile.
    pub fn profile(&self, profile: &str) -> Result<Grants> {
        let Some(definition) = self.profiles.get(profile) else {
            bail!(
                "{ENV_PROFILE} selects profile {}, which {} does not define",
                repr_str(profile),
                self.config.display()
            );
        };
        Ok(Grants {
            config: Some(self.config.clone()),
            profile: Some(profile.to_owned()),
            directory: None,
            secrets: self.bind(&definition.secrets),
            attachments: self.bind_attachments(&definition.attachments),
        })
    }

    /// The grants of the profile `mapping` selects. The mapping decides:
    /// `PONTOON_PROFILE` may repeat its profile, never name another.
    ///
    /// # Errors
    /// `PONTOON_PROFILE` names a different profile, or the mapping names none and it is set.
    pub fn mapped_grants(&self, mapping: &Mapping, env: &Environ) -> Result<Grants> {
        if let Some(selected) = env.non_empty(ENV_PROFILE)
            && Some(selected) != mapping.profile.as_deref()
        {
            let mapped = mapping.profile.as_deref().map_or_else(
                || "no profile".to_owned(),
                |profile| format!("profile {profile}"),
            );
            bail!(
                "{ENV_PROFILE} selects profile {}, but {} maps {} to {mapped}; the mapping \
                 decides, so unset {ENV_PROFILE} or change the mapping",
                repr_str(selected),
                self.config.display(),
                mapping.written
            );
        }
        let definition = mapping
            .profile
            .as_ref()
            .and_then(|profile| self.profiles.get(profile))
            .cloned()
            .unwrap_or_default();
        Ok(Grants {
            config: Some(self.config.clone()),
            profile: mapping.profile.clone(),
            directory: Some(mapping.directory.clone()),
            secrets: self.bind(&definition.secrets),
            attachments: self.bind_attachments(&definition.attachments),
        })
    }

    /// The grants of a shared project: none, whatever `PONTOON_PROFILE` says.
    /// Its consumers' profiles grant what reaches it, attachment by attachment.
    #[must_use]
    pub fn provider_grants(&self) -> Grants {
        Grants {
            config: Some(self.config.clone()),
            ..Grants::default()
        }
    }

    fn bind(&self, bindings: &BTreeMap<String, String>) -> BTreeMap<String, Grant> {
        bindings
            .iter()
            .map(|(wanted, secret)| {
                let source = self.secrets[secret].clone();
                (
                    wanted.clone(),
                    Grant {
                        secret: secret.clone(),
                        source,
                    },
                )
            })
            .collect()
    }

    fn bind_attachments(
        &self,
        grants: &BTreeMap<String, export::Grant>,
    ) -> BTreeMap<String, AttachmentGrant> {
        grants
            .iter()
            .map(|(key, grant)| {
                (
                    key.clone(),
                    AttachmentGrant {
                        bindings: self.bind(&grant.bindings),
                        access_log: grant.access_log.clone(),
                    },
                )
            })
            .collect()
    }
}

/// Read `path`, refusing a file another user could have written: grants are
/// only as trustworthy as whoever can edit them. Root may own it, since root
/// could write it anyway. A missing file is `None`.
fn read_private(path: &Path, uid: u32) -> Result<Option<String>> {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("{} cannot be read", path.display()));
        }
    };
    let meta = file.metadata()?;
    if meta.uid() != uid && meta.uid() != 0 {
        bail!(
            "{} is owned by uid {}; pontoon reads its configuration only from a file owned by \
             this user or root",
            path.display(),
            meta.uid()
        );
    }
    if meta.mode() & 0o022 != 0 {
        bail!(
            "{} is writable by other users; `chmod go-w` it",
            path.display()
        );
    }
    let mut text = String::new();
    file.read_to_string(&mut text)
        .with_context(|| format!("cannot read {}", path.display()))?;
    Ok(Some(text))
}

fn parse(text: &str, config: &Path, home: Option<&Path>) -> Result<Host> {
    let mut root = match yaml::parse(text)? {
        Some(Node::Map(root)) => root,
        None => bail!("the file is empty"),
        Some(_) => bail!("the top level must be a mapping"),
    };
    known_keys(&root, &TOP_KEYS, "the top level")?;
    match root.remove("version") {
        Some(version) if version.scalar_text() == Some("1") => {}
        Some(version) => bail!("version must be 1, got {}", version.repr()),
        None => bail!("version: 1 is required"),
    }
    let mut secrets = BTreeMap::new();
    for (name, definition) in named(root.remove("secrets"), "secrets", "a secret")? {
        secrets.insert(name.clone(), source(&name, &definition, home)?);
    }
    let mut projects = BTreeMap::new();
    let mut declared = BTreeMap::new();
    let mut exports = BTreeMap::new();
    for (name, project) in named(root.remove("projects"), "projects", "a project")? {
        let place = format!("projects.{name}");
        let Node::Map(project) = project else {
            bail!("{place} must be a mapping, got {}", project.repr());
        };
        let inputs = project_inputs(&project, &place)?;
        let offered = export::parse_exports(project.get("exports"), &format!("{place}.exports"))?;
        if !offered.is_empty() {
            if !inputs.is_empty() {
                bail!(
                    "{place}: a project with exports runs as one shared instance for no \
                     directory, so it cannot declare inputs"
                );
            }
            if project.contains("attachments") {
                bail!("{place}: a project with exports cannot itself have attachments");
            }
            exports.insert(name.clone(), offered);
        }
        declared.insert(name.clone(), inputs);
        projects.insert(name, project);
    }
    let mut profiles = BTreeMap::new();
    for (name, profile) in named(root.remove("profiles"), "profiles", "a profile")? {
        profiles.insert(
            name.clone(),
            profile_definition(&name, &profile, &secrets, &exports)?,
        );
    }
    let (directories, patterns) = mappings(
        root.remove("directories"),
        &profiles,
        &declared,
        &exports,
        home,
    )?;
    Ok(Host {
        config: config.to_owned(),
        secrets,
        profiles,
        projects,
        exports,
        directories,
        patterns,
    })
}

/// A profile's secret grants, from a wanted name to one of `secrets`, and its attachment grants.
fn profile_definition(
    name: &str,
    profile: &Node,
    secrets: &BTreeMap<String, Source>,
    exports: &BTreeMap<String, BTreeMap<String, Export>>,
) -> Result<Profile> {
    let place = format!("profiles.{name}");
    let Some(profile) = profile.as_map() else {
        bail!("{place} must be a mapping, got {}", profile.repr());
    };
    known_keys(profile, &PROFILE_KEYS, &place)?;
    let mut bindings = BTreeMap::new();
    for (wanted, grant) in named(
        profile.get("grants").cloned(),
        &format!("{place}.grants"),
        "a grant",
    )? {
        let grant_place = format!("{place}.grants.{wanted}");
        let Some(grant) = grant.as_map() else {
            bail!(
                "{grant_place} must be a mapping with secret: a key under the top-level secrets, got {}",
                grant.repr()
            );
        };
        known_keys(grant, &GRANT_KEYS, &grant_place)?;
        let Some(secret) = grant.get("secret") else {
            bail!("{grant_place}.secret is required: a key under the top-level secrets");
        };
        let Some(secret) = secret
            .as_str()
            .filter(|secret| secrets.contains_key(*secret))
        else {
            bail!(
                "{grant_place}.secret must be a key under the top-level secrets, got {}",
                secret.repr()
            );
        };
        bindings.insert(wanted, secret.to_owned());
    }
    let attachments = export::parse_grants(
        profile.get("attachments"),
        &format!("{place}.attachments"),
        &|project| exports.get(project).cloned(),
        &|secret| secrets.contains_key(secret),
    )?;
    Ok(Profile {
        secrets: bindings,
        attachments,
    })
}

/// The inputs a global project declares: names, each `{type: directory}`.
/// The rest of the definition is checked when a mapping instantiates it.
fn project_inputs(project: &Map, place: &str) -> Result<BTreeSet<String>> {
    let mut inputs = BTreeSet::new();
    for (name, input) in named(
        project.get("inputs").cloned(),
        &format!("{place}.inputs"),
        "an input",
    )? {
        let input_place = format!("{place}.inputs.{name}");
        let kind = input.as_map().and_then(|input| {
            known_keys(input, &["type"], &input_place).ok()?;
            input.get("type")?.as_str()
        });
        if !kind.is_some_and(|kind| INPUT_TYPES.contains(&kind)) {
            bail!(
                "{input_place} must be {{type: directory}}, got {}",
                input.repr()
            );
        }
        inputs.insert(name);
    }
    Ok(inputs)
}

/// The `directories` section. Each key is an absolute directory, or a
/// pattern with one `*` in its last component; each maps to a defined
/// project, a distinct instance name, an optional defined profile, and an
/// absolute directory for each input that project declares. A pattern's
/// instance holds `{name}`, where the part `*` matched goes, and its inputs
/// may hold `{dir}`, where the matched directory goes.
///
/// A key or input may start with `~`, the owner's `home`. Nothing else is
/// expanded: a mapping grants a profile, and an unset variable would widen
/// the directories it grants to. No path may hold `.` or `..`.
fn mappings(
    section: Option<Node>,
    profiles: &BTreeMap<String, Profile>,
    declared: &BTreeMap<String, BTreeSet<String>>,
    exports: &BTreeMap<String, BTreeMap<String, Export>>,
    home: Option<&Path>,
) -> Result<(Vec<Mapping>, Vec<Pattern>)> {
    let map = match section {
        None => return Ok((Vec::new(), Vec::new())),
        Some(node) if node.is_null() => return Ok((Vec::new(), Vec::new())),
        Some(Node::Map(map)) => map,
        Some(node) => bail!("directories must be a mapping, got {}", node.repr()),
    };
    let mut mappings: Vec<Mapping> = Vec::new();
    let mut patterns: Vec<Pattern> = Vec::new();
    for (key, value) in map.iter() {
        let Some(written) = key.as_str() else {
            bail!(
                "directories: {} is not an absolute directory path",
                key.repr()
            );
        };
        let path = expand_home(written, home)
            .map_err(|error| anyhow!("directories: {}: {error:#}", key.repr()))?;
        if !Path::new(&path).is_absolute() {
            bail!(
                "directories: {} is not an absolute directory path or one starting with ~/",
                key.repr()
            );
        }
        if has_dot_component(&path) {
            bail!(
                "directories: {} holds . or ..; write the directory it means",
                key.repr()
            );
        }
        let source = MappingKey {
            written,
            path: &path,
            home,
        };
        match entry(&source, value, profiles, declared, exports)? {
            Entry::Pattern(pattern) => {
                if let Some(other) = patterns.iter().find(|other| {
                    other.parent == pattern.parent
                        && other.prefix == pattern.prefix
                        && other.suffix == pattern.suffix
                }) {
                    bail!(
                        "directories {} and {} are the same pattern; write it once",
                        repr_str(&other.written),
                        repr_str(written)
                    );
                }
                patterns.push(pattern);
            }
            Entry::Exact(mapping) => {
                if let Some(other) = mappings
                    .iter()
                    .find(|other| other.directory == mapping.directory)
                {
                    bail!(
                        "directories {} and {} are the same directory, {}; map it once",
                        repr_str(&other.written),
                        repr_str(written),
                        mapping.directory.display()
                    );
                }
                if let Some(other) = mappings
                    .iter()
                    .find(|other| other.instance == mapping.instance)
                {
                    bail!(
                        "directories {} and {} both name instance {}; each mapping needs its own",
                        repr_str(&other.written),
                        repr_str(written),
                        mapping.instance
                    );
                }
                mappings.push(mapping);
            }
        }
    }
    Ok((mappings, patterns))
}

/// One `directories` entry, read.
enum Entry {
    Exact(Mapping),
    Pattern(Pattern),
}

/// A `directories` key: as written, the absolute path it means, and the
/// home a `~` in its inputs means.
struct MappingKey<'a> {
    written: &'a str,
    path: &'a str,
    home: Option<&'a Path>,
}

/// The `directories` entry `source`: `value` checked against the profiles,
/// the projects' declared inputs and which projects export.
fn entry(
    source: &MappingKey<'_>,
    value: &Node,
    profiles: &BTreeMap<String, Profile>,
    declared: &BTreeMap<String, BTreeSet<String>>,
    exports: &BTreeMap<String, BTreeMap<String, Export>>,
) -> Result<Entry> {
    let written = source.written;
    let place = format!("directories.{written}");
    let glob = split_pattern(source.path).map_err(|error| anyhow!("{place}: {error}"))?;
    let Some(value) = value.as_map() else {
        bail!(
            "{place} must be a mapping with project and instance, got {}",
            value.repr()
        );
    };
    known_keys(value, &MAPPING_KEYS, &place)?;
    let name_of = |key: &str| mapping_name(value, &place, key);
    let Some(project) = name_of("project")? else {
        bail!("{place}.project is required: a key under the top-level projects");
    };
    let Some(wanted) = declared.get(&project) else {
        bail!("{place}.project names {project}, which projects does not define");
    };
    if exports.contains_key(&project) {
        bail!(
            "{place}.project names {project}, which exports: it runs as one shared instance, \
             `pontoon -p {project}`, and no directory maps to it"
        );
    }
    let profile = name_of("profile")?;
    if let Some(profile) = profile
        .as_ref()
        .filter(|name| !profiles.contains_key(*name))
    {
        bail!("{place}.profile names {profile}, which profiles does not define");
    }
    let inputs = mapping_inputs(value, &place, &project, wanted, glob.is_some(), source.home)?;
    if let Some(glob) = glob {
        return Pattern::new(glob, written, value, project, profile, inputs)
            .map(Entry::Pattern)
            .map_err(|error| anyhow!("{place}.{error:#}"));
    }
    if inputs.values().any(|value| value.contains(DIR_PLACEHOLDER)) {
        bail!("{place}.inputs: {DIR_PLACEHOLDER} is read only in a pattern's inputs");
    }
    let Some(instance) = name_of("instance")? else {
        bail!(
            "{place}.instance is required: the project name its runtime files, logs and \
             networks take"
        );
    };
    if exports.contains_key(&instance) {
        bail!(
            "{place}.instance {instance} is the name of a project that exports, whose shared \
             instance takes it"
        );
    }
    Ok(Entry::Exact(Mapping {
        directory: resolve(Path::new(source.path)),
        written: written.to_owned(),
        project,
        instance,
        profile,
        inputs: inputs
            .into_iter()
            .map(|(name, path)| (name, PathBuf::from(path)))
            .collect(),
        mapped: true,
    }))
}

/// A mapping's `key`, which must be a name if it is given.
fn mapping_name(value: &Map, place: &str, key: &str) -> Result<Option<String>> {
    match value.get(key) {
        None => Ok(None),
        Some(node) => match node.as_str().filter(|name| valid_name(name)) {
            Some(name) => Ok(Some(name.to_owned())),
            None => bail!(
                "{place}.{key} must be a name (lowercase letters, digits, '-' or '_', starting \
                 with a letter or digit), got {}",
                node.repr()
            ),
        },
    }
}

/// A mapping's `inputs`: an absolute directory, one starting with `~/` (the
/// owner's `home`), or in a pattern's one that may start with `{dir}`, for
/// each input `project` declares, and no others. None may hold `.` or `..`.
fn mapping_inputs(
    value: &Map,
    place: &str,
    project: &str,
    wanted: &BTreeSet<String>,
    pattern: bool,
    home: Option<&Path>,
) -> Result<BTreeMap<String, String>> {
    let mut inputs = BTreeMap::new();
    for (name, path) in named(
        value.get("inputs").cloned(),
        &format!("{place}.inputs"),
        "an input",
    )? {
        if !wanted.contains(&name) {
            bail!("{place}.inputs.{name}: project {project} declares no input {name}");
        }
        let expanded = match path.as_str() {
            Some(text) => Some(
                expand_home(text, home)
                    .map_err(|error| anyhow!("{place}.inputs.{name}: {error:#}"))?,
            ),
            None => None,
        };
        let absolute = |path: &String| {
            Path::new(path).is_absolute() || (pattern && path.starts_with(DIR_PLACEHOLDER))
        };
        match expanded.filter(absolute) {
            Some(expanded) if has_dot_component(&expanded) => bail!(
                "{place}.inputs.{name} holds . or ..; write the directory it means, got {}",
                path.repr()
            ),
            Some(expanded) => inputs.insert(name, expanded),
            None => bail!(
                "{place}.inputs.{name} must be an absolute directory path, one starting with \
                 ~/{}, got {}",
                if pattern {
                    ", or one starting with {dir}"
                } else {
                    ""
                },
                path.repr()
            ),
        };
    }
    if let Some(missing) = wanted.iter().find(|name| !inputs.contains_key(*name)) {
        bail!("{place}.inputs.{missing} is required: project {project} declares it");
    }
    Ok(inputs)
}

/// A `directories` key's pattern: `None` for a plain directory, else its
/// parent and the text of its last component before and after the one `*`.
fn split_pattern(written: &str) -> Result<Option<(PathBuf, String, String)>> {
    if !written.contains('*') {
        return Ok(None);
    }
    let path = Path::new(written.trim_end_matches('/'));
    let (Some(parent), Some(last)) = (
        path.parent(),
        path.file_name().and_then(|name| name.to_str()),
    ) else {
        bail!("a pattern needs a directory to match in");
    };
    if parent.to_string_lossy().contains('*') || last.matches('*').count() != 1 {
        bail!("a pattern takes one * and only in its last component");
    }
    let (prefix, suffix) = last.split_once('*').unwrap_or((last, ""));
    Ok(Some((
        parent.to_path_buf(),
        prefix.to_owned(),
        suffix.to_owned(),
    )))
}

/// A mapping keyed by valid names; absent or null is empty.
fn named(section: Option<Node>, place: &str, what: &str) -> Result<Vec<(String, Node)>> {
    let map = match section {
        None => return Ok(Vec::new()),
        Some(node) if node.is_null() => return Ok(Vec::new()),
        Some(Node::Map(map)) => map,
        Some(node) => bail!("{place} must be a mapping, got {}", node.repr()),
    };
    map.iter()
        .map(|(name, value)| match name.as_str().filter(|name| valid_name(name)) {
            Some(name) => Ok((name.to_owned(), value.clone())),
            None => bail!(
                "{place}: invalid name {} for {what}: must be lowercase letters, digits, '-' or '_', \
                 starting with a letter or digit",
                name.repr()
            ),
        })
        .collect()
}

fn known_keys(map: &Map, known: &[&str], place: &str) -> Result<()> {
    if let Some(unknown) = map
        .keys()
        .find(|key| key.as_str().is_none_or(|key| !known.contains(&key)))
    {
        bail!(
            "{place}: unknown key {}; it takes {}",
            unknown.repr(),
            known.join(", ")
        );
    }
    Ok(())
}

/// A secret's one source. A `file` path may start with `~/`, the owner's `home`.
fn source(name: &str, definition: &Node, home: Option<&Path>) -> Result<Source> {
    let place = format!("secrets.{name}");
    let Some(definition) = definition.as_map() else {
        bail!(
            "{place} must be a mapping with one of {}",
            SOURCES.join(", ")
        );
    };
    known_keys(definition, &SOURCES, &place)?;
    if definition.len() != 1 {
        bail!("{place} must have exactly one of {}", SOURCES.join(", "));
    }
    if let Some(keychain) = definition.get("keychain") {
        let Some(attributes) = keychain.as_map() else {
            bail!(
                "{place}.keychain must be a mapping of Secret Service attributes, got {}",
                keychain.repr()
            );
        };
        return keychain_attributes(&place, attributes).map(Source::Keychain);
    }
    if let Some(file) = definition.get("file") {
        let expanded = match file.as_str() {
            Some(text) => {
                Some(expand_home(text, home).map_err(|error| anyhow!("{place}.file: {error:#}"))?)
            }
            None => None,
        };
        return match expanded.filter(|path| Path::new(path).is_absolute()) {
            Some(path) if has_dot_component(&path) => bail!(
                "{place}.file holds . or ..; write the file it means, got {}",
                file.repr()
            ),
            Some(path) => Ok(Source::File(PathBuf::from(path))),
            None => bail!(
                "{place}.file must be an absolute path or one starting with ~/, got {}",
                file.repr()
            ),
        };
    }
    // The one key left, known_keys and the length check having passed.
    let variable = &definition.iter().next().context("no source")?.1;
    match variable.as_str().filter(|name| is_exportable(name)) {
        Some(variable) => Ok(Source::Environment(variable.to_owned())),
        None => bail!(
            "{place}.environment must name an environment variable, got {}",
            variable.repr()
        ),
    }
}

/// A keychain lookup's attributes: a nonempty mapping of values, none
/// `application`, which pontoon always sets to `pontoon` itself, and nothing
/// `secret-tool` could take for an option.
fn keychain_attributes(place: &str, attributes: &Map) -> Result<Vec<(String, String)>> {
    if attributes.is_empty() {
        bail!("{place}.keychain must name at least one attribute");
    }
    attributes
        .iter()
        .map(|(key, value)| {
            let Some(key) = key
                .as_str()
                .filter(|key| !key.is_empty() && !key.starts_with('-'))
            else {
                bail!("{place}.keychain: invalid attribute {}", key.repr());
            };
            if key == "application" {
                bail!(
                    "{place}.keychain: application is not allowed; pontoon always looks up \
                     application=pontoon, so store the item with that attribute"
                );
            }
            match value.scalar_text() {
                Some(text) if !text.is_empty() && !text.starts_with('-') => {
                    Ok((key.to_owned(), text.to_owned()))
                }
                _ => bail!(
                    "{place}.keychain.{key} must be a value not starting with '-', got {}",
                    value.repr()
                ),
            }
        })
        .collect()
}
