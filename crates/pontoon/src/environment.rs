//! The variables pontoon.yml interpolates from, and the environment each service's VM gets.

use std::fmt::Write as _;
use std::path::Path;

use anyhow::{Result, anyhow, bail};
use sha2::{Digest, Sha256};

use crate::dotenv::{Vars, parse_dotenv, set_var};
use crate::environ::Environ;
use crate::yaml::{Kind, Map, Node};

/// The variable every service's environment gets: the guest directory
/// named for the project, under which mounts without a target go.
pub const ENV_PROJECT_DIR: &str = "PONTOON_PROJECT_DIR";

/// Variables for interpolating pontoon.yml: the shell environment, then `.env` beside it.
#[derive(Debug, Clone, Default)]
pub struct ProjectVars {
    shell: Environ,
    dotenv: Vars,
}

impl ProjectVars {
    /// Read `.env` in `base`, if there is one, interpolating it from the shell.
    ///
    /// # Errors
    /// `.env` cannot be read or is malformed.
    pub fn load(base: &Path, shell: &Environ) -> Result<Self> {
        let path = base.join(".env");
        let dotenv = if path.is_file() {
            let text = std::fs::read_to_string(&path)?;
            parse_dotenv(
                &text,
                &|name| shell.get(name).map(str::to_owned),
                &path.to_string_lossy(),
            )?
        } else {
            Vars::new()
        };
        Ok(Self {
            shell: shell.clone(),
            dotenv,
        })
    }

    /// The shell's variables alone, with no `.env`.
    #[must_use]
    pub fn shell(shell: &Environ) -> Self {
        Self {
            shell: shell.clone(),
            dotenv: Vars::new(),
        }
    }

    /// A variable's value: the shell's, else `.env`'s.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<String> {
        self.shell.get(name).map(str::to_owned).or_else(|| {
            self.dotenv
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.clone())
        })
    }
}

/// `env_file` as (path, required) pairs: a path, a list of paths, or a list of {path, required}.
fn env_files(spec: Option<&Node>, place: &str) -> Result<Vec<(String, bool)>> {
    let items: Vec<&Node> = match spec {
        None => return Ok(Vec::new()),
        Some(Node::Seq(items)) => items.iter().collect(),
        Some(item) => vec![item],
    };
    items
        .into_iter()
        .map(|item| {
            if let Some(path) = item.as_str() {
                return Ok((path.to_owned(), true));
            }
            if let Some(map) = item.as_map() {
                let only_known = map
                    .keys()
                    .all(|key| matches!(key.as_str(), Some("path" | "required")));
                if let (Some(path), true) = (map.get("path").and_then(Node::as_str), only_known) {
                    let required = match map.get("required") {
                        None => true,
                        Some(required) => required.as_bool().ok_or_else(|| {
                            anyhow!(
                                "{place}: required must be true or false, got {}",
                                required.repr()
                            )
                        })?,
                    };
                    return Ok((path.to_owned(), required));
                }
            }
            bail!(
                "{place}: each entry must be a path or {{path, required}}, got {}",
                item.repr()
            )
        })
        .collect()
}

/// The value an `environment` entry sets: the scalar as written.
fn scalar_value(value: &Node, place: &str) -> Result<String> {
    match value {
        Node::Scalar(scalar) if scalar.kind != Kind::Null => Ok(scalar.text.clone()),
        _ => bail!(
            "{place}: value must be a string, number or boolean, got {}",
            value.repr()
        ),
    }
}

/// Whether `name` can be a shell variable name.
pub(crate) fn is_exportable(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c == '_' || c.is_ascii_alphabetic())
        && chars.all(|c| c == '_' || c.is_ascii_alphanumeric())
}

/// A service's resolved environment: its `env_file` entries in order, then `environment`, later winning.
///
/// A key given without a value (`- KEY`, or `KEY:` with nothing after it)
/// takes the value of that variable in the project's variables, and is left
/// out if it has none.
///
/// # Errors
/// A malformed or missing required `env_file`, a malformed `environment`, a
/// name a guest shell cannot export, or a value holding a NUL byte.
pub fn service_environment(svc: &Map, base: &Path, vars: &ProjectVars, vm: &str) -> Result<Vars> {
    let lookup = |name: &str| vars.get(name);
    let mut env = Vars::new();
    for (rel, required) in env_files(svc.get("env_file"), &format!("{vm}.env_file"))? {
        let path = base.join(&rel);
        if !path.is_file() {
            if required {
                bail!("{vm}.env_file: {} not found", path.display());
            }
            continue;
        }
        let text = std::fs::read_to_string(&path)?;
        for (key, value) in parse_dotenv(&text, &lookup, &path.to_string_lossy())? {
            set_var(&mut env, &key, value);
        }
    }

    let mut pairs: Vec<(String, Option<String>)> = Vec::new();
    match svc.get("environment") {
        None => {}
        Some(Node::Map(map)) => {
            for (key, value) in map.iter() {
                let key = key.key_text();
                let value = if value.is_null() {
                    None
                } else {
                    Some(scalar_value(value, &format!("{vm}.environment.{key}"))?)
                };
                pairs.push((key, value));
            }
        }
        Some(Node::Seq(items)) => {
            for item in items {
                let Some(item) = item.as_str() else {
                    bail!(
                        "{vm}.environment: list entries must be KEY=VALUE, got {}",
                        item.repr()
                    );
                };
                pairs.push(match item.split_once('=') {
                    Some((key, value)) => (key.to_owned(), Some(value.to_owned())),
                    None => (item.to_owned(), None),
                });
            }
        }
        Some(_) => bail!("{vm}.environment must be a map or a list of KEY=VALUE"),
    }
    for (key, value) in pairs {
        match value.or_else(|| lookup(&key)) {
            Some(value) => set_var(&mut env, &key, value),
            None => env.retain(|(k, _)| *k != key),
        }
    }

    let bad: Vec<&str> = env
        .iter()
        .map(|(key, _)| key.as_str())
        .filter(|key| !is_exportable(key))
        .collect();
    if !bad.is_empty() {
        bail!(
            "{vm}: environment names a guest shell cannot export: {}",
            bad.join(", ")
        );
    }
    let nul: Vec<&str> = env
        .iter()
        .filter(|(_, value)| value.contains('\0'))
        .map(|(key, _)| key.as_str())
        .collect();
    if !nul.is_empty() {
        bail!(
            "{vm}: environment values cannot hold a NUL byte: {}",
            nul.join(", ")
        );
    }
    Ok(env)
}

/// The environment as a script the guest init sources: one single-quoted export per variable.
#[must_use]
pub fn render_guest_env<'a>(env: impl IntoIterator<Item = (&'a str, &'a str)>) -> String {
    env.into_iter()
        .fold(String::new(), |mut out, (key, value)| {
            let _ = writeln!(out, "export {key}='{}'", value.replace('\'', "'\\''"));
            out
        })
}

/// A digest of a rendered environment, for telling whether it changed since launch; `None` when empty.
///
/// Not keyed: it is kept in the VM's runtime directory, which only its user can read.
#[must_use]
pub fn env_digest(rendered: &str) -> Option<String> {
    if rendered.is_empty() {
        return None;
    }
    Some(Sha256::digest(rendered.as_bytes()).iter().fold(
        String::with_capacity(64),
        |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        },
    ))
}
