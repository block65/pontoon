//! What each guest image is built from, and how old its packages are.
//!
//! A build pins each base image (`debian:trixie-slim`, `alpine:3.22`) to the
//! digest it resolved, with the time it did, in the build directory's
//! [`LOCK`]. The Dockerfile then names that digest, and its package step,
//! which upgrades the base's packages and installs the layers', carries
//! that time; so a plain build reuses both, from Docker's cache, and
//! `pontoon build --refresh` resolves the digest again with a new time,
//! which reruns the package step against current indexes.
//!
//! Each built VM gets a [`Record`] beside its initrd, which `ps` and
//! `doctor` read to say how old its packages are.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result, bail};
use serde_json::{Value, json};

/// The base images' pins, in the build directory.
pub const LOCK: &str = "bases.lock.json";
/// How old a VM's packages may be before `doctor` and `ps` say so.
pub const MAX_AGE: Duration = Duration::from_hours(14 * 24);

/// A base image resolved to a digest at a time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pin {
    /// `sha256:...`, the image index's digest.
    pub digest: String,
    /// Seconds since the epoch when it was resolved.
    pub refreshed: u64,
}

/// Each base image's pin, by its reference: none when nothing is locked.
#[must_use]
pub fn read(build_dir: &Path) -> BTreeMap<String, Pin> {
    let Ok(text) = std::fs::read_to_string(build_dir.join(LOCK)) else {
        return BTreeMap::new();
    };
    let Ok(Value::Object(bases)) = serde_json::from_str::<Value>(&text) else {
        return BTreeMap::new();
    };
    bases
        .into_iter()
        .filter_map(|(image, pin)| {
            let digest = pin.get("digest")?.as_str()?;
            let refreshed = pin.get("refreshed")?.as_u64()?;
            valid_digest(digest).then(|| {
                (
                    image,
                    Pin {
                        digest: digest.to_owned(),
                        refreshed,
                    },
                )
            })
        })
        .collect()
}

/// Write `pins` as the build directory's lock.
///
/// # Errors
/// The lock cannot be written.
pub fn write(build_dir: &Path, pins: &BTreeMap<String, Pin>) -> Result<()> {
    let bases: serde_json::Map<String, Value> = pins
        .iter()
        .map(|(image, pin)| {
            (
                image.clone(),
                json!({"digest": pin.digest, "refreshed": pin.refreshed}),
            )
        })
        .collect();
    let path = build_dir.join(LOCK);
    let text = serde_json::to_string_pretty(&Value::Object(bases))? + "\n";
    // Renamed into place: `up` reads the lock while a build writes it, and
    // half a lock reads as no pins, on which every VM is out of date.
    let partial = build_dir.join(format!("{LOCK}.partial"));
    std::fs::write(&partial, text)
        .and_then(|()| std::fs::rename(&partial, &path))
        .with_context(|| format!("cannot write {}", path.display()))
}

fn valid_digest(digest: &str) -> bool {
    digest
        .strip_prefix("sha256:")
        .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// The digest `image` resolves to in its registry now: the top-level
/// `digest` of the manifest, the image index's, that `docker buildx
/// imagetools inspect --format '{{json .Manifest}}'` prints. buildx 0.13
/// (Debian 13's) ignores a template naming a field, such as
/// `{{.Manifest.Digest}}`, and prints its listing instead, but honours this.
///
/// # Errors
/// Docker cannot ask the registry, or answers with no digest.
pub fn resolve(image: &str) -> Result<String> {
    let output = Command::new("docker")
        .args([
            "buildx",
            "imagetools",
            "inspect",
            "--format",
            "{{json .Manifest}}",
        ])
        .arg(image)
        .stdin(Stdio::null())
        .output()
        .context("cannot run docker buildx imagetools inspect")?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    if output.status.success()
        && let Some(digest) = manifest_digest(&stdout)
    {
        return Ok(digest);
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let said = [stderr.trim(), stdout.trim()]
        .into_iter()
        .find(|text| !text.is_empty())
        .unwrap_or("no output");
    bail!(
        "cannot resolve {image}'s digest: `docker buildx imagetools inspect --format \
         '{{{{json .Manifest}}}}' {image}` ended with {} and printed no manifest digest: {said}",
        output.status
    )
}

/// The top-level sha256 `digest` of a manifest printed as JSON.
fn manifest_digest(output: &str) -> Option<String> {
    let manifest: Value = serde_json::from_str(output.trim()).ok()?;
    let digest = manifest.get("digest")?.as_str()?;
    valid_digest(digest).then(|| digest.to_owned())
}

/// Seconds since the epoch.
#[must_use]
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// What a VM's initrd was built from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// The base image's reference.
    pub base: String,
    /// The pin it was built from; none when the build could not resolve one.
    pub pin: Option<Pin>,
    /// When it was built, in seconds since the epoch.
    pub built: u64,
    /// A digest of the image's installed-package database.
    pub packages: Option<String>,
}

/// Where `vm`'s [`Record`] is kept.
#[must_use]
pub fn record_path(build_dir: &Path, vm: &str) -> PathBuf {
    build_dir.join(format!("image-{vm}.json"))
}

impl Record {
    /// `vm`'s record, if it was built since pontoon kept them.
    #[must_use]
    pub fn read(build_dir: &Path, vm: &str) -> Option<Self> {
        let text = std::fs::read_to_string(record_path(build_dir, vm)).ok()?;
        let value: Value = serde_json::from_str(&text).ok()?;
        let pin = match (value.get("digest"), value.get("refreshed")) {
            (Some(Value::String(digest)), Some(refreshed)) => Some(Pin {
                digest: digest.clone(),
                refreshed: refreshed.as_u64()?,
            }),
            _ => None,
        };
        Some(Self {
            base: value.get("base")?.as_str()?.to_owned(),
            pin,
            built: value.get("built")?.as_u64()?,
            packages: value
                .get("packages")
                .and_then(Value::as_str)
                .map(str::to_owned),
        })
    }

    /// Write this as `vm`'s record.
    ///
    /// # Errors
    /// It cannot be written.
    pub fn write(&self, build_dir: &Path, vm: &str) -> Result<()> {
        let mut value = json!({"base": self.base, "built": self.built});
        if let Some(pin) = &self.pin {
            value["digest"] = json!(pin.digest);
            value["refreshed"] = json!(pin.refreshed);
        }
        if let Some(packages) = &self.packages {
            value["packages"] = json!(packages);
        }
        let path = record_path(build_dir, vm);
        let text = serde_json::to_string_pretty(&value)? + "\n";
        std::fs::write(&path, text).with_context(|| format!("cannot write {}", path.display()))
    }

    /// How long ago its packages were fetched: when its base was last
    /// refreshed, or, unpinned, when it was built, which may reuse older
    /// cached packages.
    #[must_use]
    pub fn age(&self, now: u64) -> Duration {
        let fetched = self.pin.as_ref().map_or(self.built, |pin| pin.refreshed);
        Duration::from_secs(now.saturating_sub(fetched))
    }

    /// One line for `doctor` and `ps`: the base, its digest's start, and
    /// the packages' age in days.
    #[must_use]
    pub fn describe(&self, now: u64) -> String {
        let days = self.age(now).as_secs() / 86_400;
        match &self.pin {
            Some(pin) => format!(
                "{}@{} packages {days}d old",
                self.base,
                pin.digest
                    .trim_start_matches("sha256:")
                    .get(..12)
                    .unwrap_or("")
            ),
            None => format!("{} (unpinned) built {days}d ago", self.base),
        }
    }
}

/// A short, human age: `5d`, `7h`, `12m`.
#[must_use]
pub fn short_age(age: Duration) -> String {
    let secs = age.as_secs();
    if secs >= 86_400 {
        format!("{}d", secs / 86_400)
    } else if secs >= 3600 {
        format!("{}h", secs / 3600)
    } else {
        format!("{}m", secs / 60)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIGEST: &str = "sha256:8aa5a7bf0e2d4b6c8aa5a7bf0e2d4b6c8aa5a7bf0e2d4b6c8aa5a7bf0e2d4b6c";

    #[test]
    fn a_lock_and_a_record_read_back_as_written() {
        let dir = tempfile::tempdir().unwrap();
        assert!(read(dir.path()).is_empty());
        let pins = BTreeMap::from([(
            "debian:trixie-slim".to_owned(),
            Pin {
                digest: DIGEST.to_owned(),
                refreshed: 1_000,
            },
        )]);
        write(dir.path(), &pins).unwrap();
        assert_eq!(read(dir.path()), pins);

        let record = Record {
            base: "debian:trixie-slim".to_owned(),
            pin: pins.values().next().cloned(),
            built: 2_000,
            packages: Some("abc".to_owned()),
        };
        record.write(dir.path(), "web").unwrap();
        assert_eq!(Record::read(dir.path(), "web"), Some(record.clone()));
        assert_eq!(record.age(1_000 + 3 * 86_400), Duration::from_hours(3 * 24));
        assert_eq!(
            record.describe(1_000 + 3 * 86_400),
            "debian:trixie-slim@8aa5a7bf0e2d packages 3d old"
        );
    }

    #[test]
    fn the_index_digest_is_the_json_manifests_top_level_one() {
        let manifest = format!(
            r#"{{
  "schemaVersion": 2,
  "mediaType": "application/vnd.oci.image.index.v1+json",
  "digest": "{DIGEST}",
  "size": 8973,
  "manifests": [{{"digest": "sha256:{}", "platform": {{"architecture": "amd64"}}}}]
}}"#,
            "cd".repeat(32)
        );
        assert_eq!(manifest_digest(&manifest).as_deref(), Some(DIGEST));
        // buildx 0.13 given a field template prints its listing, which is no digest.
        let listing =
            format!("Name:      docker.io/library/debian:trixie-slim\nDigest:    {DIGEST}\n");
        assert_eq!(manifest_digest(&listing), None);
        assert_eq!(manifest_digest(r#"{"digest": "latest"}"#), None);
    }

    #[test]
    fn a_lock_with_a_malformed_digest_pins_nothing() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(LOCK),
            r#"{"alpine:3.22": {"digest": "latest", "refreshed": 1}}"#,
        )
        .unwrap();
        assert!(read(dir.path()).is_empty());
    }
}
