//! Attachments at runtime: a consumer VM's port on a shared project's export.
//!
//! An attachment is the consumer's: its record, in the consumer VM's runtime
//! directory, holds the address, MAC and sentinels allocated for one launch.
//! The provider keeps a copy in its registry, the [`REGISTRY_DIR`] of its
//! runtime directory, which is what its export's switch admits as ports and
//! what a restarted proxy is given back. The proxy learns each attachment
//! through the provider VM's own share and exec agent, the channel pontoon
//! already holds to every VM and no other VM can reach: the attachment's
//! credentials' destinations and sentinels, and the bytes of the secrets its profile binds,
//! staged in locked memory and moved into the guest's RAM. No secret is
//! written to the consumer, the registry or any output.
//!
//! The proxy identifies an attachment by the address it connects from; the
//! switch drops every frame from a consumer's port that does not carry that
//! port's own MAC and address, or that is not ARP or TCP to the proxy's
//! port. Every lookup the proxy makes is against its registrations, so a
//! revoked or unknown address is refused, and a proxy that restarts with
//! none refuses everything until they are given back.
//!
//! An attachment is live while its consumer VM's QEMU runs, and from before
//! it is allocated until that QEMU has started or failed to: the launch holds
//! [`Launching`] across both, so no other attachment, of the same VM or of
//! another consumer starting at the same moment, takes its record for one
//! left behind.

use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::net::Ipv4Addr;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail};
use serde_json::{Map as JsonMap, Value, json};

use crate::agent_client::{CappedOutput, Discard};
use crate::compose::{CA_DIR, EXPORTS_DIR};
use crate::environ::Environ;
use crate::export::{Credential, Export, Request};
use crate::global::{Grant, Host, Source};
use crate::guest::{Command, EXEC_OUTPUT_HEAD_BYTES, EXEC_OUTPUT_TAIL_BYTES, Guest, Timeouts};
use crate::launch::Caller;
use crate::lifecycle::remove_tree;
use crate::logfile::log_contains;
use crate::paths::{ensure_dir, give_to_owner};
use crate::project::Project;
use crate::ps::BOOT_TOKEN;
use crate::readiness::{BOOT_TIMEOUT, HEALTH_TIMEOUT, Healthcheck, wait_healthy, wait_ready};
use crate::secret::StagedSecret;
use crate::share::remove_entry;
use crate::term::printable_bytes;
use crate::vmstate::{VmState, lock_holder};
use crate::yaml::Node;

/// A consumer VM's records, one per attachment, in its runtime directory.
pub const CONSUMER_DIR: &str = "attachments";
/// The provider's registry of attachments, in its runtime directory.
pub const REGISTRY_DIR: &str = ".attachments";
/// The name, in a consumer VM's share, of the proxy CA certificate an attachment gives it.
const CA_SHARE_PREFIX: &str = ".pontoon-attachment-";
/// Where the guest sees its share.
const GUEST_SHARE: &str = "/mnt/share";
/// The name, in the provider VM's share, a registration is staged under.
const STAGE_PREFIX: &str = ".pontoon-attach-";
/// Longest CA certificate taken from the provider.
const CA_LIMIT: u64 = 64 * 1024;
/// How long registering or revoking in the proxy VM may take.
const GUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// The bytes of randomness in a sentinel.
const SENTINEL_BYTES: usize = 24;
/// The file, beside a consumer VM's pidfile, its launch holds locked.
const LAUNCH_LOCK: &str = ".launching";

/// One attachment: a consumer VM's port on an export, for one launch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// `<consumer>.<service>.<attachment>`, unique among the export's attachments.
    pub id: String,
    /// The consumer project.
    pub consumer: String,
    /// The consumer's service.
    pub service: String,
    /// The attachment's name in the consumer.
    pub attachment: String,
    /// The shared project.
    pub provider: String,
    /// Its export.
    pub export: String,
    /// The profile that granted it, whose bindings name the secrets.
    pub profile: Option<String>,
    /// The slot: the address's offset after the proxy's.
    pub slot: u32,
    /// The consumer's address on the segment.
    pub address: Ipv4Addr,
    /// The segment's prefix length.
    pub prefix: u8,
    /// The consumer interface's MAC.
    pub mac: String,
    /// The socket the consumer's QEMU binds for the interface: its switch port.
    pub socket: PathBuf,
    /// The export switch's socket, where the consumer's QEMU sends.
    pub segment: PathBuf,
    /// The consumer VM's pidfile: the attachment is live while its QEMU holds it.
    pub pidfile: PathBuf,
    /// The proxy URL; for a `tcp` export, the service's address as a URL with no port.
    pub url: String,
    /// The export service's address on the segment.
    pub provider_address: Option<Ipv4Addr>,
    /// A `tcp` export's endpoints, by name: each port and URL.
    pub endpoints: BTreeMap<String, (u16, String)>,
    /// Each credential bound, by name, with the destination and header it goes in.
    pub credentials: BTreeMap<String, Credential>,
    /// The hosts the proxy intercepts for it; `None`, every one.
    pub intercept: Option<Vec<String>>,
    /// What the proxy logs of its requests; `None`, nothing.
    pub access_log: Option<crate::export::AccessLog>,
    /// Credential → the secret the profile binds to it, by name.
    pub bindings: BTreeMap<String, String>,
    /// Credential → the sentinel the consumer sends for it.
    pub sentinels: BTreeMap<String, String>,
}

impl Record {
    /// Whether the consumer VM it was made for runs, or is being launched.
    #[must_use]
    pub fn live(&self) -> bool {
        // In this order: a launch lets go only once its QEMU holds the pidfile.
        Launching::holds(&self.pidfile) || lock_holder(&self.pidfile).is_some()
    }

    /// The record as the registry and the consumer keep it.
    #[must_use]
    pub fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "consumer": self.consumer,
            "service": self.service,
            "attachment": self.attachment,
            "provider": self.provider,
            "export": self.export,
            "profile": self.profile,
            "slot": self.slot,
            "address": self.address.to_string(),
            "prefix": self.prefix,
            "mac": self.mac,
            "socket": self.socket,
            "segment": self.segment,
            "pidfile": self.pidfile,
            "url": self.url,
            "provider_address": self.provider_address.map(|address| address.to_string()),
            "endpoints": self
                .endpoints
                .iter()
                .map(|(name, (port, url))| (name.clone(), json!({"port": port, "url": url})))
                .collect::<JsonMap<_, _>>(),
            "credentials": self
                .credentials
                .iter()
                .map(|(name, credential)| (name.clone(), credential_json(credential)))
                .collect::<JsonMap<_, _>>(),
            "bindings": self.bindings,
            "sentinels": self.sentinels,
            "intercept": self.intercept,
            "access_log": self.access_log.as_ref().map(crate::export::AccessLog::to_json),
        })
    }

    /// A record as [`Record::to_json`] wrote it.
    ///
    /// # Errors
    /// A field missing or of the wrong shape.
    pub fn from_json(value: &Value) -> Result<Self> {
        let text = |key: &str| -> Result<String> {
            value
                .get(key)
                .and_then(Value::as_str)
                .map(str::to_owned)
                .with_context(|| format!("{key} is missing"))
        };
        let names = |key: &str| -> Result<BTreeMap<String, String>> {
            value
                .get(key)
                .and_then(Value::as_object)
                .with_context(|| format!("{key} is missing"))?
                .iter()
                .map(|(name, value)| {
                    Ok((
                        name.clone(),
                        value.as_str().context("not a string")?.to_owned(),
                    ))
                })
                .collect()
        };
        let credentials = value
            .get("credentials")
            .and_then(Value::as_object)
            .context("credentials is missing")?
            .iter()
            .map(|(name, credential)| Ok((name.clone(), credential_from_json(credential)?)))
            .collect::<Result<_>>()?;
        Ok(Self {
            id: text("id")?,
            consumer: text("consumer")?,
            service: text("service")?,
            attachment: text("attachment")?,
            provider: text("provider")?,
            export: text("export")?,
            profile: value
                .get("profile")
                .and_then(Value::as_str)
                .map(str::to_owned),
            slot: value
                .get("slot")
                .and_then(Value::as_u64)
                .and_then(|slot| u32::try_from(slot).ok())
                .context("slot is missing")?,
            address: text("address")?.parse().context("address")?,
            prefix: value
                .get("prefix")
                .and_then(Value::as_u64)
                .and_then(|prefix| u8::try_from(prefix).ok())
                .context("prefix is missing")?,
            mac: text("mac")?,
            socket: PathBuf::from(text("socket")?),
            segment: PathBuf::from(text("segment")?),
            pidfile: PathBuf::from(text("pidfile")?),
            url: text("url")?,
            // Records written before these keys existed are an http-proxy's.
            provider_address: value
                .get("provider_address")
                .and_then(Value::as_str)
                .and_then(|address| address.parse().ok()),
            endpoints: value
                .get("endpoints")
                .and_then(Value::as_object)
                .map_or_else(BTreeMap::new, |endpoints| {
                    endpoints
                        .iter()
                        .filter_map(|(name, endpoint)| {
                            let port = u16::try_from(endpoint.get("port")?.as_u64()?).ok()?;
                            let url = endpoint.get("url")?.as_str()?.to_owned();
                            Some((name.clone(), (port, url)))
                        })
                        .collect()
                }),
            credentials,
            bindings: names("bindings")?,
            sentinels: names("sentinels")?,
            // Records written before the key existed intercept everything.
            intercept: value
                .get("intercept")
                .and_then(Value::as_array)
                .map(|hosts| {
                    hosts
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                }),
            access_log: value
                .get("access_log")
                .and_then(crate::export::AccessLog::from_json),
        })
    }

    /// Read the record at `path`.
    ///
    /// # Errors
    /// It cannot be read or does not parse.
    pub fn read(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read {}", path.display()))?;
        let value: Value = serde_json::from_str(&text)
            .with_context(|| format!("{} is not JSON", path.display()))?;
        Self::from_json(&value).with_context(|| format!("{}", path.display()))
    }

    /// The registration the proxy reads: who the attachment is and where it may go.
    #[must_use]
    pub fn registration(&self) -> Value {
        let mut registration = json!({
            "id": self.id,
            "consumer": self.consumer,
            "service": self.service,
            "attachment": self.attachment,
            "credentials": self
                .credentials
                .iter()
                .filter_map(|(name, credential)| {
                    Some(json!({
                        "binding": name,
                        "host": credential.host,
                        "port": credential.port,
                        "header": credential.header,
                        "scheme": credential.scheme,
                        "sentinel": self.sentinels.get(name)?,
                    }))
                })
                .collect::<Vec<_>>(),
        });
        // Only when named, so a proxy built before the key reads the rest as ever.
        if let Some(hosts) = &self.intercept {
            registration["intercept"] = json!(hosts);
        }
        if let Some(policy) = &self.access_log {
            registration["access_log"] = policy.to_json();
        }
        registration
    }
}

/// A credential's destination and header as JSON.
fn credential_json(credential: &Credential) -> Value {
    json!({
        "host": credential.host,
        "port": credential.port,
        "header": credential.header,
        "scheme": credential.scheme,
    })
}

fn credential_from_json(value: &Value) -> Result<Credential> {
    let text = |key: &str| -> Result<String> {
        value
            .get(key)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .with_context(|| format!("credential {key} is missing"))
    };
    Ok(Credential {
        host: text("host")?,
        port: value
            .get("port")
            .and_then(Value::as_u64)
            .and_then(|port| u16::try_from(port).ok())
            .context("credential port is missing")?,
        header: text("header")?,
        scheme: value
            .get("scheme")
            .and_then(Value::as_str)
            .map(str::to_owned),
    })
}

/// The records in a registry directory, each with the file it is in; any that does not parse is left out.
#[must_use]
pub fn read_registry(dir: &Path) -> Vec<(PathBuf, Record)> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut records: Vec<(PathBuf, Record)> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .filter_map(|path| Some((path.clone(), Record::read(&path).ok()?)))
        .collect();
    records.sort_by_key(|(_, record)| record.slot);
    records
}

/// The MAC of a consumer's interface in `slot`; the provider's own VMs take `52:54:00:…`.
#[must_use]
pub fn slot_mac(slot: u32) -> String {
    let [_, high, middle, low] = slot.to_be_bytes();
    format!("52:54:01:{high:02x}:{middle:02x}:{low:02x}")
}

/// The shared project's side of one export.
struct Provider {
    project: Project,
    export: Export,
}

impl Provider {
    fn load(host: &Host, project: &str, export: &str, env: &Environ) -> Result<Self> {
        let Some(mapping) = host.provider(project) else {
            bail!(
                "{} defines no project {project} with exports",
                host.config.display()
            );
        };
        let mut warnings = Vec::new();
        let project = Project::provider(host, &mapping, env, &mut warnings)?;
        for warning in warnings {
            eprintln!("warning: {warning}");
        }
        let Some(definition) = project.compose.exports.get(export).cloned() else {
            bail!("project {} exports no {export}", project.name);
        };
        Ok(Self {
            project,
            export: definition,
        })
    }

    fn registry(&self) -> Result<PathBuf> {
        Ok(self.project.run_dir()?.join(REGISTRY_DIR))
    }

    fn running(&self) -> Result<bool> {
        self.serving(&self.export)
    }

    /// Whether the service of `export`, one of the project's, runs.
    fn serving(&self, export: &Export) -> Result<bool> {
        Ok(matches!(
            self.project.vm_state(&export.service)?,
            VmState::Running(_)
        ))
    }

    /// Whether the export's service has booted and passes its healthcheck, asked once.
    fn ready(&self) -> Result<bool> {
        let service = &self.export.service;
        if !log_contains(&self.project.vm_log(service)?, BOOT_TOKEN) {
            return Ok(false);
        }
        let Some(healthcheck) = self
            .project
            .compose
            .services
            .get(service)
            .and_then(Node::as_map)
            .and_then(Healthcheck::of)
        else {
            return Ok(true);
        };
        let command = Command {
            line: healthcheck.test.as_bytes(),
            user: b"root",
            timeout: healthcheck.timeout,
        };
        let passed =
            Guest::of(&self.project, service)?.exec(&command, &mut Discard, &Timeouts::default());
        Ok(matches!(passed, Ok(0)))
    }

    /// Wait for the export's service, which another pontoon is still
    /// launching, to boot and pass its healthcheck.
    fn wait_until_ready(&self, status: &mut dyn Write) -> Result<()> {
        writeln!(
            status,
            "up: waiting for shared project {} to finish starting for its export {}",
            self.project.name, self.export.name
        )?;
        let service = std::slice::from_ref(&self.export.service);
        let mut out = Indented::new(status, &self.project.name);
        let result = wait_ready(&self.project, service, BOOT_TIMEOUT, &mut out, &mut |_| {
            Ok(())
        })
        .and_then(|()| wait_healthy(&self.project, service, HEALTH_TIMEOUT, &mut out));
        result.with_context(|| format!("waiting for shared project {}", self.project.name))
    }

    /// Start the export's service, and what it depends on, unless it runs;
    /// one that runs but is not yet ready is waited for.
    fn ensure_running(&self, caller: &Caller, status: &mut dyn Write) -> Result<()> {
        if self.running()? {
            if self.ready()? {
                return Ok(());
            }
            return self.wait_until_ready(status);
        }
        writeln!(
            status,
            "up: starting shared project {} for its export {}",
            self.project.name, self.export.name
        )?;
        crate::launch::up(
            &self.project,
            std::slice::from_ref(&self.export.service),
            caller,
            &mut Indented::new(status, &self.project.name),
        )
        .with_context(|| self.starting())
    }

    /// Refuse an export's service that neither runs nor has what it needs to launch.
    fn check_startable(&self) -> Result<()> {
        if self.running()? {
            return Ok(());
        }
        let service = std::slice::from_ref(&self.export.service);
        crate::launch::preflight(
            &self.project,
            &crate::launch::with_dependencies(&self.project, service),
        )
        .with_context(|| self.starting())
    }

    fn starting(&self) -> String {
        format!(
            "starting shared project {} (`pontoon -p {} build` builds it)",
            self.project.name, self.project.name
        )
    }

    /// The certificate of the CA the proxy intercepts TLS with, as the proxy left it.
    fn ca_certificate(&self) -> Result<Vec<u8>> {
        let path = ca_dir(&self.project, &self.export.name)?.join("ca.crt");
        let mut file = OpenOptions::new()
            .read(true)
            // Nothing the proxy VM puts there may redirect or stall the read.
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)
            .with_context(|| {
                format!("the proxy has made no CA certificate at {}", path.display())
            })?;
        if !file.metadata()?.is_file() {
            bail!("{} is not a file", path.display());
        }
        let mut certificate = Vec::new();
        std::io::Read::read_to_end(
            &mut std::io::Read::take(&mut file, CA_LIMIT),
            &mut certificate,
        )?;
        if !certificate.starts_with(b"-----BEGIN CERTIFICATE-----") {
            bail!("{} is not a PEM certificate", path.display());
        }
        Ok(certificate)
    }

    /// The slot for attachment `id`: the one it holds, unless a live
    /// attachment has taken it since, else the lowest free one. Entries of
    /// consumers neither running nor being launched are dropped on the way.
    fn allocate(&self, registry: &Path, id: &str) -> Option<u32> {
        let existing = read_registry(registry);
        let mut taken = Vec::new();
        for (path, record) in &existing {
            if record.id == id {
                continue;
            }
            if record.live() {
                taken.push(record.slot);
            } else {
                // A consumer that went without `down` left it; nothing sends from its port.
                let _ = std::fs::remove_file(path);
                let _ = self.unregister(record);
            }
        }
        let held = existing
            .iter()
            .find(|(_, record)| record.id == id)
            .map(|(_, record)| record.slot);
        let capacity = self.export.capacity();
        held.filter(|slot| !taken.contains(slot))
            .or_else(|| (1..=capacity).find(|slot| !taken.contains(slot)))
    }

    /// Tell the export's switch its ports changed.
    fn reload_switch(&self) {
        if let Some(pid) = self.project.switch_pid(&self.export.network()) {
            // SAFETY: kill has no memory preconditions; a pid that has gone only makes it fail.
            unsafe { libc::kill(pid, libc::SIGHUP) };
        }
    }

    /// Give the proxy `record`, with the secret of each binding from `sources`.
    fn register(
        &self,
        record: &Record,
        sources: &BTreeMap<String, Source>,
        owner: Option<(u32, u32)>,
    ) -> Result<()> {
        // A tcp export's service learns nothing of its consumers.
        if self.export.kind == crate::export::Kind::Tcp {
            return Ok(());
        }
        let guest = Guest::of(&self.project, &self.export.service)?;
        let name = format!(
            "{STAGE_PREFIX}{}",
            crate::random::hex::<8>().context("cannot name the staged registration")?
        );
        let vm_dir = self.project.vm_dir(&self.export.service)?;
        let (stage, staged) = stage_in_share(&vm_dir, &guest.share_dir(), &name, owner, |dir| {
            let mut staged = Vec::new();
            for (input, source) in sources {
                staged.push(
                    StagedSecret::read(&dir.join("secrets").join(input), source, owner)
                        .with_context(|| {
                            format!(
                                "secret {} for attachment {}",
                                record
                                    .bindings
                                    .get(input)
                                    .map_or(input.as_str(), String::as_str),
                                record.id
                            )
                        })?,
                );
            }
            write_private(
                &dir.join("attachment.json"),
                serde_json::to_string(&record.registration())?.as_bytes(),
                owner,
            )?;
            Ok(staged)
        })?;
        let address = record.address.to_string();
        let line = format!(
            "set -e; s={GUEST_SHARE}/{name}; a={}; t=\"$a/.{address}.new\"; \
             mkdir -p \"$a\"; rm -rf \"$t\"; mkdir -m 700 \"$t\" \"$t/secrets\"; \
             cp \"$s/attachment.json\" \"$t/\"; \
             for f in \"$s\"/secrets/*; do if [ -f \"$f\" ]; then cp \"$f\" \"$t/secrets/\"; fi; done; \
             chmod -R go= \"$t\"; rm -rf \"$a/{address}\"; mv \"$t\" \"$a/{address}\"",
            crate::export::GUEST_ATTACHMENTS
        );
        let result = guest_run(&guest, &line);
        // The staged bytes are wiped from memory whatever the guest did with the entry.
        drop(staged);
        let cleaned = remove_tree(&stage);
        result.and(cleaned)
    }

    /// Take `record`'s registration from the proxy of its own export, if that runs.
    ///
    /// The registry holds every export's records, so the export is the
    /// record's, which need not be this one.
    fn unregister(&self, record: &Record) -> Result<()> {
        let Some(export) = self.project.compose.exports.get(&record.export) else {
            return Ok(());
        };
        if export.kind == crate::export::Kind::Tcp || !self.serving(export)? {
            return Ok(());
        }
        let guest = Guest::of(&self.project, &export.service)?;
        guest_run(
            &guest,
            &format!(
                "rm -rf {}/{}",
                crate::export::GUEST_ATTACHMENTS,
                record.address
            ),
        )
    }
}

/// Build a directory with `fill` where no guest can reach it, in `vm_dir`
/// beside the VM's share, then move it into `share` as `name` in one rename.
/// Nothing is created or written through a path the guest can change: a
/// guest that plants anything at `name` only makes the rename fail. Returns
/// the entry in the share and what `fill` returned.
///
/// # Errors
/// The directory cannot be made or filled, or the rename fails; the private
/// directory is removed then.
pub fn stage_in_share<T>(
    vm_dir: &Path,
    share: &Path,
    name: &str,
    owner: Option<(u32, u32)>,
    fill: impl FnOnce(&Path) -> Result<T>,
) -> Result<(PathBuf, T)> {
    let private = vm_dir.join(format!(".{name}"));
    let result = (|| -> Result<T> {
        for dir in [private.clone(), private.join("secrets")] {
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&dir)
                .with_context(|| format!("cannot create {}", dir.display()))?;
            give_to_owner(&dir, owner)?;
        }
        let filled = fill(&private)?;
        let target = share.join(name);
        std::fs::rename(&private, &target)
            .with_context(|| format!("cannot move the registration to {}", target.display()))?;
        Ok(filled)
    })();
    match result {
        Ok(filled) => Ok((share.join(name), filled)),
        Err(error) => {
            let _ = remove_tree(&private);
            Err(error)
        }
    }
}

/// Run `line` as root in `guest`, failing on a nonzero status.
fn guest_run(guest: &Guest, line: &str) -> Result<()> {
    let command = Command {
        line: line.as_bytes(),
        user: b"root",
        timeout: GUEST_TIMEOUT,
    };
    let mut output = CappedOutput::new(EXEC_OUTPUT_HEAD_BYTES, EXEC_OUTPUT_TAIL_BYTES);
    let status = guest.exec(&command, &mut output, &Timeouts::default())?;
    if status != 0 {
        bail!(
            "registering with the proxy in {} exited {status}: {}",
            guest.name,
            printable_bytes(output.bytes().trim_ascii())
        );
    }
    Ok(())
}

/// The directory, in the shared project's state directory, of the CA an export's proxy keeps.
///
/// # Errors
/// The project has no state directory.
pub fn ca_dir(provider: &Project, export: &str) -> Result<PathBuf> {
    Ok(provider
        .state_dir()?
        .join(EXPORTS_DIR)
        .join(export)
        .join(CA_DIR))
}

/// Where `export`'s proxy keeps the access log of its attachments.
///
/// # Errors
/// The provider has no state directory.
pub fn access_log_dir(provider: &Project, export: &str) -> Result<PathBuf> {
    Ok(crate::compose::access_log_dir(
        provider.state_dir()?,
        export,
    ))
}

/// Create `path` afresh with `contents`, readable by its owner only, never
/// following or reusing what was there.
fn write_private(path: &Path, contents: &[u8], owner: Option<(u32, u32)>) -> Result<()> {
    remove_entry(path).with_context(|| format!("cannot clear {}", path.display()))?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("cannot create {}", path.display()))?;
    if let Some((uid, gid)) = owner {
        std::os::unix::fs::fchown(&file, Some(uid), Some(gid))
            .with_context(|| format!("cannot hand {} to uid {uid}", path.display()))?;
    }
    file.write_all(contents)
        .with_context(|| format!("cannot write {}", path.display()))
}

/// Write `record` into `dir` as `<name>.json`, replacing any there in one rename.
fn store(dir: &Path, name: &str, record: &Record, owner: Option<(u32, u32)>) -> Result<()> {
    ensure_dir(dir, owner)?;
    let partial = dir.join(format!(".{name}.json.partial"));
    write_private(
        &partial,
        serde_json::to_string_pretty(&record.to_json())?.as_bytes(),
        owner,
    )?;
    std::fs::rename(&partial, dir.join(format!("{name}.json")))
        .with_context(|| format!("cannot store attachment {name}"))
}

/// A consumer VM's launch, from before its attachments are allocated until
/// its QEMU has taken its pidfile or failed to start: while it is held, the
/// VM's attachments are live.
///
/// A `flock` on a file beside the pidfile, which the kernel drops when
/// pontoon dies. Unlike the lock QEMU takes on its pidfile, it also holds
/// against this process's own later look, as when one VM has two attachments.
#[must_use]
#[derive(Debug)]
pub struct Launching {
    _file: std::fs::File,
}

impl Launching {
    fn path(pidfile: &Path) -> PathBuf {
        pidfile.with_file_name(LAUNCH_LOCK)
    }

    /// Begin the launch of the VM whose pidfile is `pidfile`, waiting for another of it to end.
    fn begin(pidfile: &Path, owner: Option<(u32, u32)>) -> Result<Self> {
        if let Some(dir) = pidfile.parent() {
            ensure_dir(dir, owner)?;
        }
        let path = Self::path(pidfile);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            // Close-on-exec: QEMU and the helpers started meanwhile must not hold it.
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
            .with_context(|| format!("cannot open {}", path.display()))?;
        give_to_owner(&path, owner)?;
        // SAFETY: flock on a descriptor this function owns.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
            bail!(
                "cannot lock {}: {}",
                path.display(),
                std::io::Error::last_os_error()
            );
        }
        Ok(Self { _file: file })
    }

    /// Whether a launch of the VM whose pidfile is `pidfile` is under way, in any process.
    fn holds(pidfile: &Path) -> bool {
        let Ok(file) = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(Self::path(pidfile))
        else {
            return false;
        };
        // Shared, so two lookers never take each other for a launch.
        // SAFETY: flock on a descriptor this function owns, closed as it returns.
        let free = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } == 0;
        !free && std::io::Error::last_os_error().kind() == std::io::ErrorKind::WouldBlock
    }
}

/// Status lines of a shared project's own launch, passed on as each is
/// complete, indented and named after the project.
struct Indented<'a> {
    status: &'a mut dyn Write,
    project: &'a str,
    line: Vec<u8>,
}

impl<'a> Indented<'a> {
    fn new(status: &'a mut dyn Write, project: &'a str) -> Self {
        Self {
            status,
            project,
            line: Vec::new(),
        }
    }
}

impl Write for Indented<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        for part in bytes.split_inclusive(|byte| *byte == b'\n') {
            self.line.extend_from_slice(part);
            if part.ends_with(b"\n") {
                let line = std::mem::take(&mut self.line);
                write!(self.status, "  [{}] ", self.project)?;
                self.status.write_all(&line)?;
            }
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.status.flush()
    }
}

/// An exclusive lock on a registry, held while it is read and changed.
///
/// `down` removes a registry, lock file included, while holding this. One
/// who waited for it meanwhile holds a lock on a file that is gone, which
/// excludes nobody, so the lock counts only while its file is still in place.
pub struct RegistryLock {
    _file: std::fs::File,
}

/// `project`'s registry held against every attachment, when it has one.
///
/// # Errors
/// Its lock cannot be opened or taken.
pub fn hold_registry(project: &Project) -> Result<Option<RegistryLock>> {
    RegistryLock::take_existing(&project.run_dir()?.join(REGISTRY_DIR))
}

impl RegistryLock {
    fn take(dir: &Path, owner: Option<(u32, u32)>) -> Result<Self> {
        let path = dir.join(".lock");
        loop {
            ensure_dir(dir, owner)?;
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&path)
                .with_context(|| format!("cannot open {}", path.display()))?;
            give_to_owner(&path, owner)?;
            if let Some(lock) = Self::lock(file, &path)? {
                return Ok(lock);
            }
        }
    }

    /// Lock a registry that may not have been made, without making it:
    /// `None` when it has no lock file, and so no record stored under one.
    fn take_existing(dir: &Path) -> Result<Option<Self>> {
        let path = dir.join(".lock");
        loop {
            match OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&path)
            {
                Ok(file) => {
                    if let Some(lock) = Self::lock(file, &path)? {
                        return Ok(Some(lock));
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(error) => {
                    return Err(error).with_context(|| format!("cannot open {}", path.display()));
                }
            }
        }
    }

    /// Wait for the lock on `file`, opened at `path`; `None` when `path` no
    /// longer names that file once it is held.
    fn lock(file: std::fs::File, path: &Path) -> Result<Option<Self>> {
        // SAFETY: flock on a descriptor this function owns.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
            bail!(
                "cannot lock {}: {}",
                path.display(),
                std::io::Error::last_os_error()
            );
        }
        let held = file.metadata()?;
        let in_place = std::fs::symlink_metadata(path)
            .is_ok_and(|now| (now.dev(), now.ino()) == (held.dev(), held.ino()));
        Ok(in_place.then_some(Self { _file: file }))
    }
}

/// The attachments `vm` lists, in order.
fn listed<'a>(project: &'a Project, vm: &str) -> Vec<&'a Request> {
    let Some(Node::Seq(names)) = project
        .compose
        .services
        .get(vm)
        .and_then(Node::as_map)
        .and_then(|svc| svc.get("attachments"))
    else {
        return Vec::new();
    };
    names
        .iter()
        .filter_map(|name| project.compose.requests.get(name.as_str()?))
        .collect()
}

/// The interface position of `vm`'s attachment `name`: after its networks, in `attachments` order.
#[must_use]
pub fn interface(project: &Project, vm: &str, name: &str) -> Option<usize> {
    let svc = project.compose.services.get(vm)?.as_map()?;
    let networks = crate::compose::attachments(svc).count();
    let position = listed(project, vm)
        .iter()
        .position(|request| request.name == name)?;
    Some(networks + position)
}

/// Each of `vm`'s attachments with its interface position and the record its launch made.
///
/// # Errors
/// A record is missing or unreadable: the VM was not attached before launch.
pub fn interfaces(project: &Project, vm: &str) -> Result<Vec<(usize, Record)>> {
    listed(project, vm)
        .into_iter()
        .map(|request| {
            let iface = interface(project, vm, &request.name).context("attachment not listed")?;
            let record = Record::read(&record_path(project, vm, &request.name)?)
                .with_context(|| format!("{vm}: attachment {} is not attached", request.name))?;
            Ok((iface, record))
        })
        .collect()
}

/// The record of `vm`'s attachment `name`, kept in its runtime directory.
///
/// # Errors
/// The project has no runtime directory.
pub fn record_path(project: &Project, vm: &str, name: &str) -> Result<PathBuf> {
    Ok(project
        .vm_dir(vm)?
        .join(CONSUMER_DIR)
        .join(format!("{name}.json")))
}

/// The guest path of the CA certificate attachment `name` gives a consumer.
#[must_use]
pub fn guest_ca_path(name: &str) -> String {
    format!("{GUEST_SHARE}/{CA_SHARE_PREFIX}{name}.crt")
}

/// The `{attachment, output}` environment values of `vm`, from the records of its current attachments.
///
/// # Errors
/// A record is missing or names no sentinel for a binding asked for.
pub fn output_values(project: &Project, vm: &str) -> Result<Vec<(String, String)>> {
    let mut values = Vec::new();
    for output in project
        .compose
        .outputs
        .iter()
        .filter(|output| output.vm == vm)
    {
        let record = Record::read(&record_path(project, vm, &output.attachment)?)?;
        let endpoint = || {
            let name = output.endpoint.as_deref().unwrap_or_default();
            record.endpoints.get(name).ok_or_else(|| {
                anyhow!(
                    "{vm}.environment.{}: attachment {} has no endpoint {name}",
                    output.variable,
                    output.attachment
                )
            })
        };
        let proxy = record.endpoints.is_empty();
        let value = match output.output.as_str() {
            "url" if proxy => record.url.clone(),
            "url" => endpoint()?.1.clone(),
            "port" if proxy => record
                .url
                .rsplit_once(':')
                .map_or_else(String::new, |(_, port)| port.to_owned()),
            "port" => endpoint()?.0.to_string(),
            "address" => record
                .provider_address
                .map(|address| address.to_string())
                .with_context(|| {
                    format!(
                        "{vm}.environment.{}: attachment {} records no address; \
                         `pontoon restart {vm}` attaches it afresh",
                        output.variable, output.attachment
                    )
                })?,
            "ca_bundle_path" => guest_ca_path(&output.attachment),
            _ => {
                let binding = output.binding.as_deref().unwrap_or_default();
                record.sentinels.get(binding).cloned().ok_or_else(|| {
                    anyhow!(
                        "{vm}.environment.{}: attachment {} binds no credential {binding}",
                        output.variable,
                        output.attachment
                    )
                })?
            }
        };
        values.push((output.variable.clone(), value));
    }
    Ok(values)
}

/// Attach `vm` to every export it lists, before its QEMU launches: start each
/// shared project if needed, allocate the port, register it with the proxy,
/// and put the CA certificate in the VM's share.
///
/// Returns what keeps the attachments live until the VM's QEMU runs: hold it
/// until the QEMU has taken its pidfile or failed to start. `None` when the
/// VM lists no attachment.
///
/// # Errors
/// No host configuration, the VM already running, an export that is not
/// defined or not granted, a sentinel asked for of a credential the profile
/// does not bind, the shared project failing to start, the segment full, or
/// the registration failing; whatever was allocated is released.
pub fn attach(
    project: &Project,
    vm: &str,
    caller: &Caller,
    status: &mut dyn Write,
) -> Result<Option<Launching>> {
    let requests = listed(project, vm);
    if requests.is_empty() {
        return Ok(None);
    }
    let env = Environ::from_process();
    let host = load_host(vm, &env)?;
    let launching = Launching::begin(&project.pid_file(vm)?, caller.owner)?;
    // Another launch of it finished while this one waited: its records are that QEMU's.
    if let VmState::Running(pid) = project.vm_state(vm)? {
        bail!("{vm} is already running (pid={pid})");
    }
    for request in requests {
        attach_one(project, vm, request, &host, &env, caller, status)
            .with_context(|| format!("{vm}: attachment {}", request.name))?;
    }
    Ok(Some(launching))
}

/// The grant for `vm`'s attachment `request` and the shared project it names.
///
/// # Errors
/// The export is not defined or not granted, or `vm`'s environment asks for an
/// output the attachment does not give.
fn granted_provider(
    project: &Project,
    vm: &str,
    request: &Request,
    host: &Host,
    env: &Environ,
) -> Result<(crate::global::AttachmentGrant, Provider)> {
    let grant = project
        .grants()?
        .require_attachment(&request.grant_key())?
        .clone();
    let provider = Provider::load(host, &request.project, &request.export, env)?;
    for output in project
        .compose
        .outputs
        .iter()
        .filter(|output| output.vm == vm && output.attachment == request.name)
    {
        if let Some(binding) = &output.binding
            && !grant.bindings.contains_key(binding)
        {
            bail!(
                "environment.{} asks for the sentinel of credential {binding}, which {} does \
                 not bind for export {}",
                output.variable,
                grant_holder(project),
                request.grant_key()
            );
        }
    }
    check_outputs(project, vm, request, &provider.export)?;
    Ok((grant, provider))
}

/// Refuse a launch of `vms` whose attachments could not be made: one not
/// granted, or one whose shared project is neither running nor built.
///
/// # Errors
/// As [`attach`], as far as can be told without starting a shared project.
pub fn check_attachable(project: &Project, vms: &[String]) -> Result<()> {
    let env = Environ::from_process();
    let mut host = None;
    for vm in vms {
        for request in listed(project, vm) {
            if host.is_none() {
                host = Some(load_host(vm, &env)?);
            }
            let Some(host) = &host else { continue };
            granted_provider(project, vm, request, host, &env)
                .and_then(|(_, provider)| provider.check_startable())
                .with_context(|| format!("{vm}: attachment {}", request.name))?;
        }
    }
    Ok(())
}

fn load_host(vm: &str, env: &Environ) -> Result<Host> {
    Host::load(env)?.with_context(|| {
        format!(
            "{vm} lists attachments, which name shared projects in \
             $XDG_CONFIG_HOME/pontoon/config.yml, and there is none"
        )
    })
}

fn attach_one(
    project: &Project,
    vm: &str,
    request: &Request,
    host: &Host,
    env: &Environ,
    caller: &Caller,
    status: &mut dyn Write,
) -> Result<()> {
    let (grant, provider) = granted_provider(project, vm, request, host, env)?;
    provider.ensure_running(caller, status)?;
    let certificate = match provider.export.kind {
        crate::export::Kind::HttpProxy => Some(provider.ca_certificate()?),
        crate::export::Kind::Tcp => None,
    };
    let id = format!("{}.{vm}.{}", project.name, request.name);
    let registry = provider.registry()?;
    let _lock = RegistryLock::take(&registry, caller.owner)?;
    let slot = provider.allocate(&registry, &id).with_context(|| {
        format!(
            "export {} has no address left on {} for another attachment",
            request.grant_key(),
            provider.export.subnet
        )
    })?;
    let record = new_record(project, vm, request, &provider, &grant, slot)?;
    let address = record.address;
    let sources = sources_of(&grant.bindings);
    let file_name = id.clone();
    let result = (|| -> Result<()> {
        store(&registry, &file_name, &record, caller.owner)?;
        provider.reload_switch();
        provider.register(&record, &sources, caller.owner)?;
        let dir = project.vm_dir(vm)?;
        ensure_dir(&dir.join("share"), caller.owner)?;
        store(
            &dir.join(CONSUMER_DIR),
            &request.name,
            &record,
            caller.owner,
        )?;
        match &certificate {
            Some(certificate) => write_private(
                &dir.join("share")
                    .join(format!("{CA_SHARE_PREFIX}{}.crt", request.name)),
                certificate,
                caller.owner,
            ),
            None => Ok(()),
        }
    })();
    if let Err(error) = result {
        let _ = std::fs::remove_file(registry.join(format!("{file_name}.json")));
        provider.reload_switch();
        let _ = provider.unregister(&record);
        return Err(error);
    }
    writeln!(
        status,
        "  [{vm}] attachment {} to {} at {address}",
        request.name,
        request.grant_key()
    )?;
    Ok(())
}

/// Refuse `vm`'s outputs from attachment `request` that `export` does not
/// give: a `tcp` export's `url` and `port` name one of its endpoints, and it
/// has no CA or sentinels; an `http-proxy` export has no endpoints.
fn check_outputs(project: &Project, vm: &str, request: &Request, export: &Export) -> Result<()> {
    if export.kind == crate::export::Kind::Tcp && request.intercept.is_some() {
        bail!(
            "attachment {}: intercept is for an http-proxy export, and {} is tcp",
            request.name,
            request.grant_key()
        );
    }
    for output in project
        .compose
        .outputs
        .iter()
        .filter(|output| output.vm == vm && output.attachment == request.name)
    {
        let place = format!("environment.{}", output.variable);
        let kind = export.kind.name();
        match (export.kind, output.output.as_str(), &output.endpoint) {
            (crate::export::Kind::Tcp, "url" | "port", None) => bail!(
                "{place}: export {} is tcp, so {} names one of its endpoints ({}) with endpoint",
                request.grant_key(),
                output.output,
                export
                    .endpoints
                    .keys()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            (crate::export::Kind::Tcp, _, Some(name)) if !export.endpoints.contains_key(name) => {
                bail!(
                    "{place}: export {} has no endpoint {name}; it has {}",
                    request.grant_key(),
                    export
                        .endpoints
                        .keys()
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            }
            (crate::export::Kind::Tcp, "ca_bundle_path" | "sentinel", _) => bail!(
                "{place}: export {} is {kind}, which has no {}",
                request.grant_key(),
                output.output
            ),
            (crate::export::Kind::HttpProxy, _, Some(_)) => bail!(
                "{place}: export {} is {kind}, which has no endpoints",
                request.grant_key()
            ),
            _ => {}
        }
    }
    Ok(())
}

/// The record of `vm`'s attachment `request` in `slot`, with fresh sentinels.
fn new_record(
    project: &Project,
    vm: &str,
    request: &Request,
    provider: &Provider,
    grant: &crate::global::AttachmentGrant,
    slot: u32,
) -> Result<Record> {
    let address = provider
        .export
        .slot_address(slot)
        .context("slot outside the segment")?;
    let iface = interface(project, vm, &request.name).context("attachment not listed")?;
    let mut sentinels = BTreeMap::new();
    let mut credentials = BTreeMap::new();
    for name in grant.bindings.keys() {
        let Some(credential) = provider.export.credentials.get(name) else {
            bail!("export {} has no credential {name}", request.grant_key());
        };
        credentials.insert(name.clone(), credential.clone());
        let random = crate::random::hex::<SENTINEL_BYTES>().context("cannot make a sentinel")?;
        sentinels.insert(name.clone(), format!("pontoon-sentinel-{random}"));
    }
    crate::export::check_intercept(request, &credentials)?;
    let access_log = grant
        .access_log
        .resolve(provider.export.access_log.as_ref());
    // The consumer writes `intercept`; what is logged of it is the host's to say.
    if request.intercept.is_some() && access_log.as_ref().is_some_and(|policy| policy.bodies) {
        bail!(
            "attachment {}: intercept leaves other tunnels unread, and {} logs the bodies of              every request to {}; remove intercept",
            request.name,
            grant_holder(project),
            request.grant_key()
        );
    }
    Ok(Record {
        id: format!("{}.{vm}.{}", project.name, request.name),
        consumer: project.name.clone(),
        service: vm.to_owned(),
        attachment: request.name.clone(),
        provider: provider.project.name.clone(),
        export: provider.export.name.clone(),
        profile: project.grants()?.profile.clone(),
        slot,
        address,
        prefix: provider.export.subnet.prefix,
        mac: slot_mac(slot),
        socket: project.vm_socket(vm, iface)?,
        segment: provider
            .project
            .switch_files(&provider.export.network())?
            .socket,
        pidfile: project.pid_file(vm)?,
        url: match provider.export.kind {
            crate::export::Kind::HttpProxy => provider.export.url(),
            crate::export::Kind::Tcp => format!("tcp://{}", provider.export.proxy_address()),
        },
        provider_address: Some(provider.export.proxy_address()),
        endpoints: provider
            .export
            .endpoints
            .iter()
            .filter_map(|(name, endpoint)| {
                Some((
                    name.clone(),
                    (endpoint.port, provider.export.endpoint_url(name)?),
                ))
            })
            .collect(),
        credentials,
        intercept: request.intercept.clone(),
        access_log,
        bindings: grant
            .bindings
            .iter()
            .map(|(input, granted)| (input.clone(), granted.secret.clone()))
            .collect(),
        sentinels,
    })
}

fn sources_of(bindings: &BTreeMap<String, Grant>) -> BTreeMap<String, Source> {
    bindings
        .iter()
        .map(|(input, grant)| (input.clone(), grant.source.clone()))
        .collect()
}

/// For each of `vms` already running, give its shared projects back any
/// registration they lost (a shared project stopped with `--force`, or
/// restarted without its registry), starting them if needed.
///
/// # Errors
/// A shared project cannot start, or the address a VM was booted with is now another's.
pub fn ensure_registered(
    project: &Project,
    vms: &[String],
    caller: &Caller,
    status: &mut dyn Write,
) -> Result<()> {
    let env = Environ::from_process();
    let mut host = None;
    for vm in vms {
        for request in listed(project, vm) {
            let Ok(record) = Record::read(&record_path(project, vm, &request.name)?) else {
                writeln!(
                    status,
                    "up: {vm} runs without attachment {}; `pontoon restart {vm}` attaches it",
                    request.name
                )?;
                continue;
            };
            if host.is_none() {
                host = Host::load(&env)?;
            }
            let Some(host) = &host else {
                bail!(
                    "{vm} lists attachments, and there is no $XDG_CONFIG_HOME/pontoon/config.yml"
                );
            };
            let provider = Provider::load(host, &record.provider, &record.export, &env)?;
            provider.ensure_running(caller, status)?;
            let registry = provider.registry()?;
            let _lock = RegistryLock::take(&registry, caller.owner)?;
            let records = read_registry(&registry);
            if records.iter().any(|(_, held)| *held == record) {
                continue;
            }
            if let Some((_, other)) = records.iter().find(|(_, other)| {
                other.slot == record.slot && other.id != record.id && other.live()
            }) {
                bail!(
                    "{vm}: its attachment {}'s address {} is now {}'s; `pontoon restart {vm}` \
                     attaches it afresh",
                    request.name,
                    record.address,
                    other.id
                );
            }
            let sources = granted_sources(host, &record)?;
            store(&registry, &record.id, &record, caller.owner)?;
            provider.reload_switch();
            provider.register(&record, &sources, caller.owner)?;
            writeln!(
                status,
                "up: [{vm}] attachment {} registered again with {}.{}",
                request.name, record.provider, record.export
            )?;
        }
    }
    Ok(())
}

/// What grants a project's attachments, for messages.
fn grant_holder(project: &Project) -> String {
    project
        .grants
        .as_ref()
        .ok()
        .and_then(|grants| grants.profile.clone())
        .map_or_else(
            || "no profile".to_owned(),
            |profile| format!("profile {profile}"),
        )
}

/// The secrets a record's profile binds to its credentials, as the host's configuration now has them.
fn granted_sources(host: &Host, record: &Record) -> Result<BTreeMap<String, Source>> {
    let key = format!("{}.{}", record.provider, record.export);
    let Some(profile) = &record.profile else {
        if record.bindings.is_empty() {
            return Ok(BTreeMap::new());
        }
        bail!("attachment {} was granted by no profile", record.id);
    };
    let grants = host.profile(profile)?;
    let grant = grants.require_attachment(&key)?;
    let mut sources = BTreeMap::new();
    for (input, secret) in &record.bindings {
        match grant.bindings.get(input) {
            Some(granted) if granted.secret == *secret => {
                sources.insert(input.clone(), granted.source.clone());
            }
            _ => bail!(
                "attachment {}: profile {profile} no longer binds {input} to {secret}",
                record.id
            ),
        }
    }
    Ok(sources)
}

/// Revoke the attachments of `vms`, stopped or about to be removed: take each
/// from its shared project's registry and proxy, and drop its record.
///
/// Each registry is locked while it is changed, so no caller may hold its lock.
///
/// # Errors
/// `status` cannot be written. A shared project that is gone or not running
/// only has its registry entry removed.
pub fn revoke(project: &Project, vms: &[String], status: &mut dyn Write) -> Result<()> {
    let env = Environ::from_process();
    let host = Host::load(&env).ok().flatten();
    for vm in vms {
        let Ok(dir) = project.vm_dir(vm).map(|dir| dir.join(CONSUMER_DIR)) else {
            continue;
        };
        for (path, record) in read_registry(&dir) {
            if let Some(provider) = host
                .as_ref()
                .and_then(|host| Provider::load(host, &record.provider, &record.export, &env).ok())
                && let Ok(registry) = provider.registry()
            {
                match RegistryLock::take_existing(&registry) {
                    Ok(Some(_lock)) => {
                        let entry = registry.join(format!("{}.json", record.id));
                        if Record::read(&entry).is_ok_and(|held| held == record) {
                            let _ = std::fs::remove_file(&entry);
                            provider.reload_switch();
                            if let Err(error) = provider.unregister(&record) {
                                writeln!(status, "warning: {vm}: {error:#}")?;
                            }
                        }
                    }
                    Ok(None) => {}
                    // Left in the registry, it is dropped as a dead consumer's by the next attachment.
                    Err(error) => writeln!(status, "warning: {vm}: {error:#}")?,
                }
            }
            let _ = std::fs::remove_file(&path);
            let share = project.vm_dir(vm)?.join("share");
            let _ =
                remove_entry(&share.join(format!("{CA_SHARE_PREFIX}{}.crt", record.attachment)));
            writeln!(
                status,
                "  [{vm}] attachment {} to {}.{} revoked",
                record.attachment, record.provider, record.export
            )?;
        }
    }
    Ok(())
}

/// The attachments of `project`'s exports served by any of `vms` whose consumers run or are being launched.
#[must_use]
pub fn live_consumers(project: &Project, vms: &[String]) -> Vec<Record> {
    let Ok(run_dir) = project.run_dir() else {
        return Vec::new();
    };
    if !project
        .compose
        .exports
        .values()
        .any(|export| vms.contains(&export.service))
    {
        return Vec::new();
    }
    read_registry(&run_dir.join(REGISTRY_DIR))
        .into_iter()
        .map(|(_, record)| record)
        .filter(Record::live)
        .collect()
}

/// Refuse to stop `vms` of a shared project while consumers are attached to
/// its exports, unless `force`; forced, their registrations are dropped.
///
/// # Errors
/// Consumers are attached and `force` is not given, or forced, the registry
/// cannot be locked or a record cannot be removed.
pub fn guard_provider(
    project: &Project,
    vms: &[String],
    force: bool,
    verb: &str,
    status: &mut dyn Write,
) -> Result<()> {
    let live = live_consumers(project, vms);
    if live.is_empty() {
        return Ok(());
    }
    let names: Vec<&str> = live.iter().map(|record| record.id.as_str()).collect();
    if !force {
        bail!(
            "{} serves {} attached consumer{}: {}; stopping it cuts them off — stop them first, \
             or `pontoon -p {} {verb} --force`",
            project.name,
            live.len(),
            if live.len() == 1 { "" } else { "s" },
            names.join(", "),
            project.name
        );
    }
    writeln!(
        status,
        "{verb}: cutting off attached consumers {}",
        names.join(", ")
    )?;
    if let Ok(run_dir) = project.run_dir() {
        let registry = run_dir.join(REGISTRY_DIR);
        // Only the records go: the lock file stays for whoever holds or waits on it.
        let _lock = RegistryLock::take_existing(&registry)?;
        for (path, _) in read_registry(&registry) {
            std::fs::remove_file(&path)
                .with_context(|| format!("cannot remove {}", path.display()))?;
        }
    }
    Ok(())
}

/// After an export's service launched, give its proxy back every registration
/// of a consumer running or being launched, and drop the rest.
///
/// # Errors
/// `status` cannot be written; a registration that cannot be given back is
/// dropped with a warning, so its consumer is refused rather than served.
pub fn replay(
    project: &Project,
    launched: &[String],
    owner: Option<(u32, u32)>,
    status: &mut dyn Write,
) -> Result<()> {
    let exports: Vec<&Export> = project
        .compose
        .exports
        .values()
        .filter(|export| launched.contains(&export.service))
        .collect();
    if exports.is_empty() {
        return Ok(());
    }
    let env = Environ::from_process();
    let host = Host::load(&env)?;
    let registry = project.run_dir()?.join(REGISTRY_DIR);
    let _lock = RegistryLock::take(&registry, owner)?;
    for export in exports {
        let provider = Provider {
            project: project.clone(),
            export: export.clone(),
        };
        for (path, record) in read_registry(&registry) {
            if record.export != export.name {
                continue;
            }
            if !record.live() {
                let _ = std::fs::remove_file(&path);
                continue;
            }
            let given = host
                .as_ref()
                .context("no $XDG_CONFIG_HOME/pontoon/config.yml")
                .and_then(|host| granted_sources(host, &record))
                .and_then(|sources| provider.register(&record, &sources, owner));
            match given {
                Ok(()) => writeln!(
                    status,
                    "  [{}] attachment {} restored",
                    export.service, record.id
                )?,
                Err(error) => {
                    let _ = std::fs::remove_file(&path);
                    writeln!(
                        status,
                        "warning: attachment {} dropped: {error:#}",
                        record.id
                    )?;
                }
            }
        }
        provider.reload_switch();
    }
    Ok(())
}

/// Make the CA and access log directories of each export served by one of `vms`, which its service mounts.
///
/// # Errors
/// A directory cannot be made.
pub fn prepare_provider(
    project: &Project,
    vms: &[String],
    owner: Option<(u32, u32)>,
) -> Result<()> {
    for export in project.compose.exports.values() {
        if vms.contains(&export.service) {
            ensure_dir(&ca_dir(project, &export.name)?, owner)?;
            if export.kind == crate::export::Kind::HttpProxy {
                ensure_dir(&access_log_dir(project, &export.name)?, owner)?;
            }
        }
    }
    Ok(())
}
