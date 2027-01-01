//! Attachment registrations, as pontoon writes them into the proxy's VM.
//!
//! Each consumer attachment is a directory named by the consumer's address on
//! the export network, `<dir>/<IPv4>/`, holding `attachment.json` and its
//! credentials under `secrets/<binding>`. pontoon renames a complete directory
//! into place to register and removes it to revoke, and the host's switch lets
//! a consumer send only from its own address, so the peer's address names its
//! registration. Registrations are read afresh for every request.

use std::io::Read as _;
use std::net::IpAddr;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use hyper::header::{HeaderName, HeaderValue};
use serde_json::{Map, Value};

use crate::access_log::Policy;

/// The registration file in an attachment's directory.
const FILE: &str = "attachment.json";
/// The directory of an attachment's credentials, one file per binding.
const SECRETS: &str = "secrets";
/// Largest registration or credential read.
const FILE_MAX: u64 = 64 * 1024;

const ATTACHMENT_KEYS: [&str; 7] = [
    "id",
    "consumer",
    "service",
    "attachment",
    "credentials",
    "intercept",
    "access_log",
];
const CREDENTIAL_KEYS: [&str; 6] = ["binding", "host", "port", "header", "scheme", "sentinel"];

/// One consumer attachment's registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registration {
    /// The attachment's identity: `<consumer>.<service>.<attachment>`.
    pub id: String,
    /// The consumer project instance.
    pub consumer: String,
    /// The credentials bound for it, each to its one destination.
    pub credentials: Vec<Credential>,
    /// The hosts whose tunnels are intercepted, each lowercase or `*.suffix`;
    /// `None` intercepts every tunnel.
    pub intercept: Option<Vec<String>>,
    /// What the access log keeps of its traffic; `None` logs nothing.
    pub access_log: Option<Policy>,
    dir: PathBuf,
}

/// A credential bound to one destination and header, and the sentinel the
/// consumer sends in its place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credential {
    /// Its name, its file under `secrets/`.
    pub binding: String,
    /// The destination host: lowercase, or `*.suffix` for any host under it.
    pub host: String,
    /// The destination port.
    pub port: u16,
    /// The header carrying the credential.
    pub header: HeaderName,
    /// The scheme before the value, as in `Bearer <token>`; none for a bare value.
    pub scheme: Option<String>,
    /// The value the consumer sends in place of the credential.
    pub sentinel: String,
}

/// What the registration directory holds for a peer.
#[derive(Debug)]
pub enum Lookup {
    /// A valid registration.
    Found(Registration),
    /// Nothing is registered for the peer.
    Missing,
    /// A registration that does not parse; refused as if absent.
    Invalid(anyhow::Error),
}

/// Whether `host` is `pattern`: the same host, or under the suffix of a `*.suffix` pattern.
#[must_use]
pub fn host_matches(pattern: &str, host: &str) -> bool {
    pattern == host
        || pattern.strip_prefix("*.").is_some_and(|suffix| {
            host.strip_suffix(suffix)
                .is_some_and(|prefix| prefix.len() > 1 && prefix.ends_with('.'))
        })
}

/// Whether `host` can be a destination host or `*.suffix` pattern.
fn valid_host_pattern(host: &str) -> bool {
    !host.is_empty()
        && host.bytes().all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || byte == b'.'
                || byte == b'-'
                || byte == b'*'
        })
        && host
            .rfind('*')
            .is_none_or(|at| at == 0 && host.starts_with("*."))
}

impl Credential {
    /// Whether `host` on `port` is the destination this credential is bound to.
    #[must_use]
    pub fn bound_to(&self, host: &str, port: u16) -> bool {
        port == self.port && host_matches(&self.host, host)
    }

    /// The header value the consumer sends for the credential.
    #[must_use]
    pub fn expected(&self) -> String {
        match &self.scheme {
            Some(scheme) => format!("{scheme} {}", self.sentinel),
            None => self.sentinel.clone(),
        }
    }

    /// The header value carrying `secret`.
    ///
    /// # Errors
    /// The value is not a valid header value.
    pub fn value(&self, secret: &str) -> Result<HeaderValue> {
        let text = match &self.scheme {
            Some(scheme) => format!("{scheme} {secret}"),
            None => secret.to_owned(),
        };
        HeaderValue::from_str(&text).map_err(|_| anyhow!("credential is not a header value"))
    }
}

impl Registration {
    /// Whether a tunnel to `host` is intercepted: every one, unless the
    /// attachment names which. An attachment whose bodies are logged has
    /// every tunnel intercepted, since a tunnel passed unread has no body to log.
    #[must_use]
    pub fn intercepts(&self, host: &str) -> bool {
        self.access_log.as_ref().is_some_and(|policy| policy.bodies)
            || self
                .intercept
                .as_ref()
                .is_none_or(|patterns| patterns.iter().any(|pattern| host_matches(pattern, host)))
    }

    /// Every sentinel this attachment was given.
    pub fn sentinels(&self) -> impl Iterator<Item = &str> {
        self.credentials
            .iter()
            .map(|credential| credential.sentinel.as_str())
    }

    /// The secret bound to `binding`, read now.
    ///
    /// # Errors
    /// It is missing, unreadable, empty or not visible ASCII.
    pub fn secret(&self, binding: &str) -> Result<String> {
        let bytes = read_small(&self.dir.join(SECRETS).join(binding))?
            .ok_or_else(|| anyhow!("credential {binding} is missing"))?;
        let text = String::from_utf8(bytes).map_err(|_| anyhow!("credential is not text"))?;
        let token = text.trim_end_matches(['\r', '\n']);
        if token.is_empty() || !token.bytes().all(|byte| byte.is_ascii_graphic()) {
            bail!("credential {binding} is empty or not visible ASCII");
        }
        Ok(token.to_owned())
    }
}

/// The registration for `peer` under `dir`.
#[must_use]
pub fn lookup(dir: &Path, peer: IpAddr) -> Lookup {
    let IpAddr::V4(address) = peer else {
        return Lookup::Missing;
    };
    let attachment = dir.join(address.to_string());
    match read_small(&attachment.join(FILE)) {
        Ok(None) => Lookup::Missing,
        Ok(Some(bytes)) => match parse(&bytes, attachment) {
            Ok(registration) => Lookup::Found(registration),
            Err(error) => Lookup::Invalid(error),
        },
        Err(error) => Lookup::Invalid(error),
    }
}

/// A small regular file's bytes, never through a symlink; `None` when missing.
fn read_small(path: &Path) -> Result<Option<Vec<u8>>> {
    let mut file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(file) => file,
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            return Ok(None);
        }
        Err(error) => return Err(error).with_context(|| format!("cannot open {}", path.display())),
    };
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > FILE_MAX {
        bail!("{} is not a small regular file", path.display());
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .with_context(|| format!("cannot read {}", path.display()))?;
    Ok(Some(bytes))
}

/// A registration from `attachment.json`'s bytes; every key known, every value of its shape.
///
/// # Errors
/// Malformed JSON, an unknown or missing key, or a value of the wrong shape.
pub fn parse(bytes: &[u8], dir: PathBuf) -> Result<Registration> {
    let value: Value = serde_json::from_slice(bytes).context("attachment.json is not JSON")?;
    let root = object(&value, "attachment.json", &ATTACHMENT_KEYS)?;
    let text = |key: &str| -> Result<String> {
        root.get(key)
            .and_then(Value::as_str)
            .filter(|text| !text.is_empty())
            .map(str::to_owned)
            .ok_or_else(|| anyhow!("attachment.json: {key} must be a nonempty string"))
    };
    let id = text("id")?;
    let consumer = text("consumer")?;
    text("service")?;
    text("attachment")?;
    let Some(entries) = root.get("credentials").and_then(Value::as_array) else {
        bail!("attachment.json: credentials must be a list");
    };
    let credentials = entries
        .iter()
        .enumerate()
        .map(|(index, entry)| credential(entry, &format!("credentials[{index}]")))
        .collect::<Result<_>>()?;
    let intercept = match root.get("intercept") {
        None | Some(Value::Null) => None,
        Some(Value::Array(hosts)) => Some(
            hosts
                .iter()
                .map(|host| {
                    host.as_str()
                        .filter(|host| valid_host_pattern(host))
                        .map(str::to_owned)
                        .ok_or_else(|| {
                            anyhow!("attachment.json: intercept holds lowercase hosts or *.suffix")
                        })
                })
                .collect::<Result<_>>()?,
        ),
        Some(_) => bail!("attachment.json: intercept must be a list of hosts"),
    };
    let access_log = match root.get("access_log") {
        None | Some(Value::Null) => None,
        Some(policy) => Some(Policy::parse(policy).context("attachment.json")?),
    };
    Ok(Registration {
        id,
        consumer,
        credentials,
        intercept,
        access_log,
        dir,
    })
}

fn credential(value: &Value, place: &str) -> Result<Credential> {
    let entry = object(value, place, &CREDENTIAL_KEYS)?;
    let host = entry
        .get("host")
        .and_then(Value::as_str)
        .filter(|host| valid_host_pattern(host))
        .ok_or_else(|| anyhow!("{place}.host must be a lowercase host or *.suffix"))?;
    let port = entry
        .get("port")
        .and_then(Value::as_u64)
        .and_then(|port| u16::try_from(port).ok())
        .filter(|port| *port != 0)
        .ok_or_else(|| anyhow!("{place}.port must be a port number"))?;
    let header = entry
        .get("header")
        .and_then(Value::as_str)
        .and_then(|name| HeaderName::from_bytes(name.as_bytes()).ok())
        .ok_or_else(|| anyhow!("{place}.header must be a header name"))?;
    let scheme = match entry.get("scheme") {
        None | Some(Value::Null) => None,
        Some(scheme) => Some(
            scheme
                .as_str()
                .filter(|scheme| visible(scheme))
                .map(str::to_owned)
                .ok_or_else(|| anyhow!("{place}.scheme must be a word"))?,
        ),
    };
    let sentinel = entry
        .get("sentinel")
        .and_then(Value::as_str)
        .filter(|sentinel| visible(sentinel))
        .map(str::to_owned)
        .ok_or_else(|| anyhow!("{place}.sentinel must be visible ASCII"))?;
    let binding = entry
        .get("binding")
        .and_then(Value::as_str)
        .filter(|binding| {
            binding
                .bytes()
                .next()
                .is_some_and(|first| first.is_ascii_lowercase() || first.is_ascii_digit())
                && binding.bytes().all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || byte == b'-'
                        || byte == b'_'
                })
        })
        .map(str::to_owned)
        .ok_or_else(|| anyhow!("{place}.binding must be a name"))?;
    Ok(Credential {
        binding,
        host: host.to_owned(),
        port,
        header,
        scheme,
        sentinel,
    })
}

/// Nonempty visible ASCII, no spaces.
fn visible(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_graphic())
}

fn object<'a>(value: &'a Value, place: &str, keys: &[&str]) -> Result<&'a Map<String, Value>> {
    let Some(map) = value.as_object() else {
        bail!("{place} must be an object");
    };
    if let Some(unknown) = map.keys().find(|key| !keys.contains(&key.as_str())) {
        bail!("{place}: unknown key {unknown:?}");
    }
    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registration(json: &str) -> Result<Registration> {
        parse(json.as_bytes(), PathBuf::from("/nowhere"))
    }

    const VALID: &str = r#"{"id":"w.default.outbound","consumer":"w","service":"default","attachment":"outbound",
        "credentials":[{"binding":"api_token","host":"api.example.com","port":443,"header":"Authorization","scheme":"Bearer","sentinel":"abc"},
                       {"binding":"other","host":"*.example.org","port":8443,"header":"x-api-key","sentinel":"def"}]}"#;

    #[test]
    fn a_registration_parses_and_binds_each_credential_to_its_destination() -> Result<()> {
        let parsed = registration(VALID)?;
        assert_eq!(parsed.id, "w.default.outbound");
        let api = &parsed.credentials[0];
        assert_eq!(api.header, hyper::header::AUTHORIZATION);
        assert_eq!(api.expected(), "Bearer abc");
        assert!(api.bound_to("api.example.com", 443));
        assert!(!api.bound_to("api.example.com", 80));
        assert!(!api.bound_to("evil.com", 443));
        let other = &parsed.credentials[1];
        assert_eq!(other.expected(), "def");
        assert!(other.bound_to("a.example.org", 8443));
        assert!(!other.bound_to("example.org", 8443));
        assert_eq!(parsed.sentinels().collect::<Vec<_>>(), ["abc", "def"]);
        Ok(())
    }

    #[test]
    fn logged_bodies_have_every_tunnel_intercepted() -> Result<()> {
        let named = VALID.replacen('{', r#"{"intercept":["api.example.com"],"#, 1);
        assert!(!registration(&named)?.intercepts("other.example"));
        let headers_only = named.replacen('{', r#"{"access_log":{"max_age_days":7},"#, 1);
        let parsed = registration(&headers_only)?;
        assert_eq!(
            parsed
                .access_log
                .as_ref()
                .and_then(|policy| policy.max_age_days),
            Some(7)
        );
        assert!(!parsed.intercepts("other.example"));
        let bodies = named.replacen('{', r#"{"access_log":{"bodies":true},"#, 1);
        assert!(registration(&bodies)?.intercepts("other.example"));
        Ok(())
    }

    #[test]
    fn unknown_keys_and_bad_shapes_are_refused() {
        for bad in [
            VALID.replace("\"consumer\"", "\"extra\":1,\"consumer\""),
            VALID.replace("\"port\":443,", "\"port\":443,\"tls\":1,"),
            VALID.replace("api_token", "../escape"),
            VALID.replace("\"sentinel\":\"abc\"", "\"sentinel\":\"a b\""),
            VALID.replace("*.example.org", "a.*.org"),
            VALID.replace("\"port\":8443", "\"port\":0"),
            VALID.replace("\"header\":\"x-api-key\",", ""),
            VALID.replacen('{', r#"{"access_log":{"body":true},"#, 1),
            "[]".to_owned(),
        ] {
            assert!(registration(&bad).is_err(), "{bad}");
        }
    }
}
