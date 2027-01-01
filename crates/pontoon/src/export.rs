//! Exports: what a global project offers other projects, and the grants and
//! requests that attach a consumer to one.
//!
//! An export is one of two types. Either way each consumer VM that attaches
//! gets its own port on an isolated segment to the export's service (see
//! [`crate::switch`]), its own address, and reaches only the export's ports.
//!
//! - `http-proxy`: the service runs the stdlib `http-proxy` layer, and a
//!   consumer also gets generated sentinels for the credentials its profile
//!   binds. The proxy guards credentials: each is bound to one destination and
//!   header, and its sentinel is replaced only on a request there. Where
//!   consumers may connect is not the proxy's concern but the provider's networks'.
//! - `tcp`: the service runs whatever it likes, and the export names its
//!   `endpoints`, each a TCP port with the scheme and path of its URL; a
//!   consumer takes an endpoint's URL, port, or the service's address.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use anyhow::{Result, bail};

use crate::hostnet::Cidr;
use crate::paths::valid_name;
use crate::yaml::{Map, Node, repr_str};

/// The export type of an intercepting proxy guarding credentials.
pub const HTTP_PROXY: &str = "http-proxy";
/// The export type of a plain TCP service with named endpoints.
pub const TCP: &str = "tcp";
/// The stdlib layer an `http-proxy` export's service must run.
pub const PROXY_LAYER: &str = "http-proxy";
/// The port the proxy listens on when the export names none.
pub const DEFAULT_PORT: u16 = 3128;
/// The attachment segment's subnet when the export names none.
pub const DEFAULT_SUBNET: &str = "10.254.0.0/24";
/// Where the proxy VM keeps the CA pontoon gives it, mounted from the provider's state directory.
pub const GUEST_CA_DIR: &str = "/var/lib/pontoon-proxy/ca";
/// Where the proxy VM keeps the access log, mounted from the provider's state directory.
pub const GUEST_ACCESS_LOG_DIR: &str = "/var/lib/pontoon-proxy/access-log";
/// The file the proxy creates once it listens; the export service's healthcheck waits for it.
pub const GUEST_READY: &str = "/run/pontoon-proxy/ready";
/// Where the proxy reads registrations, one directory per consumer address.
pub const GUEST_ATTACHMENTS: &str = "/run/pontoon-proxy/attachments";
/// The values `start` takes: the provider is started when it is not running.
pub const START_IF_NEEDED: &str = "if-needed";

const EXPORT_KEYS: [&str; 7] = [
    "service",
    "type",
    "port",
    "network",
    "credentials",
    "endpoints",
    "access_log",
];
const ACCESS_LOG_KEYS: [&str; 4] = ["bodies", "body_limit", "max_age_days", "max_size"];
const ENDPOINT_KEYS: [&str; 3] = ["port", "scheme", "path"];
const NETWORK_KEYS: [&str; 3] = ["isolation", "access", "subnet"];
const CREDENTIAL_KEYS: [&str; 4] = ["host", "port", "header", "scheme"];
const REQUEST_KEYS: [&str; 4] = ["project", "export", "start", "intercept"];
const GRANT_KEYS: [&str; 2] = ["bindings", "access_log"];
/// The outputs a consumer's environment may take from an attachment.
pub const OUTPUTS: [&str; 5] = ["url", "address", "port", "ca_bundle_path", "sentinel"];

/// What an export serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The stdlib intercepting proxy, guarding credentials.
    HttpProxy,
    /// A plain TCP service at its endpoints.
    Tcp,
}

impl Kind {
    /// Its `type`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::HttpProxy => HTTP_PROXY,
            Self::Tcp => TCP,
        }
    }
}

/// A port of a `tcp` export's service, and how its URL is written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    /// The TCP port.
    pub port: u16,
    /// The URL's scheme, `http` unless named.
    pub scheme: String,
    /// The URL's path, empty or from `/`.
    pub path: String,
}

/// An export a global project offers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Export {
    /// Its name under `exports`.
    pub name: String,
    /// What it serves.
    pub kind: Kind,
    /// The service that runs the proxy or the TCP service.
    pub service: String,
    /// The port the proxy listens on; unused by a `tcp` export.
    pub port: u16,
    /// A `tcp` export's endpoints, by name.
    pub endpoints: BTreeMap<String, Endpoint>,
    /// The attachment segment: the proxy at its first host address, consumers after it.
    pub subnet: Cidr,
    /// The credentials a profile may bind for its consumers, by name.
    pub credentials: BTreeMap<String, Credential>,
    /// What its proxy logs of a consumer whose grant does not say.
    pub access_log: Option<AccessLog>,
}

/// What an `http-proxy` export's proxy logs of one attachment's requests, in
/// files on the host that outlive the proxy.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccessLog {
    /// Whether bodies are logged, beside each request's headers.
    pub bodies: bool,
    /// Most bytes of one body logged; all of it without one.
    pub body_limit: Option<u64>,
    /// Max age of a day's log, in days; no limit without one.
    pub max_age_days: Option<u64>,
    /// Max size of the attachment's log, in bytes, the oldest days going first.
    pub max_size: Option<u64>,
}

impl AccessLog {
    /// The policy as the registration and the attachment's record carry it.
    #[must_use]
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "bodies": self.bodies,
            "body_limit": self.body_limit,
            "max_age_days": self.max_age_days,
            "max_size": self.max_size,
        })
    }

    /// A policy as [`AccessLog::to_json`] wrote it.
    #[must_use]
    pub fn from_json(value: &serde_json::Value) -> Option<Self> {
        let number = |key: &str| value.get(key).and_then(serde_json::Value::as_u64);
        Some(Self {
            bodies: value.get("bodies")?.as_bool()?,
            body_limit: number("body_limit"),
            max_age_days: number("max_age_days"),
            max_size: number("max_size"),
        })
    }
}

/// What a profile's grant says of the access log of its consumers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum AccessLogGrant {
    /// Nothing: the export's own `access_log` applies.
    #[default]
    Inherit,
    /// `access_log: false`: no access log, whatever the export says.
    Off,
    /// Its own policy, in place of the export's.
    Policy(AccessLog),
}

impl AccessLogGrant {
    /// The policy for a consumer of an export whose own is `export`.
    #[must_use]
    pub fn resolve(&self, export: Option<&AccessLog>) -> Option<AccessLog> {
        match self {
            Self::Inherit => export.cloned(),
            Self::Off => None,
            Self::Policy(policy) => Some(policy.clone()),
        }
    }
}

/// Where a credential goes: the one destination and header the proxy puts it
/// in, in place of the consumer's sentinel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credential {
    /// A lowercase host name, or `*.suffix`.
    pub host: String,
    /// Its port.
    pub port: u16,
    /// The header, lowercase.
    pub header: String,
    /// The scheme before the value (`Bearer`), if any.
    pub scheme: Option<String>,
}

impl Export {
    /// The proxy's address on the attachment segment: the subnet's first host.
    #[must_use]
    pub fn proxy_address(&self) -> Ipv4Addr {
        nth_host(self.subnet, 1).unwrap_or(self.subnet.address)
    }

    /// The address of attachment slot `slot` (1 and up), if the subnet has room for it.
    #[must_use]
    pub fn slot_address(&self, slot: u32) -> Option<Ipv4Addr> {
        nth_host(self.subnet, slot.checked_add(1)?)
    }

    /// How many attachments the segment has addresses for: all its hosts but the proxy.
    #[must_use]
    pub fn capacity(&self) -> u32 {
        (1_u32 << (32 - u32::from(self.subnet.prefix))).saturating_sub(3)
    }

    /// The URL consumers set as their proxy.
    #[must_use]
    pub fn url(&self) -> String {
        format!("http://{}:{}", self.proxy_address(), self.port)
    }

    /// The URL of endpoint `name` of a `tcp` export.
    #[must_use]
    pub fn endpoint_url(&self, name: &str) -> Option<String> {
        let endpoint = self.endpoints.get(name)?;
        Some(format!(
            "{}://{}:{}{}",
            endpoint.scheme,
            self.proxy_address(),
            endpoint.port,
            endpoint.path
        ))
    }

    /// Every port a consumer may reach: the proxy's, or each endpoint's.
    #[must_use]
    pub fn ports(&self) -> Vec<u16> {
        match self.kind {
            Kind::HttpProxy => vec![self.port],
            Kind::Tcp => self
                .endpoints
                .values()
                .map(|endpoint| endpoint.port)
                .collect(),
        }
    }

    /// The provider network that carries the export's segment.
    #[must_use]
    pub fn network(&self) -> String {
        network_name(&self.name)
    }
}

/// The provider network name an export's segment takes.
#[must_use]
pub fn network_name(export: &str) -> String {
    format!("export-{export}")
}

/// The `n`th address after `subnet`'s network address, when it is a host address of it.
fn nth_host(subnet: Cidr, n: u32) -> Option<Ipv4Addr> {
    let network = u32::from(subnet.network().address);
    let address = Ipv4Addr::from(network.checked_add(n)?);
    (subnet.contains(address) && address != subnet.broadcast()).then_some(address)
}

/// A consumer's request to attach to another project's export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// Its name under `attachments`.
    pub name: String,
    /// The global project that exports it.
    pub project: String,
    /// The export.
    pub export: String,
    /// The hosts whose tunnels an `http-proxy` export intercepts, each a
    /// lowercase host or `*.suffix`; `None` intercepts every one.
    pub intercept: Option<Vec<String>>,
}

/// Whether `patterns` cover `host`, itself a host or `*.suffix`: every name
/// it can be matches one of them.
#[must_use]
pub fn covers(patterns: &[String], host: &str) -> bool {
    let name = host.strip_prefix("*.").unwrap_or(host);
    patterns.iter().any(|pattern| {
        pattern == host
            || pattern
                .strip_prefix("*.")
                .is_some_and(|suffix| name.ends_with(&format!(".{suffix}")))
    })
}

/// Refuse a request whose `intercept` leaves out a host one of its bound
/// `credentials` goes to: the proxy swaps a sentinel only where it reads the
/// tunnel.
///
/// # Errors
/// The host left out, naming the credential.
pub fn check_intercept(
    request: &Request,
    credentials: &BTreeMap<String, Credential>,
) -> Result<()> {
    let Some(hosts) = &request.intercept else {
        return Ok(());
    };
    if let Some((name, credential)) = credentials
        .iter()
        .find(|(_, credential)| !covers(hosts, &credential.host))
    {
        bail!(
            "attachment {}: intercept leaves out {}, where credential {name}'s sentinel is \
             swapped for its secret; add it",
            request.name,
            credential.host
        );
    }
    Ok(())
}

impl Request {
    /// The key a profile grants it under: `<project>.<export>`.
    #[must_use]
    pub fn grant_key(&self) -> String {
        format!("{}.{}", self.project, self.export)
    }
}

/// What a profile grants a consumer of one export: the secret bound to each
/// of the export's credentials it may use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    /// Credential → key under the top-level secrets.
    pub bindings: BTreeMap<String, String>,
    /// What the access log keeps of the consumer's traffic.
    pub access_log: AccessLogGrant,
}

/// An environment variable a consumer service takes from one of its attachments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Output {
    /// The service.
    pub vm: String,
    /// The variable.
    pub variable: String,
    /// The attachment, one the service lists.
    pub attachment: String,
    /// One of [`OUTPUTS`].
    pub output: String,
    /// For a `sentinel`, the credential whose sentinel it is.
    pub binding: Option<String>,
    /// For a `url` or `port` of a `tcp` export, the endpoint's name.
    pub endpoint: Option<String>,
}

/// Take the `{attachment, output, binding}` values out of service `vm`'s
/// `environment`, leaving the plain ones, and check each against the
/// attachments it lists, each one of `requests`.
///
/// # Errors
/// A malformed value, an attachment the service does not list, an unknown
/// output, or a binding missing from a sentinel or given to anything else.
pub fn take_outputs(
    vm: &str,
    svc: &mut Map,
    requests: &BTreeMap<String, Request>,
) -> Result<Vec<Output>> {
    let listed: Vec<String> = match svc.get("attachments") {
        None => Vec::new(),
        Some(node) if node.is_null() => Vec::new(),
        Some(Node::Seq(items)) => {
            let mut listed: Vec<String> = Vec::new();
            for item in items {
                match item.as_str().filter(|name| requests.contains_key(*name)) {
                    Some(name) if !listed.iter().any(|seen| seen == name) => {
                        listed.push(name.to_owned());
                    }
                    Some(name) => bail!("{vm}.attachments lists {name} twice"),
                    None => bail!(
                        "{vm}.attachments: {} is not a key under the top-level attachments",
                        item.repr()
                    ),
                }
            }
            listed
        }
        Some(other) => bail!(
            "{vm}.attachments must be a list of the top-level attachments' names, got {}",
            other.repr()
        ),
    };
    if listed.is_empty() {
        svc.remove("attachments");
    } else {
        svc.set(
            "attachments",
            Node::Seq(listed.iter().map(Node::string).collect()),
        );
    }
    let Some(Node::Map(environment)) = svc.get_mut("environment") else {
        return Ok(Vec::new());
    };
    let mut outputs = Vec::new();
    let mut kept = Map::new();
    for (key, value) in environment.iter() {
        if value.as_map().is_none() {
            kept.insert(key.clone(), value.clone());
            continue;
        }
        let variable = key.to_text();
        let place = format!("{vm}.environment.{variable}");
        let reference = mapping(
            value,
            &place,
            &["attachment", "output", "binding", "endpoint"],
        )?;
        let Some(attachment) = reference.get("attachment").and_then(Node::as_str) else {
            bail!("{place}.attachment is required: one of the attachments {vm} lists");
        };
        if !listed.iter().any(|name| name == attachment) {
            bail!("{place}.attachment {attachment} is not one {vm} lists under attachments");
        }
        let output = reference.get("output").and_then(Node::as_str).unwrap_or("");
        if !OUTPUTS.contains(&output) {
            bail!("{place}.output must be one of {}", OUTPUTS.join(", "));
        }
        let binding = reference
            .get("binding")
            .map(|binding| {
                binding
                    .as_str()
                    .filter(|name| valid_name(name))
                    .map(str::to_owned)
                    .ok_or_else(|| anyhow::anyhow!("{place}.binding must name a credential"))
            })
            .transpose()?;
        if (output == "sentinel") != binding.is_some() {
            bail!(
                "{place}: binding names the credential whose sentinel a sentinel output \
                 takes; it is required for sentinel and refused otherwise"
            );
        }
        let endpoint = reference
            .get("endpoint")
            .map(|endpoint| {
                endpoint
                    .as_str()
                    .filter(|name| valid_name(name))
                    .map(str::to_owned)
                    .ok_or_else(|| anyhow::anyhow!("{place}.endpoint must name an endpoint"))
            })
            .transpose()?;
        if endpoint.is_some() && !matches!(output, "url" | "port") {
            bail!("{place}: endpoint picks a tcp export's url or port; {output} takes none");
        }
        outputs.push(Output {
            vm: vm.to_owned(),
            variable,
            attachment: attachment.to_owned(),
            output: output.to_owned(),
            binding,
            endpoint,
        });
    }
    *environment = kept;
    Ok(outputs)
}

/// A project's `exports`, absent or null being none.
///
/// # Errors
/// A malformed export or credential.
pub fn parse_exports(node: Option<&Node>, place: &str) -> Result<BTreeMap<String, Export>> {
    let mut exports = BTreeMap::new();
    for (name, export) in entries(node, place, "an export")? {
        let place = format!("{place}.{name}");
        let export = export_definition(&name, &export, &place)?;
        exports.insert(name, export);
    }
    Ok(exports)
}

fn export_definition(name: &str, node: &Node, place: &str) -> Result<Export> {
    let map = mapping(node, place, &EXPORT_KEYS)?;
    let Some(service) = map
        .get("service")
        .and_then(Node::as_str)
        .filter(|service| valid_name(service))
    else {
        bail!("{place}.service is required: the service that runs the proxy");
    };
    let kind = match map.get("type").and_then(Node::as_str) {
        Some(HTTP_PROXY) => Kind::HttpProxy,
        Some(TCP) => Kind::Tcp,
        other => bail!(
            "{place}.type must be {HTTP_PROXY} or {TCP}, got {}",
            other.map_or_else(|| "nothing".to_owned(), repr_str)
        ),
    };
    let only = |key: &str, of: Kind| -> Result<()> {
        if kind != of && map.get(key).is_some() {
            bail!(
                "{place}.{key} is for a {} export, and this one is {}",
                of.name(),
                kind.name()
            );
        }
        Ok(())
    };
    only("port", Kind::HttpProxy)?;
    only("credentials", Kind::HttpProxy)?;
    only("endpoints", Kind::Tcp)?;
    only("access_log", Kind::HttpProxy)?;
    let access_log = match map.get("access_log").filter(|node| !node.is_null()) {
        None => None,
        Some(node) => Some(access_log_definition(node, &format!("{place}.access_log"))?),
    };
    let port = match map.get("port") {
        None => DEFAULT_PORT,
        Some(port) => port_number(port, &format!("{place}.port"))?,
    };
    let endpoints = endpoint_definitions(map.get("endpoints"), &format!("{place}.endpoints"))?;
    if kind == Kind::Tcp && endpoints.is_empty() {
        bail!(
            "{place}.endpoints is required for a tcp export: name each port consumers reach, as \
             {{web: {{port: 8080}}}}"
        );
    }
    let mut subnet = Cidr::parse(DEFAULT_SUBNET).unwrap_or(Cidr {
        address: Ipv4Addr::new(10, 254, 0, 0),
        prefix: 24,
    });
    if let Some(network) = map.get("network").filter(|node| !node.is_null()) {
        let network_place = format!("{place}.network");
        let network = mapping(network, &network_place, &NETWORK_KEYS)?;
        fixed(network, "isolation", "per-attachment", &network_place)?;
        fixed(network, "access", "proxy-only", &network_place)?;
        if let Some(text) = network.get("subnet") {
            subnet = text
                .as_str()
                .and_then(Cidr::parse)
                .filter(|cidr| (16..=28).contains(&cidr.prefix))
                .map(Cidr::network)
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "{network_place}.subnet must be an IPv4 ADDRESS/PREFIX with a prefix of 16 \
                         to 28, got {}",
                        text.repr()
                    )
                })?;
        }
    }
    let mut credentials = BTreeMap::new();
    for (credential, definition) in entries(
        map.get("credentials"),
        &format!("{place}.credentials"),
        "a credential",
    )? {
        let credential_place = format!("{place}.credentials.{credential}");
        credentials.insert(
            credential,
            credential_definition(&definition, &credential_place)?,
        );
    }
    Ok(Export {
        name: name.to_owned(),
        kind,
        service: service.to_owned(),
        port,
        endpoints,
        subnet,
        credentials,
        access_log,
    })
}

/// An `access_log` policy: `{bodies, body_limit, max_age_days, max_size}`, each optional.
fn access_log_definition(node: &Node, place: &str) -> Result<AccessLog> {
    let map = mapping(node, place, &ACCESS_LOG_KEYS)?;
    let bodies = match map.get("bodies") {
        None => false,
        Some(bodies) => bodies.as_bool().ok_or_else(|| {
            anyhow::anyhow!(
                "{place}.bodies must be true or false, got {}",
                bodies.repr()
            )
        })?,
    };
    let size = |key: &str| -> Result<Option<u64>> {
        map.get(key)
            .filter(|node| !node.is_null())
            .map(|node| {
                node.scalar_text().and_then(byte_size).ok_or_else(|| {
                    anyhow::anyhow!(
                        "{place}.{key} must be a size in bytes, or with k, m or g (64m), got {}",
                        node.repr()
                    )
                })
            })
            .transpose()
    };
    let max_age_days = map
        .get("max_age_days")
        .filter(|node| !node.is_null())
        .map(|node| {
            node.scalar_text()
                .and_then(|text| text.parse::<u64>().ok())
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "{place}.max_age_days must be a number of days, got {}",
                        node.repr()
                    )
                })
        })
        .transpose()?;
    let body_limit = size("body_limit")?;
    if body_limit.is_some() && !bodies {
        bail!("{place}.body_limit limits bodies, which bodies: true logs");
    }
    Ok(AccessLog {
        bodies,
        body_limit,
        max_age_days,
        max_size: size("max_size")?,
    })
}

/// The bytes `text` names: a number, or one with `k`, `m` or `g` for binary multiples.
fn byte_size(text: &str) -> Option<u64> {
    let (digits, scale) = match text.as_bytes().last()? {
        b'k' => (&text[..text.len() - 1], 1 << 10),
        b'm' => (&text[..text.len() - 1], 1 << 20),
        b'g' => (&text[..text.len() - 1], 1 << 30),
        _ => (text, 1_u64),
    };
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u64>().ok()?.checked_mul(scale)
}

fn endpoint_definitions(node: Option<&Node>, place: &str) -> Result<BTreeMap<String, Endpoint>> {
    let mut endpoints: BTreeMap<String, Endpoint> = BTreeMap::new();
    for (name, definition) in entries(node, place, "an endpoint")? {
        let place = format!("{place}.{name}");
        let map = mapping(&definition, &place, &ENDPOINT_KEYS)?;
        let Some(port) = map.get("port") else {
            bail!("{place}.port is required: the TCP port the service listens on");
        };
        let port = port_number(port, &format!("{place}.port"))?;
        if let Some((other, _)) = endpoints.iter().find(|(_, endpoint)| endpoint.port == port) {
            bail!("{place}.port {port} is endpoint {other}'s too; give each endpoint its own port");
        }
        let scheme = match map.get("scheme") {
            None => "http".to_owned(),
            Some(scheme) => scheme
                .as_str()
                .filter(|scheme| {
                    scheme.starts_with(|c: char| c.is_ascii_lowercase())
                        && scheme.chars().all(|c| {
                            c.is_ascii_lowercase() || c.is_ascii_digit() || "+.-".contains(c)
                        })
                })
                .map(str::to_owned)
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "{place}.scheme must be a lowercase URL scheme such as grpc, got {}",
                        scheme.repr()
                    )
                })?,
        };
        let path = match map.get("path") {
            None => String::new(),
            Some(path) => path
                .as_str()
                .filter(|path| {
                    path.starts_with('/')
                        && path
                            .chars()
                            .all(|c| c.is_ascii_graphic() && c != '?' && c != '#')
                })
                .map(str::to_owned)
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "{place}.path must be a URL path from /, with no query, got {}",
                        path.repr()
                    )
                })?,
        };
        endpoints.insert(name, Endpoint { port, scheme, path });
    }
    Ok(endpoints)
}

fn credential_definition(node: &Node, place: &str) -> Result<Credential> {
    let map = mapping(node, place, &CREDENTIAL_KEYS)?;
    let Some(host) = map
        .get("host")
        .and_then(Node::as_str)
        .filter(|host| valid_host(host))
    else {
        bail!(
            "{place}.host must be a lowercase host name or *.suffix, got {}",
            map.get("host")
                .map_or_else(|| "nothing".to_owned(), Node::repr)
        );
    };
    let port = match map.get("port") {
        None => 443,
        Some(port) => port_number(port, &format!("{place}.port"))?,
    };
    let Some(header) = map
        .get("header")
        .and_then(Node::as_str)
        .filter(|header| is_token(header))
    else {
        bail!("{place}.header is required: the HTTP header the credential goes in");
    };
    let scheme = match map.get("scheme") {
        None => None,
        Some(scheme) => match scheme.as_str().filter(|scheme| is_token(scheme)) {
            Some(scheme) => Some(scheme.to_owned()),
            None => bail!(
                "{place}.scheme must be an authorization scheme such as Bearer, got {}",
                scheme.repr()
            ),
        },
    };
    Ok(Credential {
        host: host.to_owned(),
        port,
        header: header.to_ascii_lowercase(),
        scheme,
    })
}

/// A project's `attachments`: what it asks of other projects' exports.
///
/// # Errors
/// A malformed request.
pub fn parse_requests(node: Option<&Node>, place: &str) -> Result<BTreeMap<String, Request>> {
    let mut requests = BTreeMap::new();
    for (name, request) in entries(node, place, "an attachment")? {
        let request_place = format!("{place}.{name}");
        let map = mapping(&request, &request_place, &REQUEST_KEYS)?;
        let field = |key: &str, what: &str| -> Result<String> {
            map.get(key)
                .and_then(Node::as_str)
                .filter(|value| valid_name(value))
                .map(str::to_owned)
                .ok_or_else(|| anyhow::anyhow!("{request_place}.{key} is required: {what}"))
        };
        let project = field("project", "the global project that exports it")?;
        let export = field("export", "the export under that project's exports")?;
        fixed(map, "start", START_IF_NEEDED, &request_place)?;
        let intercept = match map.get("intercept") {
            None => None,
            Some(Node::Seq(hosts)) if !hosts.is_empty() => Some(
                hosts
                    .iter()
                    .map(|host| {
                        host.as_str()
                            .filter(|host| valid_host(host))
                            .map(str::to_owned)
                            .ok_or_else(|| {
                                anyhow::anyhow!(
                                    "{request_place}.intercept holds lowercase host names or \
                                     *.suffix, got {}",
                                    host.repr()
                                )
                            })
                    })
                    .collect::<Result<_>>()?,
            ),
            Some(other) => bail!(
                "{request_place}.intercept must be a nonempty list of hosts, got {}",
                other.repr()
            ),
        };
        requests.insert(
            name.clone(),
            Request {
                name,
                project,
                export,
                intercept,
            },
        );
    }
    Ok(requests)
}

/// A profile's `attachments`: grants keyed `<project>.<export>`, each binding
/// some of the export's credentials to top-level secrets.
///
/// # Errors
/// A grant naming an export, credential or secret that does not exist.
pub fn parse_grants(
    node: Option<&Node>,
    place: &str,
    exports: &dyn Fn(&str) -> Option<BTreeMap<String, Export>>,
    secret_defined: &dyn Fn(&str) -> bool,
) -> Result<BTreeMap<String, Grant>> {
    let map = match node {
        None => return Ok(BTreeMap::new()),
        Some(node) if node.is_null() => return Ok(BTreeMap::new()),
        Some(Node::Map(map)) => map,
        Some(other) => bail!("{place} must be a mapping, got {}", other.repr()),
    };
    let mut grants = BTreeMap::new();
    for (key, value) in map.iter() {
        let written = key.to_text();
        let Some((project, export)) = written
            .split_once('.')
            .filter(|(project, export)| valid_name(project) && valid_name(export))
        else {
            bail!("{place}: {} is not PROJECT.EXPORT", key.repr());
        };
        let grant_place = format!("{place}.{written}");
        let Some(provided) = exports(project) else {
            bail!("{grant_place}: projects does not define {project}");
        };
        let Some(export) = provided.get(export) else {
            bail!("{grant_place}: project {project} exports no {export}");
        };
        let grant = mapping(value, &grant_place, &GRANT_KEYS)?;
        let mut bindings = BTreeMap::new();
        for (credential, secret) in entries(
            grant.get("bindings"),
            &format!("{grant_place}.bindings"),
            "a binding",
        )? {
            if !export.credentials.contains_key(&credential) {
                bail!(
                    "{grant_place}.bindings.{credential}: export {written} has no credential {credential}"
                );
            }
            match secret.as_str().filter(|secret| secret_defined(secret)) {
                Some(secret) => bindings.insert(credential, secret.to_owned()),
                None => bail!(
                    "{grant_place}.bindings.{credential} must be a key under the top-level \
                     secrets, got {}",
                    secret.repr()
                ),
            };
        }
        let log_place = format!("{grant_place}.access_log");
        let access_log = match grant.get("access_log") {
            None => AccessLogGrant::Inherit,
            Some(node) if node.is_null() => AccessLogGrant::Inherit,
            Some(node) if export.kind != Kind::HttpProxy => bail!(
                "{log_place} is for an http-proxy export, and {written} is {}; got {}",
                export.kind.name(),
                node.repr()
            ),
            Some(node) if node.as_bool() == Some(false) => AccessLogGrant::Off,
            Some(node) => AccessLogGrant::Policy(access_log_definition(node, &log_place)?),
        };
        grants.insert(
            written.clone(),
            Grant {
                bindings,
                access_log,
            },
        );
    }
    Ok(grants)
}

/// Whether `host` is a lowercase DNS name, or `*.` and one.
fn valid_host(host: &str) -> bool {
    let name = host.strip_prefix("*.").unwrap_or(host);
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// Whether `text` is an HTTP token: a header name or auth scheme.
fn is_token(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn port_number(node: &Node, place: &str) -> Result<u16> {
    node.scalar_text()
        .and_then(|text| text.parse::<u16>().ok())
        .filter(|port| *port != 0)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "{place} must be a port from 1 to 65535, got {}",
                node.repr()
            )
        })
}

/// A key that, when present, may take only `value`.
fn fixed(map: &Map, key: &str, value: &str, place: &str) -> Result<()> {
    match map.get(key) {
        None => Ok(()),
        Some(node) if node.as_str() == Some(value) => Ok(()),
        Some(node) => bail!(
            "{place}.{key} must be {value}, the one supported, got {}",
            node.repr()
        ),
    }
}

fn mapping<'a>(node: &'a Node, place: &str, known: &[&str]) -> Result<&'a Map> {
    let Some(map) = node.as_map() else {
        bail!("{place} must be a mapping, got {}", node.repr());
    };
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
    Ok(map)
}

/// A mapping keyed by valid names; absent or null is empty.
fn entries(node: Option<&Node>, place: &str, what: &str) -> Result<Vec<(String, Node)>> {
    let map = match node {
        None => return Ok(Vec::new()),
        Some(node) if node.is_null() => return Ok(Vec::new()),
        Some(Node::Map(map)) => map,
        Some(other) => bail!("{place} must be a mapping, got {}", other.repr()),
    };
    map.iter()
        .map(|(name, value)| match name.as_str().filter(|name| valid_name(name)) {
            Some(name) => Ok((name.to_owned(), value.clone())),
            None => bail!(
                "{place}: invalid name {} for {what}: must be lowercase letters, digits, '-' or \
                 '_', starting with a letter or digit",
                name.repr()
            ),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(text: &str) -> Result<BTreeMap<String, Export>> {
        let node = crate::yaml::parse(text).unwrap();
        parse_exports(node.as_ref(), "exports")
    }

    const PROXY: &str = "
http:
  service: proxy
  type: http-proxy
  credentials:
    api:
      host: api.example.com
      header: Authorization
      scheme: Bearer
    other:
      host: '*.example.org'
      port: 8443
      header: x-api-key
";

    #[test]
    fn an_export_reads_with_its_defaults() {
        let exports = parsed(PROXY).unwrap();
        let export = &exports["http"];
        assert_eq!(export.port, 3128);
        assert_eq!(export.subnet.to_string(), "10.254.0.0/24");
        assert_eq!(export.proxy_address(), Ipv4Addr::new(10, 254, 0, 1));
        assert_eq!(export.slot_address(1), Some(Ipv4Addr::new(10, 254, 0, 2)));
        assert_eq!(
            export.slot_address(253),
            Some(Ipv4Addr::new(10, 254, 0, 254))
        );
        assert_eq!(export.slot_address(254), None);
        assert_eq!(export.capacity(), 253);
        assert_eq!(export.url(), "http://10.254.0.1:3128");
        let api = &export.credentials["api"];
        assert_eq!((api.port, api.header.as_str()), (443, "authorization"));
        assert_eq!(api.scheme.as_deref(), Some("Bearer"));
        assert_eq!(export.credentials["other"].host, "*.example.org");
        assert_eq!(export.credentials["other"].scheme, None);
    }

    #[test]
    fn unsupported_values_are_refused_with_where_they_are() {
        for (from, to, said) in [
            ("type: http-proxy", "type: socks", "exports.http.type"),
            (
                "host: api.example.com",
                "host: API.example.com",
                "host must be",
            ),
            ("port: 8443", "port: 0", "port must be"),
            (
                "header: x-api-key",
                "header: 'x api key'",
                "header is required",
            ),
            (
                "  credentials:",
                "  policies: {}\n  credentials:",
                "unknown key 'policies'",
            ),
            (
                "      scheme: Bearer",
                "      scheme: Bearer\n      allow: []",
                "unknown key 'allow'",
            ),
        ] {
            let error = parsed(&PROXY.replace(from, to)).unwrap_err().to_string();
            assert!(error.contains(said), "{to}: {error}");
        }
    }

    const CACHE: &str = "
cache:
  service: cache
  type: tcp
  network: {subnet: 10.254.1.0/24}
  endpoints:
    bazel: {port: 9092, scheme: grpc}
    actions: {port: 3000}
    npm: {port: 4873, path: /}
";

    #[test]
    fn a_tcp_export_reads_its_endpoints_and_their_urls() {
        let exports = parsed(CACHE).unwrap();
        let export = &exports["cache"];
        assert_eq!(export.kind, Kind::Tcp);
        assert_eq!(export.ports(), vec![3000, 9092, 4873]);
        assert_eq!(
            export.endpoint_url("bazel").as_deref(),
            Some("grpc://10.254.1.1:9092")
        );
        assert_eq!(
            export.endpoint_url("actions").as_deref(),
            Some("http://10.254.1.1:3000")
        );
        assert_eq!(
            export.endpoint_url("npm").as_deref(),
            Some("http://10.254.1.1:4873/")
        );
        assert_eq!(export.endpoint_url("other"), None);
        assert!(export.credentials.is_empty());
    }

    #[test]
    fn a_tcp_export_refuses_what_is_not_its_own() {
        for (from, to, said) in [
            (
                "  type: tcp",
                "  type: tcp\n  port: 80",
                "port is for a http-proxy export",
            ),
            (
                "  type: tcp",
                "  type: tcp\n  credentials: {}",
                "credentials is for a http-proxy export",
            ),
            ("    bazel: {port: 9092, scheme: grpc}\n", "", ""),
            ("{port: 3000}", "{port: 9092}", "is endpoint bazel's too"),
            ("{port: 3000}", "{scheme: http}", "port is required"),
            ("scheme: grpc", "scheme: GRPC", "lowercase URL scheme"),
            ("path: /", "path: '/?x=1'", "no query"),
            ("path: /", "path: x", "URL path from /"),
            ("    actions:", "    Actions:", "invalid name"),
        ] {
            let text = CACHE.replace(from, to);
            let result = parsed(&text);
            if said.is_empty() {
                assert!(result.is_ok(), "{to}: {result:?}");
                continue;
            }
            let error = result.unwrap_err().to_string();
            assert!(error.contains(said), "{to}: {error}");
        }
        let bare = "web: {service: web, type: tcp}";
        let error = parsed(bare).unwrap_err().to_string();
        assert!(error.contains("endpoints is required"), "{error}");
        let proxy = PROXY.replace("  type: http-proxy", "  type: http-proxy\n  endpoints: {}");
        let error = parsed(&proxy).unwrap_err().to_string();
        assert!(error.contains("endpoints is for a tcp export"), "{error}");
    }

    #[test]
    fn grants_bind_defined_credentials_to_defined_secrets() {
        let exports = parsed(PROXY).unwrap();
        let lookup = |project: &str| (project == "egress").then(|| exports.clone());
        let defined = |secret: &str| secret == "token";
        let grant = |text: &str| {
            let node = crate::yaml::parse(text).unwrap();
            parse_grants(node.as_ref(), "profiles.p.attachments", &lookup, &defined)
        };
        let ok = grant("egress.http: {bindings: {api: token}}").unwrap();
        assert_eq!(ok["egress.http"].bindings["api"], "token");
        assert!(
            grant("egress.http: {}").unwrap()["egress.http"]
                .bindings
                .is_empty()
        );
        for (text, said) in [
            ("egress.http: {bindings: {api: nope}}", "top-level secrets"),
            ("egress.http: {bindings: {x: token}}", "has no credential x"),
            ("egress.http: {policy: api}", "unknown key 'policy'"),
            ("egress.ftp: {}", "exports no ftp"),
            ("other.http: {}", "does not define other"),
            ("http: {}", "is not PROJECT.EXPORT"),
        ] {
            let error = grant(text).unwrap_err().to_string();
            assert!(error.contains(said), "{text}: {error}");
        }
    }

    #[test]
    fn an_access_log_policy_reads_on_an_export_and_a_grant_replaces_it() {
        let logged = PROXY.replace(
            "  type: http-proxy",
            "  type: http-proxy\n  access_log: {max_age_days: 30}",
        );
        let exports = parsed(&logged).unwrap();
        let default = exports["http"].access_log.clone();
        assert_eq!(
            default,
            Some(AccessLog {
                max_age_days: Some(30),
                ..AccessLog::default()
            })
        );
        let lookup = |project: &str| (project == "egress").then(|| exports.clone());
        let grant = |text: &str| {
            let node = crate::yaml::parse(text).unwrap();
            parse_grants(node.as_ref(), "profiles.p.attachments", &lookup, &|_| true)
                .map(|grants| grants["egress.http"].access_log.resolve(default.as_ref()))
        };
        assert_eq!(grant("egress.http: {}").unwrap(), default);
        assert_eq!(grant("egress.http: {access_log: false}").unwrap(), None);
        assert_eq!(
            grant("egress.http: {access_log: {bodies: true, body_limit: 64m, max_size: 2g}}")
                .unwrap(),
            Some(AccessLog {
                bodies: true,
                body_limit: Some(64 << 20),
                max_age_days: None,
                max_size: Some(2 << 30),
            })
        );
        for (text, said) in [
            (
                "egress.http: {access_log: {body: true}}",
                "unknown key 'body'",
            ),
            (
                "egress.http: {access_log: {bodies: 1}}",
                "bodies must be true or false",
            ),
            (
                "egress.http: {access_log: {body_limit: 1m}}",
                "bodies: true logs",
            ),
            (
                "egress.http: {access_log: {max_size: 2t}}",
                "must be a size in bytes",
            ),
            (
                "egress.http: {access_log: {max_age_days: soon}}",
                "must be a number of days",
            ),
            ("egress.http: {access_log: true}", "must be a mapping"),
        ] {
            let error = grant(text).unwrap_err().to_string();
            assert!(error.contains(said), "{text}: {error}");
        }
        let cache = CACHE.replace("  type: tcp", "  type: tcp\n  access_log: {}");
        let error = parsed(&cache).unwrap_err().to_string();
        assert!(
            error.contains("access_log is for a http-proxy export"),
            "{error}"
        );
    }

    #[test]
    fn an_access_log_policy_survives_its_json() {
        let policy = AccessLog {
            bodies: true,
            body_limit: None,
            max_age_days: Some(365),
            max_size: Some(1 << 40),
        };
        assert_eq!(AccessLog::from_json(&policy.to_json()), Some(policy));
        assert_eq!(AccessLog::from_json(&serde_json::Value::Null), None);
    }

    #[test]
    fn intercept_patterns_cover_hosts_and_narrower_patterns() {
        let patterns = [
            "api.anthropic.com".to_owned(),
            "*.githubusercontent.com".to_owned(),
        ];
        for (host, covered) in [
            ("api.anthropic.com", true),
            ("anthropic.com", false),
            ("results-receiver.actions.githubusercontent.com", true),
            ("*.actions.githubusercontent.com", true),
            ("*.githubusercontent.com", true),
            ("githubusercontent.com", false),
            ("*.anthropic.com", false),
        ] {
            assert_eq!(covers(&patterns, host), covered, "{host}");
        }
    }

    #[test]
    fn an_intercept_must_cover_every_bound_credential() {
        let request = |intercept: Option<&[&str]>| Request {
            name: "outbound".to_owned(),
            project: "egress".to_owned(),
            export: "http".to_owned(),
            intercept: intercept.map(|hosts| hosts.iter().map(|&h| h.to_owned()).collect()),
        };
        let credentials = BTreeMap::from([(
            "claude".to_owned(),
            Credential {
                host: "api.anthropic.com".to_owned(),
                port: 443,
                header: "authorization".to_owned(),
                scheme: Some("Bearer".to_owned()),
            },
        )]);
        check_intercept(&request(None), &credentials).unwrap();
        check_intercept(&request(Some(&["api.anthropic.com"])), &credentials).unwrap();
        check_intercept(
            &request(Some(&["*.blob.core.windows.net"])),
            &BTreeMap::new(),
        )
        .unwrap();
        let error = check_intercept(&request(Some(&["*.blob.core.windows.net"])), &credentials)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("intercept leaves out api.anthropic.com, where credential claude's"),
            "{error}"
        );
    }

    #[test]
    fn a_request_names_project_and_export() {
        let node =
            crate::yaml::parse("outbound: {project: egress, export: http, start: if-needed}")
                .unwrap();
        let requests = parse_requests(node.as_ref(), "attachments").unwrap();
        assert_eq!(requests["outbound"].grant_key(), "egress.http");
        assert_eq!(requests["outbound"].intercept, None);
        let node = crate::yaml::parse(
            "outbound: {project: egress, export: http, intercept: [api.github.com, '*.blob.core.windows.net']}",
        )
        .unwrap();
        let requests = parse_requests(node.as_ref(), "attachments").unwrap();
        assert_eq!(
            requests["outbound"].intercept.as_deref(),
            Some(
                &[
                    "api.github.com".to_owned(),
                    "*.blob.core.windows.net".to_owned()
                ][..]
            )
        );
        for text in [
            "outbound: {project: egress, export: http, start: always}",
            "outbound: {project: egress, export: http, policy: api}",
            "outbound: {project: egress, export: http, intercept: []}",
            "outbound: {project: egress, export: http, intercept: api.github.com}",
            "outbound: {project: egress, export: http, intercept: [API.github.com]}",
            "outbound: {project: egress, export: http, intercept: ['a.*.com']}",
        ] {
            let node = crate::yaml::parse(text).unwrap();
            assert!(
                parse_requests(node.as_ref(), "attachments").is_err(),
                "{text}"
            );
        }
    }
}
