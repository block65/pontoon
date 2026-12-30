//! An intercepting HTTP proxy one VM runs for many consumer VMs, each through
//! its own attachment: its own sentinels and the credentials they stand for,
//! each bound to one destination, registered by pontoon under the consumer's
//! address on the export network. It forwards every request; it guards the
//! credentials, not where consumers may go, which is the network's concern.
//! An attachment that names the hosts to intercept has every other tunnel
//! passed through unread (see tunnel.rs).

mod access_log;
mod api;
mod ca;
mod capture;
mod flows;
mod registry;
mod tunnel;

use std::borrow::Cow;
use std::collections::HashMap;
use std::convert::Infallible;
use std::env;
use std::error::Error as StdError;
use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context as TaskContext, Poll};
use std::time::Instant;

use anyhow::{Context, Result, anyhow, bail};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::header::{CONNECTION, HOST, HeaderName};
use hyper::http::uri::PathAndQuery;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode, Uri, Version};
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use pontoon_proxy_proto::BodyKind;
use rcgen::{CertificateParams, Issuer, KeyPair};
use rustls_pki_types::pem::PemObject as _;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::json;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::{ClientConfig, RootCertStore, ServerConfig};
use tower_service::Service;
use tracing::{error, info, warn};

use crate::access_log::AccessLog;
use crate::capture::Tap;
use crate::flows::{Flows, Record};
use crate::registry::{Lookup, Registration};

type BoxError = Box<dyn StdError + Send + Sync>;
type ProxyBody = UnsyncBoxBody<Bytes, BoxError>;
type ProxyClient = Client<hyper_rustls::HttpsConnector<Guarded>, ProxyBody>;

const DEFAULT_ATTACHMENTS: &str = "/run/pontoon-proxy/attachments";
const DEFAULT_CA_DIR: &str = "/var/lib/pontoon-proxy/ca";
const DEFAULT_READY: &str = "/run/pontoon-proxy/ready";
/// Mebibytes of flows held for clients unless `PROXY_FLOWS_MEMORY_MB` says otherwise.
const DEFAULT_FLOWS_MEMORY_MB: usize = 16;

struct Settings {
    listen: SocketAddr,
    attachments: PathBuf,
    ca_dir: PathBuf,
    ready: PathBuf,
    capture_bodies: capture::Limit,
    upstream_ca: Option<PathBuf>,
    /// Where the flow protocol is served, on loopback; nowhere without one.
    flows: Option<SocketAddr>,
    /// Bytes of flows held for its clients.
    flows_memory: usize,
    /// Where the access log is kept; without it logged attachments are refused.
    access_log: Option<PathBuf>,
}

impl Settings {
    fn from_env() -> Result<Self> {
        let path = |name: &str, default: &str| {
            PathBuf::from(
                env::var_os(name)
                    .filter(|value| !value.is_empty())
                    .unwrap_or_else(|| default.into()),
            )
        };
        let flows = env::var("PROXY_FLOWS_LISTEN")
            .ok()
            .filter(|value| !value.is_empty())
            .map(|value| value.parse::<SocketAddr>())
            .transpose()
            .context("PROXY_FLOWS_LISTEN must be an IP:port")?;
        // Loopback is all a published port needs, and all the proxy can tell
        // apart from a destination: see `Guarded`.
        if flows.is_some_and(|flows| !flows.ip().is_loopback() || flows.port() == 0) {
            bail!("PROXY_FLOWS_LISTEN must be a port on a loopback address");
        }
        let flows_memory = api::budget(match env::var("PROXY_FLOWS_MEMORY_MB") {
            Ok(value) if !value.is_empty() => value
                .parse::<usize>()
                .context("PROXY_FLOWS_MEMORY_MB must be a number of mebibytes")?,
            _ => DEFAULT_FLOWS_MEMORY_MB,
        })?;
        Ok(Self {
            listen: env::var("PROXY_LISTEN")
                .context("PROXY_LISTEN is required")?
                .parse()
                .context("PROXY_LISTEN must be an IP:port")?,
            attachments: path("PROXY_ATTACHMENTS", DEFAULT_ATTACHMENTS),
            ca_dir: path("PROXY_CA_DIR", DEFAULT_CA_DIR),
            ready: path("PROXY_READY", DEFAULT_READY),
            capture_bodies: capture::Limit::parse(
                env::var("PROXY_CAPTURE_BODIES").ok().as_deref(),
            )?,
            upstream_ca: env::var_os("PROXY_UPSTREAM_CA_FILE")
                .filter(|value| !value.is_empty())
                .map(PathBuf::from),
            flows,
            flows_memory,
            access_log: env::var_os("PROXY_ACCESS_LOG")
                .filter(|value| !value.is_empty())
                .map(PathBuf::from),
        })
    }
}

/// The upstream connector, which never connects to the proxy's own flow
/// protocol: a consumer naming it as a destination would otherwise read every
/// consumer's flows. The address a connection reached is what is checked, so no name or
/// spelling of loopback gets past it.
#[derive(Clone)]
struct Guarded {
    connector: HttpConnector,
    /// The flow protocol's port on loopback, when it is served.
    flows_port: Option<u16>,
}

impl Service<Uri> for Guarded {
    type Response = TokioIo<TcpStream>;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, BoxError>> + Send>>;

    fn poll_ready(&mut self, context: &mut TaskContext<'_>) -> Poll<Result<(), BoxError>> {
        self.connector.poll_ready(context).map_err(Into::into)
    }

    fn call(&mut self, destination: Uri) -> Self::Future {
        let connecting = self.connector.call(destination);
        let flows_port = self.flows_port;
        Box::pin(async move {
            let stream = connecting.await?;
            if is_flow_protocol(stream.inner().peer_addr()?, flows_port) {
                return Err(FLOW_PROTOCOL_REFUSED.into());
            }
            Ok(stream)
        })
    }
}

/// The refusal of a connection that reached the proxy's own flow protocol.
const FLOW_PROTOCOL_REFUSED: &str = "the proxy's own flow protocol is not a destination";

/// Whether a connection that reached `peer` reached the flow protocol, served
/// on loopback at `flows_port`.
fn is_flow_protocol(peer: SocketAddr, flows_port: Option<u16>) -> bool {
    flows_port == Some(peer.port()) && peer.ip().to_canonical().is_loopback()
}

/// Which attachment a connection, and every event about it, belongs to:
/// the registration found for its peer when it was accepted, if any.
#[derive(Debug, Default)]
pub struct Ident {
    attachment: Option<String>,
    consumer: Option<String>,
}

/// One accepted client connection.
struct Connection {
    peer: SocketAddr,
    ident: Arc<Ident>,
}

#[derive(Clone)]
struct Destination {
    /// Lowercase, as it is connected to, certified and matched: an IPv6
    /// address without the brackets a URI puts around it.
    host: String,
    port: u16,
}

impl Destination {
    /// The destination `authority` names, on `default_port` when it names none.
    fn new(authority: &hyper::http::uri::Authority, default_port: u16) -> Self {
        let host = authority.host();
        let host = host
            .strip_prefix('[')
            .and_then(|address| address.strip_suffix(']'))
            .unwrap_or(host);
        Self {
            host: host.to_ascii_lowercase(),
            port: authority.port_u16().unwrap_or(default_port),
        }
    }

    /// The host as a URI and a Host header write it: an IPv6 address in brackets.
    fn uri_host(&self) -> Cow<'_, str> {
        if self.host.contains(':') {
            Cow::Owned(format!("[{}]", self.host))
        } else {
            Cow::Borrowed(&self.host)
        }
    }
}

/// Leaf certificates kept for reuse. Consumers choose the hosts, so the
/// number kept is bounded, the least recently used going first.
const LEAF_CACHE: usize = 64;

struct Authority {
    certificate: String,
    key: String,
    cache: std::sync::Mutex<LeafCache<Arc<ServerConfig>>>,
}

/// The [`LEAF_CACHE`] most recently used leaf configurations, by host.
struct LeafCache<V> {
    configs: HashMap<String, V>,
    /// Hosts, least recently used first.
    order: std::collections::VecDeque<String>,
}

impl<V> Default for LeafCache<V> {
    fn default() -> Self {
        Self {
            configs: HashMap::new(),
            order: std::collections::VecDeque::new(),
        }
    }
}

impl<V: Clone> LeafCache<V> {
    fn get(&mut self, host: &str) -> Option<V> {
        let config = self.configs.get(host).cloned()?;
        self.touch(host);
        Some(config)
    }

    fn insert(&mut self, host: &str, config: V) {
        if self.configs.insert(host.to_owned(), config).is_some() {
            self.touch(host);
            return;
        }
        self.order.push_back(host.to_owned());
        while self.order.len() > LEAF_CACHE {
            if let Some(oldest) = self.order.pop_front() {
                self.configs.remove(&oldest);
            }
        }
    }

    fn touch(&mut self, host: &str) {
        if let Some(at) = self.order.iter().position(|known| known == host) {
            let known = self.order.remove(at);
            self.order.extend(known);
        }
    }
}

impl Authority {
    fn cache(&self) -> std::sync::MutexGuard<'_, LeafCache<Arc<ServerConfig>>> {
        self.cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    async fn config_for(&self, host: &str) -> Result<Arc<ServerConfig>> {
        if let Some(config) = self.cache().get(host) {
            return Ok(config);
        }
        let certificate = self.certificate.clone();
        let key = self.key.clone();
        let host_owned = host.to_owned();
        let config = tokio::task::spawn_blocking(move || -> Result<Arc<ServerConfig>> {
            let ca_key = KeyPair::from_pem(&key).context("invalid proxy CA key")?;
            let issuer = Issuer::from_ca_cert_pem(&certificate, ca_key)
                .context("invalid proxy CA certificate")?;
            let leaf_key = KeyPair::generate().context("cannot generate leaf key")?;
            let mut params = CertificateParams::new(vec![host_owned])?;
            // Strict verifiers (Python's default) refuse a certificate that
            // does not name the key that signed it.
            params.use_authority_key_identifier_extension = true;
            let leaf = params
                .signed_by(&leaf_key, &issuer)
                .context("cannot sign leaf certificate")?;
            let cert = CertificateDer::from(leaf.der().to_vec());
            let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
            let mut config = ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .context("cannot build TLS server config")?;
            config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            Ok(Arc::new(config))
        })
        .await
        .context("certificate task failed")??;
        self.cache().insert(host, Arc::clone(&config));
        Ok(config)
    }
}

/// A denied request: what the denial event and the response carry.
struct Denial {
    status: StatusCode,
    reason: &'static str,
    /// The destination host holds a sentinel, so the event leaves it out.
    redact_host: bool,
}

impl Denial {
    fn new(status: StatusCode, reason: &'static str) -> Self {
        Self {
            status,
            reason,
            redact_host: false,
        }
    }

    fn forbidden(reason: &'static str) -> Self {
        Self::new(StatusCode::FORBIDDEN, reason)
    }

    /// A sentinel headed out in the destination's own name.
    fn sentinel_in_host() -> Self {
        Self {
            redact_host: true,
            ..Self::forbidden(SENTINEL_LEAVES)
        }
    }
}

/// The refusal of a request that would carry a sentinel where its secret is not bound.
const SENTINEL_LEAVES: &str = "sentinel cannot leave its destination";
/// The refusal of a logged attachment's request that cannot be logged.
const ACCESS_LOG_UNAVAILABLE: &str = "access log unavailable";

/// A request made ready to go upstream.
struct Prepared {
    /// The headers now carrying a secret, each with its binding.
    held: Vec<(HeaderName, String)>,
    /// What the attachment's registration says to log of the flow.
    access_log: Option<access_log::Policy>,
}

struct State {
    settings: Settings,
    authority: Authority,
    client: ProxyClient,
    next_flow_id: AtomicU64,
    /// The flow store, when the flow protocol is served.
    flows: Option<Arc<Flows>>,
    /// The access log, when there is somewhere to keep it.
    access_log: Option<Arc<AccessLog>>,
}

impl State {
    async fn handle(
        self: Arc<Self>,
        connection: Arc<Connection>,
        request: Request<Incoming>,
    ) -> Response<ProxyBody> {
        if request.method() == Method::CONNECT {
            return self.connect(connection, request);
        }
        self.forward(&connection, request, None).await
    }

    /// Log a denial for `connection` and answer it.
    fn deny(
        &self,
        connection: &Connection,
        method: &Method,
        destination: Option<&Destination>,
        denial: &Denial,
    ) -> Response<ProxyBody> {
        info!(
            attachment = connection.ident.attachment.as_deref(),
            consumer = connection.ident.consumer.as_deref(),
            peer = %connection.peer,
            method = %method,
            host = destination.map(|destination| {
                if denial.redact_host {
                    "(redacted: holds a sentinel)"
                } else {
                    destination.host.as_str()
                }
            }),
            port = destination.map(|destination| destination.port),
            reason = denial.reason,
            status = denial.status.as_u16(),
            "proxy denied"
        );
        self.log_denial(connection, method, destination, denial);
        // Without its headers and path: either may hold a sentinel.
        if let Some(flows) = &self.flows {
            flows.open(Record {
                ident: &connection.ident,
                flow_id: None,
                method: method.as_str(),
                scheme: None,
                host: destination
                    .map(|destination| {
                        if denial.redact_host {
                            Cow::Borrowed("(redacted: holds a sentinel)")
                        } else {
                            destination.uri_host()
                        }
                    })
                    .as_deref(),
                port: destination.map(|destination| destination.port),
                path: None,
                headers: Vec::new(),
                denied: Some((denial.status.as_u16(), denial.reason)),
            });
        }
        response(denial.status, denial.reason)
    }

    /// Log a denial in the access log of an attachment that is logged, without
    /// its headers and path, as the flow store holds it.
    fn log_denial(
        &self,
        connection: &Connection,
        method: &Method,
        destination: Option<&Destination>,
        denial: &Denial,
    ) {
        let Some(log) = &self.access_log else { return };
        access_log::blocking(|| {
            let Ok(Registration {
                id,
                access_log: Some(policy),
                ..
            }) = self.registration(connection)
            else {
                return;
            };
            let event = json!({
                "method": method.as_str(),
                "host": destination.map(|destination| {
                    if denial.redact_host {
                        Cow::Borrowed("(redacted: holds a sentinel)")
                    } else {
                        destination.uri_host()
                    }
                }),
                "port": destination.map(|destination| destination.port),
                "status": denial.status.as_u16(),
                "reason": denial.reason,
            });
            if let Err(error) = log.denied(&id, &policy, event) {
                warn!(
                    attachment = id.as_str(),
                    error = %format!("{error:#}"),
                    "denial not logged"
                );
            }
        });
    }

    /// Start the access log entry of a flow of `attachment` when `policy` asks
    /// for one, with `request` as its first event.
    fn log_access(
        &self,
        ident: &Ident,
        policy: Option<&access_log::Policy>,
        request: impl FnOnce() -> serde_json::Value,
    ) -> Result<Option<Arc<access_log::Flow>>, Denial> {
        let Some(policy) = policy else {
            return Ok(None);
        };
        let attachment = ident.attachment.as_deref().unwrap_or_default();
        let started = match &self.access_log {
            Some(log) => access_log::blocking(|| log.begin(attachment, policy, request())),
            None => Err(anyhow!("PROXY_ACCESS_LOG is not set")),
        };
        started.map(Some).map_err(|error| {
            error!(
                attachment,
                error = %format!("{error:#}"),
                "request refused: it cannot be logged"
            );
            Denial::new(StatusCode::SERVICE_UNAVAILABLE, ACCESS_LOG_UNAVAILABLE)
        })
    }

    /// The registration `connection` was accepted under, if it still stands.
    fn registration(&self, connection: &Connection) -> Result<Registration, Denial> {
        let Some(id) = connection.ident.attachment.as_deref() else {
            return Err(Denial::forbidden("attachment not registered"));
        };
        match registry::lookup(&self.settings.attachments, connection.peer.ip()) {
            Lookup::Found(registration) if registration.id == id => Ok(registration),
            Lookup::Invalid(error) => {
                warn!(
                    attachment = id,
                    consumer = connection.ident.consumer.as_deref(),
                    error = %format!("{error:#}"),
                    "invalid registration"
                );
                Err(Denial::forbidden("attachment revoked"))
            }
            Lookup::Found(_) | Lookup::Missing => Err(Denial::forbidden("attachment revoked")),
        }
    }

    fn connect(
        self: Arc<Self>,
        connection: Arc<Connection>,
        request: Request<Incoming>,
    ) -> Response<ProxyBody> {
        let method = request.method().clone();
        let Some(authority) = request.uri().authority() else {
            let denial = Denial::new(StatusCode::BAD_REQUEST, "CONNECT requires an authority");
            return self.deny(&connection, &method, None, &denial);
        };
        let destination = Destination::new(authority, 443);
        // Every tunnel is intercepted, whatever its destination: a sentinel may
        // be sent anywhere, and must be seen to be kept from leaving. An
        // attachment without sentinels may name the hosts to intercept, and
        // has its other tunnels passed through unread.
        match self.registration(&connection) {
            Err(denial) => {
                return self.deny(&connection, &method, Some(&destination), &denial);
            }
            Ok(registration) if !registration.intercepts(&destination.host) => {
                if registration.credentials.is_empty() {
                    let logged = self.log_access(
                        &connection.ident,
                        registration.access_log.as_ref(),
                        || {
                            json!({
                                "method": method.as_str(),
                                "host": destination.uri_host(),
                                "port": destination.port,
                                "tunnel": "unread",
                            })
                        },
                    );
                    return match logged {
                        Ok(logged) => tunnel::pass(
                            connection,
                            request,
                            destination,
                            self.settings.flows.map(|flows| flows.port()),
                            logged,
                        ),
                        Err(denial) => self.deny(&connection, &method, Some(&destination), &denial),
                    };
                }
                let denial =
                    Denial::forbidden("destination not intercepted, and sentinels must be seen");
                return self.deny(&connection, &method, Some(&destination), &denial);
            }
            // A sentinel in the tunnel's host would leave in its DNS lookup and SNI.
            Ok(registration)
                if registration.sentinels().any(|sentinel| {
                    destination
                        .uri_host()
                        .contains(&sentinel.to_ascii_lowercase())
                }) =>
            {
                let denial = Denial::sentinel_in_host();
                return self.deny(&connection, &method, Some(&destination), &denial);
            }
            Ok(_) => {}
        }
        let upgrade = hyper::upgrade::on(request);
        tokio::spawn(async move {
            let ident = Arc::clone(&connection.ident);
            let result = async {
                let upgraded = upgrade.await.context("CONNECT upgrade failed")?;
                let tls_config = self.authority.config_for(&destination.host).await?;
                let tls_stream = TlsAcceptor::from(tls_config)
                    .accept(TokioIo::new(upgraded))
                    .await
                    .context("client TLS handshake failed")?;
                let service = service_fn(move |request| {
                    let state = Arc::clone(&self);
                    let connection = Arc::clone(&connection);
                    let destination = destination.clone();
                    async move {
                        Ok::<_, Infallible>(
                            state
                                .forward(&connection, request, Some(&destination))
                                .await,
                        )
                    }
                });
                auto::Builder::new(TokioExecutor::new())
                    .serve_connection_with_upgrades(TokioIo::new(tls_stream), service)
                    .await
                    .map_err(|error| anyhow!("intercepted HTTP connection failed: {error}"))
            }
            .await;
            if let Err(error) = result {
                warn!(
                    attachment = ident.attachment.as_deref(),
                    consumer = ident.consumer.as_deref(),
                    error = %format!("{error:#}"),
                    "intercepted connection ended with error"
                );
            }
        });
        response(StatusCode::OK, "")
    }

    async fn forward(
        &self,
        connection: &Connection,
        mut request: Request<Incoming>,
        tunnel: Option<&Destination>,
    ) -> Response<ProxyBody> {
        let method = request.method().clone();
        let destination = if let Some(destination) = tunnel {
            destination.clone()
        } else {
            let uri = request.uri();
            let (Some("http"), Some(authority)) = (uri.scheme_str(), uri.authority()) else {
                let denial = Denial::new(StatusCode::BAD_REQUEST, "HTTP absolute URI required");
                return self.deny(connection, &method, None, &denial);
            };
            Destination::new(authority, 80)
        };
        // Registrations and credentials are small files read for each request.
        let prepared = tokio::task::block_in_place(|| {
            self.prepare(connection, &mut request, &destination, tunnel.is_some())
        });
        let Prepared { held, access_log } = match prepared {
            Ok(prepared) => prepared,
            Err(denial) => return self.deny(connection, &method, Some(&destination), &denial),
        };
        let ident = &connection.ident;
        let logged = self.log_access(ident, access_log.as_ref(), || {
            json!({
                "method": method.as_str(),
                "scheme": if tunnel.is_some() { "https" } else { "http" },
                "host": destination.uri_host(),
                "port": destination.port,
                "path": request.uri().path_and_query().map(PathAndQuery::as_str),
                "headers": access_log::headers(&flows::headers(request.headers(), &held)),
            })
        });
        let logged = match logged {
            Ok(logged) => logged,
            Err(denial) => return self.deny(connection, &method, Some(&destination), &denial),
        };
        let flow_id = self.next_flow_id.fetch_add(1, Ordering::Relaxed);
        let started = Instant::now();
        let host = destination.host.as_str();
        let log_path = request.uri().path().to_owned();
        let capture = self.settings.capture_bodies;
        info!(
            attachment = ident.attachment.as_deref(),
            consumer = ident.consumer.as_deref(),
            flow_id,
            method = %method,
            host,
            path = log_path,
            capture_bodies = capture.field(),
            "proxy request"
        );
        let shown = self.show(
            ident,
            flow_id,
            &request,
            &destination,
            tunnel.is_some(),
            &held,
        );
        let tap = |body_kind| Tap {
            ident: Arc::clone(ident),
            flow_id,
            body_kind,
            limit: capture,
            flows: shown.clone(),
            logged: logged.as_ref().map(|flow| flow.body(body_kind)),
        };
        let request = request.map(|body| capture_body(body, tap(BodyKind::Request)));
        let told = Told {
            ident,
            flow_id,
            method: &method,
            host,
            path: &log_path,
            started,
            shown: &shown,
            logged: logged.as_deref(),
        };
        match self.client.request(request).await {
            Ok(upstream) => {
                told.answered(upstream.status(), upstream.headers());
                upstream.map(|body| capture_body(body, tap(BodyKind::Response)))
            }
            Err(error) => {
                told.failed(error);
                response(StatusCode::BAD_GATEWAY, "upstream request failed")
            }
        }
    }

    /// Hold `request`, prepared and about to go upstream, for the flow
    /// protocol's clients when it is served: the store and the flow's
    /// identifier in it.
    fn show(
        &self,
        ident: &Ident,
        flow_id: u64,
        request: &Request<Incoming>,
        destination: &Destination,
        intercepted: bool,
        held: &[(HeaderName, String)],
    ) -> Option<(Arc<Flows>, u64)> {
        let flows = self.flows.as_ref()?;
        let id = flows.open(Record {
            ident,
            flow_id: Some(flow_id),
            method: request.method().as_str(),
            scheme: Some(if intercepted { "https" } else { "http" }),
            host: Some(&destination.uri_host()),
            port: Some(destination.port),
            path: request.uri().path_and_query().map(PathAndQuery::as_str),
            headers: flows::headers(request.headers(), held),
            denied: None,
        });
        Some((Arc::clone(flows), id))
    }

    /// Make `request` ready to send upstream: its URI absolute, hop-by-hop
    /// proxy headers gone, and each sentinel it carries replaced with its
    /// secret, when the request goes to the destination that secret is bound
    /// to, in TLS this proxy terminated, in the header it is bound to. A
    /// sentinel anywhere else would carry the secret where it is not bound, so
    /// that request is refused; a request with no sentinel goes as it is.
    fn prepare(
        &self,
        connection: &Connection,
        request: &mut Request<Incoming>,
        destination: &Destination,
        intercepted: bool,
    ) -> Result<Prepared, Denial> {
        let registration = self.registration(connection)?;
        let host = destination.uri_host();
        if intercepted
            && request
                .headers()
                .get(HOST)
                .and_then(|value| value.to_str().ok())
                .is_some_and(|header| {
                    !header.eq_ignore_ascii_case(&host)
                        && !header.eq_ignore_ascii_case(&format!("{host}:{}", destination.port))
                })
        {
            return Err(Denial::new(
                StatusCode::MISDIRECTED_REQUEST,
                "host does not match tunnel",
            ));
        }
        let path = match request.uri().path_and_query().map(PathAndQuery::as_str) {
            None => "/".to_owned(),
            // An absolute URI with a query and no path.
            Some(query) if query.starts_with('?') => format!("/{query}"),
            Some(path) => path.to_owned(),
        };
        // It follows the authority in the upstream URI: anything but a path
        // there (`*`, as OPTIONS may send) would be read as more of the host.
        if !path.starts_with('/') {
            return Err(Denial::new(
                StatusCode::BAD_REQUEST,
                "request path must start with /",
            ));
        }
        let scheme = if intercepted { "https" } else { "http" };
        // The default port stays implicit: over HTTP/2 the URI's authority is
        // :authority, which strict servers (dl.google.com) refuse when it differs from Host.
        let default_port = if intercepted { 443 } else { 80 };
        let authority = if destination.port == default_port {
            host.to_string()
        } else {
            format!("{host}:{}", destination.port)
        };
        let Ok(uri) = format!("{scheme}://{authority}{path}").parse::<Uri>() else {
            return Err(Denial::new(StatusCode::BAD_REQUEST, "invalid upstream URI"));
        };
        *request.uri_mut() = uri;
        // The client's protocol is its own; upstream ALPN picks the one used there.
        *request.version_mut() = Version::HTTP_11;
        let headers = request.headers_mut();
        headers.remove("proxy-authorization");
        headers.remove("proxy-connection");
        headers.remove(CONNECTION);
        // The client sets Host from the URI (HTTP/1.1) or sends :authority (HTTP/2).
        headers.remove(HOST);
        let mut replaced: Vec<(HeaderName, String)> = Vec::new();
        for credential in &registration.credentials {
            let bound = intercepted && credential.bound_to(&destination.host, destination.port);
            if !bound
                || headers
                    .get(&credential.header)
                    .is_none_or(|actual| actual.as_bytes() != credential.expected().as_bytes())
            {
                continue;
            }
            let value = registration
                .secret(&credential.binding)
                .and_then(|secret| credential.value(&secret))
                .map_err(|error| {
                    warn!(
                        attachment = registration.id.as_str(),
                        consumer = registration.consumer.as_str(),
                        binding = credential.binding.as_str(),
                        error = %format!("{error:#}"),
                        "credential unavailable"
                    );
                    Denial::new(StatusCode::SERVICE_UNAVAILABLE, "credential unavailable")
                })?;
            headers.insert(credential.header.clone(), value);
            replaced.push((credential.header.clone(), credential.binding.clone()));
        }
        let carries = |bytes: &[u8]| {
            registration.sentinels().any(|sentinel| {
                bytes
                    .windows(sentinel.len())
                    .any(|window| window == sentinel.as_bytes())
            })
        };
        if carries(host.as_bytes()) {
            return Err(Denial::sentinel_in_host());
        }
        if headers
            .iter()
            .filter(|(name, _)| replaced.iter().all(|(header, _)| header != name))
            .any(|(_, value)| carries(value.as_bytes()))
            || carries(path.as_bytes())
        {
            return Err(Denial::forbidden(SENTINEL_LEAVES));
        }
        Ok(Prepared {
            held: replaced,
            access_log: registration.access_log,
        })
    }
}

/// A request that has gone upstream, and everywhere its outcome is told:
/// the log, the flow store and the access log.
struct Told<'a> {
    ident: &'a Ident,
    flow_id: u64,
    method: &'a Method,
    host: &'a str,
    path: &'a str,
    started: Instant,
    shown: &'a Option<(Arc<Flows>, u64)>,
    logged: Option<&'a access_log::Flow>,
}

impl Told<'_> {
    fn answered(&self, status: StatusCode, headers: &hyper::HeaderMap) {
        let elapsed_ms = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        info!(
            attachment = self.ident.attachment.as_deref(),
            consumer = self.ident.consumer.as_deref(),
            flow_id = self.flow_id,
            method = %self.method,
            host = self.host,
            path = self.path,
            status = status.as_u16(),
            elapsed_ms,
            "proxy flow"
        );
        let headers = flows::headers(headers, &[]);
        if let Some(flow) = self.logged {
            let event = json!({
                "status": status.as_u16(),
                "headers": access_log::headers(&headers),
                "elapsed_ms": elapsed_ms,
            });
            access_log::blocking(|| flow.note("response", event));
        }
        if let Some((flows, id)) = self.shown {
            flows.responded(*id, status.as_u16(), headers, elapsed_ms);
        }
    }

    fn failed(&self, error: hyper_util::client::legacy::Error) {
        warn!(
            attachment = self.ident.attachment.as_deref(),
            consumer = self.ident.consumer.as_deref(),
            flow_id = self.flow_id,
            method = %self.method,
            host = self.host,
            path = self.path,
            elapsed_ms = self.started.elapsed().as_millis(),
            %error,
            "upstream request failed"
        );
        let chain = format!("{:#}", anyhow!(error));
        if let Some((flows, id)) = self.shown {
            flows.failed(*id, &chain);
        }
        if let Some(flow) = self.logged {
            access_log::blocking(|| flow.note("failed", json!({"error": chain})));
        }
    }
}

fn capture_body(body: Incoming, tap: Tap) -> ProxyBody {
    capture::CapturedBody::new(body, tap)
        .map_err(|error| Box::new(error) as BoxError)
        .boxed_unsync()
}

fn response(status: StatusCode, message: &'static str) -> Response<ProxyBody> {
    let body = Full::new(Bytes::from_static(message.as_bytes()))
        .map_err(|never: Infallible| -> BoxError { match never {} })
        .boxed_unsync();
    let mut response = Response::new(body);
    *response.status_mut() = status;
    response
}

/// The upstream client: TLS verified against the bundled web roots, plus the
/// anchors in `extra` (a PEM bundle) when given. It refuses to connect to
/// `flows_port` on loopback.
fn client(extra: Option<&Path>, flows_port: Option<u16>) -> Result<ProxyClient> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(path) = extra {
        let mut added = 0;
        for certificate in CertificateDer::pem_file_iter(path)
            .with_context(|| format!("cannot read {}", path.display()))?
        {
            let certificate =
                certificate.with_context(|| format!("{} is not a PEM bundle", path.display()))?;
            roots
                .add(certificate)
                .with_context(|| format!("{} holds an unusable certificate", path.display()))?;
            added += 1;
        }
        if added == 0 {
            bail!("{} holds no certificate", path.display());
        }
    }
    let tls = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut connector = HttpConnector::new();
    // TLS is the wrapping connector's; this one connects for either scheme.
    connector.enforce_http(false);
    let https = HttpsConnectorBuilder::new()
        .with_tls_config(tls)
        .https_or_http()
        .enable_http1()
        .enable_http2()
        .wrap_connector(Guarded {
            connector,
            flows_port,
        });
    Ok(Client::builder(TokioExecutor::new()).build(https))
}

/// The registration under which a connection from `peer` is served.
fn identify(attachments: &Path, peer: SocketAddr) -> Ident {
    match registry::lookup(attachments, peer.ip()) {
        Lookup::Found(registration) => Ident {
            attachment: Some(registration.id),
            consumer: Some(registration.consumer),
        },
        Lookup::Missing => Ident::default(),
        Lookup::Invalid(error) => {
            warn!(%peer, error = %format!("{error:#}"), "invalid registration");
            Ident::default()
        }
    }
}

async fn run() -> Result<()> {
    let settings = Settings::from_env()?;
    // A ready file left from an earlier run must not announce this one.
    match std::fs::remove_file(&settings.ready) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            return Err(error)
                .with_context(|| format!("cannot remove {}", settings.ready.display()));
        }
        _ => {}
    }
    let authority = ca::load_or_generate(&settings.ca_dir)?;
    let client = client(
        settings.upstream_ca.as_deref(),
        settings.flows.map(|flows| flows.port()),
    )?;
    let listener = TcpListener::bind(settings.listen)
        .await
        .with_context(|| format!("cannot bind {}", settings.listen))?;
    let flows = match settings.flows {
        Some(address) => {
            let listener = TcpListener::bind(address)
                .await
                .with_context(|| format!("cannot bind {address}"))?;
            let flows = Arc::new(Flows::new(
                settings.flows_memory,
                settings.capture_bodies != capture::Limit::Off,
            ));
            info!(listen = %listener.local_addr()?, "flow protocol ready");
            tokio::spawn(api::serve(listener, Arc::clone(&flows)));
            Some(flows)
        }
        None => None,
    };
    // Before it is ready: a proxy that cannot write its access log serves no one.
    let access_log = settings
        .access_log
        .clone()
        .map(AccessLog::open)
        .transpose()?;
    if let Some(log) = &access_log {
        info!(access_log = %log.root().display(), "access log enabled");
        tokio::spawn(Arc::clone(log).keep_swept());
    }
    if let Some(parent) = settings.ready.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("cannot create {}", parent.display()))?;
    }
    std::fs::write(&settings.ready, format!("{}\n", std::process::id()))
        .with_context(|| format!("cannot write {}", settings.ready.display()))?;
    info!(listen = %listener.local_addr()?, "proxy ready");
    let state = Arc::new(State {
        access_log,
        settings,
        authority: Authority {
            certificate: authority.certificate,
            key: authority.key,
            cache: std::sync::Mutex::new(LeafCache::default()),
        },
        client,
        next_flow_id: AtomicU64::new(1),
        flows,
    });
    loop {
        let (stream, peer) = listener.accept().await?;
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            let ident = Arc::new(identify(&state.settings.attachments, peer));
            let connection = Arc::new(Connection {
                peer,
                ident: Arc::clone(&ident),
            });
            let service = service_fn(move |request| {
                let state = Arc::clone(&state);
                let connection = Arc::clone(&connection);
                async move { Ok::<_, Infallible>(state.handle(connection, request).await) }
            });
            if let Err(error) = auto::Builder::new(TokioExecutor::new())
                .serve_connection_with_upgrades(TokioIo::new(stream), service)
                .await
            {
                warn!(
                    attachment = ident.attachment.as_deref(),
                    consumer = ident.consumer.as_deref(),
                    %peer,
                    %error,
                    "proxy client connection failed"
                );
            }
        });
    }
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .json()
        .with_max_level(tracing::Level::INFO)
        .init();
    // The only provider compiled in; installed so every TLS config uses it.
    let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
    if let Err(error) = run().await {
        error!(error = %format!("{error:#}"), "proxy failed");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::{LEAF_CACHE, LeafCache};

    #[test]
    fn the_leaf_cache_keeps_the_most_recently_used_hosts_only() {
        let mut cache = LeafCache::default();
        for index in 0..LEAF_CACHE {
            cache.insert(&format!("host-{index}"), index);
        }
        // Used again, the first host is now the most recent.
        assert_eq!(cache.get("host-0"), Some(0));
        for index in LEAF_CACHE..LEAF_CACHE + 10 {
            cache.insert(&format!("host-{index}"), index);
        }
        assert_eq!(cache.configs.len(), LEAF_CACHE);
        assert_eq!(cache.order.len(), LEAF_CACHE);
        assert_eq!(cache.get("host-0"), Some(0));
        assert_eq!(cache.get("host-1"), None);
        assert_eq!(cache.get("host-10"), None);
        assert_eq!(cache.get("host-11"), Some(11));
    }
}
