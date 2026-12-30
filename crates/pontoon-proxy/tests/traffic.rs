//! The proxy as pontoon runs it, over real sockets: registrations written as
//! pontoon writes them, consumers told apart by their source addresses on
//! 127/8, and a TLS upstream that echoes the credential it receives.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use pontoon_proxy_proto::{
    BodyKind, Client, ClientMessage, Flow, Header, Hello, ListFlows, Outcome, ServerMessage,
    VERSION, client_message, event, read_frame, write_frame,
};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustls_pki_types::pem::PemObject as _;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use serde_json::{Value, json};
use tokio_rustls::rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};

const TIMEOUT: Duration = Duration::from_secs(5);

/// A fresh random hex token: what only this run can know.
fn token() -> Result<String> {
    let mut bytes = [0_u8; 16];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes.iter().fold(String::new(), |mut hex, byte| {
        let _ = write!(hex, "{byte:02x}");
        hex
    }))
}

fn install_provider() {
    let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
}

/// A running proxy and the JSON events it prints.
struct Proxy {
    child: Child,
    address: SocketAddr,
    /// Where it serves the flow protocol.
    flows: SocketAddr,
    attachments: PathBuf,
    ca_dir: PathBuf,
    ready: PathBuf,
    /// Where it keeps the access log.
    access_log: PathBuf,
    events: mpsc::Receiver<String>,
    seen: Vec<String>,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Proxy {
    fn start(dir: &Path, upstream_ca: Option<&Path>) -> Result<Self> {
        Self::start_capturing(dir, upstream_ca, "-1")
    }

    /// Start with `PROXY_CAPTURE_BODIES` set to `capture`.
    ///
    /// Its ports are found free and let go before it binds them, so another
    /// socket on the host can take one in between; then it starts again on others.
    fn start_capturing(dir: &Path, upstream_ca: Option<&Path>, capture: &str) -> Result<Self> {
        let mut attempt = 1;
        loop {
            match Self::spawn(dir, upstream_ca, capture) {
                Err(error) if attempt < 3 && format!("{error:#}").contains("cannot bind") => {
                    attempt += 1;
                }
                started => return started,
            }
        }
    }

    fn spawn(dir: &Path, upstream_ca: Option<&Path>, capture: &str) -> Result<Self> {
        let reservation = TcpListener::bind("127.0.0.1:0")?;
        let address = reservation.local_addr()?;
        let flows_reservation = TcpListener::bind("127.0.0.1:0")?;
        let flows = flows_reservation.local_addr()?;
        drop((reservation, flows_reservation));
        let attachments = dir.join("attachments");
        std::fs::create_dir_all(&attachments)?;
        let ca_dir = dir.join("ca");
        let ready = dir.join("run").join("ready");
        let access_log = dir.join("access-log");
        let mut command = Command::new(env!("CARGO_BIN_EXE_pontoon-proxy"));
        command
            .env_clear()
            .env("PROXY_LISTEN", address.to_string())
            .env("PROXY_ATTACHMENTS", &attachments)
            .env("PROXY_CA_DIR", &ca_dir)
            .env("PROXY_READY", &ready)
            .env("PROXY_ACCESS_LOG", &access_log)
            .env("PROXY_CAPTURE_BODIES", capture)
            .env("PROXY_FLOWS_LISTEN", flows.to_string())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(upstream_ca) = upstream_ca {
            command.env("PROXY_UPSTREAM_CA_FILE", upstream_ca);
        }
        let mut child = command.spawn()?;
        let stdout = child.stdout.take().context("missing stdout")?;
        let (sender, events) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        let mut proxy = Self {
            child,
            address,
            flows,
            attachments,
            ca_dir,
            ready,
            access_log,
            events,
            seen: Vec::new(),
        };
        proxy.wait_for(|event| event["fields"]["message"] == "proxy ready")?;
        Ok(proxy)
    }

    /// Wait for an event matching `wanted`, keeping every line seen.
    /// Should the proxy exit first, the error is the one it printed.
    fn wait_for(&mut self, wanted: impl Fn(&Value) -> bool) -> Result<Value> {
        loop {
            let line = match self.events.recv_timeout(TIMEOUT) {
                Ok(line) => line,
                Err(error) => {
                    let failed = self
                        .seen
                        .iter()
                        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
                        .find(|event| event["fields"]["message"] == "proxy failed");
                    return Err(match failed {
                        Some(event) => {
                            anyhow::anyhow!("proxy failed: {}", event["fields"]["error"])
                        }
                        None => error.into(),
                    })
                    .context("the awaited proxy event never came");
                }
            };
            self.seen.push(line.clone());
            let event: Value = serde_json::from_str(&line)?;
            if wanted(&event) {
                return Ok(event);
            }
        }
    }

    /// Every event printed so far.
    fn drain(&mut self) -> Vec<Value> {
        while let Ok(line) = self.events.recv_timeout(Duration::from_millis(200)) {
            self.seen.push(line);
        }
        self.seen
            .iter()
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect()
    }

    /// Register an attachment for `consumer_ip` as pontoon does: a complete
    /// directory renamed into place.
    fn register(
        &self,
        consumer_ip: Ipv4Addr,
        registration: &Value,
        secrets: &BTreeMap<&str, &str>,
    ) -> Result<()> {
        let staging = self.attachments.join(format!(".{consumer_ip}.new"));
        std::fs::create_dir_all(staging.join("secrets"))?;
        std::fs::write(
            staging.join("attachment.json"),
            serde_json::to_vec(registration)?,
        )?;
        for (binding, value) in secrets {
            std::fs::write(staging.join("secrets").join(binding), format!("{value}\n"))?;
        }
        std::fs::rename(staging, self.attachments.join(consumer_ip.to_string()))?;
        Ok(())
    }

    fn revoke(&self, consumer_ip: Ipv4Addr) -> Result<()> {
        std::fs::remove_dir_all(self.attachments.join(consumer_ip.to_string()))?;
        Ok(())
    }

    fn ca_certificate(&self) -> Result<CertificateDer<'static>> {
        Ok(CertificateDer::from_pem_file(self.ca_dir.join("ca.crt"))?)
    }
}

/// A client of the proxy's flow protocol, greeted, that gives up waiting after [`TIMEOUT`].
fn flow_client(proxy: &Proxy) -> Result<Client> {
    let stream = TcpStream::connect(proxy.flows)?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    Ok(Client::greet(stream)?)
}

/// The next flow event matching `wanted`.
fn flow_event(client: &mut Client, wanted: impl Fn(&Flow) -> bool) -> Result<Flow> {
    loop {
        let event = client
            .event()
            .context("the awaited flow event never came")?;
        if let Some(event::Kind::Flow(flow)) = event.kind
            && wanted(&flow)
        {
            return Ok(*flow);
        }
    }
}

/// A registration as pontoon writes it, for `consumer`, with `credentials`.
fn registration(consumer: &str, credentials: &Value) -> Value {
    json!({
        "id": format!("{consumer}.default.outbound"),
        "consumer": consumer,
        "service": "default",
        "attachment": "outbound",
        "credentials": credentials,
    })
}

/// A credential bound to `localhost:port`'s Authorization header, sent as `sentinel`.
fn bearer(port: u16, sentinel: &str) -> Value {
    json!({
        "binding": "api_token",
        "host": "localhost",
        "port": port,
        "header": "authorization",
        "scheme": "Bearer",
        "sentinel": sentinel,
    })
}

/// A TLS server for `localhost` that answers every request with the
/// Authorization header it received, and the CA its certificate chains to.
struct Upstream {
    port: u16,
    ca_file: PathBuf,
}

impl Upstream {
    fn start(dir: &Path) -> Result<Self> {
        Self::start_at(dir, Ipv4Addr::LOCALHOST.into())
    }

    /// Start it listening on `address`, which its certificate names too.
    fn start_at(dir: &Path, address: IpAddr) -> Result<Self> {
        let ca_key = KeyPair::generate()?;
        let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = ca_params.self_signed(&ca_key)?;
        let issuer = Issuer::new(ca_params, ca_key);
        let leaf_key = KeyPair::generate()?;
        let leaf = CertificateParams::new(vec!["localhost".to_owned(), address.to_string()])?
            .signed_by(&leaf_key, &issuer)?;
        let ca_file = dir.join("upstream-ca.pem");
        std::fs::write(&ca_file, ca.pem())?;
        let config = Arc::new(
            ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(
                    vec![leaf.der().clone()],
                    PrivateKeyDer::from_pem_slice(leaf_key.serialize_pem().as_bytes())?,
                )?,
        );
        let listener = TcpListener::bind((address, 0))?;
        let port = listener.local_addr()?.port();
        std::thread::spawn(move || {
            for socket in listener.incoming() {
                let Ok(socket) = socket else { break };
                let config = Arc::clone(&config);
                std::thread::spawn(move || {
                    let Ok(connection) = ServerConnection::new(config) else {
                        return;
                    };
                    let mut stream = StreamOwned::new(connection, socket);
                    while let Ok((head, _)) = read_message(&mut stream) {
                        let authorization = header(&head, "authorization").unwrap_or_default();
                        let body = format!("authorization={authorization}");
                        let reply = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        );
                        if stream.write_all(reply.as_bytes()).is_err() {
                            break;
                        }
                        let _ = stream.flush();
                    }
                });
            }
        });
        Ok(Self { port, ca_file })
    }
}

/// One HTTP/1.1 message's head and its Content-Length body.
fn read_message(stream: &mut impl Read) -> Result<(String, String)> {
    let mut head = Vec::new();
    let mut byte = [0];
    while !head.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte)? == 0 {
            bail!("connection closed");
        }
        head.push(byte[0]);
    }
    let head = String::from_utf8(head)?;
    let length: usize = header(&head, "content-length")
        .map(|length| length.parse())
        .transpose()?
        .unwrap_or(0);
    let mut body = vec![0; length];
    stream.read_exact(&mut body)?;
    Ok((head, String::from_utf8(body)?))
}

fn header(head: &str, name: &str) -> Option<String> {
    head.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case(name)
            .then(|| value.trim().to_owned())
    })
}

fn status(head: &str) -> Result<u16> {
    Ok(head
        .split_whitespace()
        .nth(1)
        .context("no status line")?
        .parse()?)
}

/// A TCP connection to `target` from `source`, as a consumer at that address makes one.
fn connect_from(source: Ipv4Addr, target: SocketAddr) -> Result<TcpStream> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()?;
    let stream = runtime.block_on(async {
        let socket = tokio::net::TcpSocket::new_v4()?;
        socket.bind(SocketAddr::from((source, 0)))?;
        socket.connect(target).await
    })?;
    let stream = stream.into_std()?;
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    Ok(stream)
}

/// A tunnel from `source` through the proxy to `localhost:port`, TLS
/// verified against the proxy's CA; `Err` carries a refused CONNECT's status.
fn tunnel(
    proxy: &Proxy,
    source: Ipv4Addr,
    port: u16,
) -> Result<std::result::Result<StreamOwned<ClientConnection, TcpStream>, u16>> {
    let mut stream = connect_from(source, proxy.address)?;
    write!(
        stream,
        "CONNECT localhost:{port} HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n"
    )?;
    let (head, _) = read_message(&mut stream)?;
    let code = status(&head)?;
    if code != 200 {
        return Ok(Err(code));
    }
    let mut roots = RootCertStore::empty();
    roots.add(proxy.ca_certificate()?)?;
    let config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connection = ClientConnection::new(Arc::new(config), ServerName::try_from("localhost")?)?;
    Ok(Ok(StreamOwned::new(connection, stream)))
}

/// One request on an open tunnel with `authorization`; the status and body.
fn request(
    stream: &mut StreamOwned<ClientConnection, TcpStream>,
    port: u16,
    authorization: &str,
) -> Result<(u16, String)> {
    let header = if authorization.is_empty() {
        String::new()
    } else {
        format!("Authorization: {authorization}\r\n")
    };
    write!(
        stream,
        "GET /v1/messages HTTP/1.1\r\nHost: localhost:{port}\r\n{header}\r\n"
    )?;
    stream.flush()?;
    let (head, body) = read_message(stream)?;
    Ok((status(&head)?, body))
}

const CONSUMER_A: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);
const CONSUMER_B: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 3);
const STRANGER: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 4);

#[test]
fn generates_its_ca_once_and_announces_readiness() -> Result<()> {
    install_provider();
    let dir = tempfile::tempdir()?;
    let first = Proxy::start(dir.path(), None)?;
    ensure!(first.ready.is_file(), "no ready file");
    let key = first.ca_dir.join("ca.key");
    let mode = std::fs::metadata(&key)?.permissions().mode() & 0o777;
    ensure!(mode == 0o600, "ca.key mode {mode:o}");
    let certificate = std::fs::read_to_string(first.ca_dir.join("ca.crt"))?;
    ensure!(certificate.starts_with("-----BEGIN CERTIFICATE-----"));
    drop(first);
    let second = Proxy::start(dir.path(), None)?;
    ensure!(
        std::fs::read_to_string(second.ca_dir.join("ca.crt"))? == certificate,
        "a restart replaced the CA"
    );
    drop(second);
    std::fs::remove_file(&key)?;
    let output = Command::new(env!("CARGO_BIN_EXE_pontoon-proxy"))
        .env_clear()
        .env("PROXY_LISTEN", "127.0.0.1:0")
        .env("PROXY_ATTACHMENTS", dir.path().join("attachments"))
        .env("PROXY_CA_DIR", dir.path().join("ca"))
        .env("PROXY_READY", dir.path().join("run/ready"))
        .output()?;
    ensure!(
        !output.status.success(),
        "started with a certificate but no key"
    );
    ensure!(
        String::from_utf8_lossy(&output.stdout).contains("exists without"),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    ensure!(
        !dir.path().join("run/ready").exists(),
        "a failed start announced readiness"
    );
    Ok(())
}

/// The key identifier in `certificate`'s extension `oid`, the last byte of
/// its OID under id-ce: bare for the subject's key (14), in the first field
/// of a sequence for the authority's (35).
fn key_identifier(certificate: &[u8], oid: u8) -> Result<&[u8]> {
    let name = [0x06, 0x03, 0x55, 0x1d, oid];
    let at = certificate
        .windows(name.len())
        .position(|window| window == name)
        .with_context(|| format!("no extension 2.5.29.{oid}"))?;
    // An OCTET STRING holds the value: the identifier itself, or a SEQUENCE
    // whose first field, tagged [0], is the identifier.
    let value = match certificate.get(at + name.len()..) {
        Some([0x04, _, 0x04, length, rest @ ..]) if oid == 14 => rest.get(..usize::from(*length)),
        Some([0x04, _, 0x30, _, 0x80, length, rest @ ..]) if oid == 35 => {
            rest.get(..usize::from(*length))
        }
        _ => None,
    };
    value.with_context(|| format!("extension 2.5.29.{oid} holds no key identifier"))
}

#[test]
fn an_intercepted_hosts_certificate_names_the_ca_key_that_signed_it() -> Result<()> {
    install_provider();
    let dir = tempfile::tempdir()?;
    let upstream = Upstream::start(dir.path())?;
    let proxy = Proxy::start(dir.path(), Some(&upstream.ca_file))?;
    proxy.register(
        CONSUMER_A,
        &registration("strict", &json!([])),
        &BTreeMap::new(),
    )?;
    let mut a = tunnel(&proxy, CONSUMER_A, upstream.port)?
        .map_err(|code| anyhow::anyhow!("CONNECT: {code}"))?;
    let (code, _) = request(&mut a, upstream.port, "")?;
    ensure!(code == 200, "through the tunnel: {code}");
    let leaf = a
        .conn
        .peer_certificates()
        .and_then(<[_]>::first)
        .context("the proxy served no certificate")?;
    let ca = proxy.ca_certificate()?;
    // A verifier in strict mode (Python's default) refuses a certificate
    // that does not say which key signed it.
    ensure!(
        key_identifier(leaf, 35)? == key_identifier(&ca, 14)?,
        "the leaf's authority key identifier is not the CA's subject key identifier"
    );
    Ok(())
}

#[test]
fn each_attachment_swaps_only_its_own_sentinel() -> Result<()> {
    install_provider();
    let dir = tempfile::tempdir()?;
    let upstream = Upstream::start(dir.path())?;
    let mut proxy = Proxy::start(dir.path(), Some(&upstream.ca_file))?;
    let port = upstream.port;
    let (sentinel_a, secret_a, sentinel_b, secret_b) = (token()?, token()?, token()?, token()?);
    let consumer_a = format!("a-{}", &token()?[..8]);
    let consumer_b = format!("b-{}", &token()?[..8]);
    proxy.register(
        CONSUMER_A,
        &registration(&consumer_a, &json!([bearer(port, &sentinel_a)])),
        &BTreeMap::from([("api_token", secret_a.as_str())]),
    )?;
    proxy.register(
        CONSUMER_B,
        &registration(&consumer_b, &json!([bearer(port, &sentinel_b)])),
        &BTreeMap::from([("api_token", secret_b.as_str())]),
    )?;

    let mut a = tunnel(&proxy, CONSUMER_A, port)?.map_err(|code| anyhow::anyhow!("A: {code}"))?;
    let (code, body) = request(&mut a, port, &format!("Bearer {sentinel_a}"))?;
    ensure!(code == 200, "A's own sentinel: {code} {body}");
    ensure!(
        body == format!("authorization=Bearer {secret_a}"),
        "A got {body}"
    );
    // Anything but A's own sentinel goes upstream as A sent it: B's sentinel
    // never selects B's secret.
    let (code, body) = request(&mut a, port, &format!("Bearer {sentinel_b}"))?;
    ensure!(
        code == 200 && body == format!("authorization=Bearer {sentinel_b}"),
        "A presenting B's sentinel: {code} {body}"
    );
    let (code, body) = request(&mut a, port, "Bearer something-else")?;
    ensure!(
        code == 200 && body == "authorization=Bearer something-else",
        "A presenting another value: {code} {body}"
    );

    let mut b = tunnel(&proxy, CONSUMER_B, port)?.map_err(|code| anyhow::anyhow!("B: {code}"))?;
    let (code, body) = request(&mut b, port, &format!("Bearer {sentinel_b}"))?;
    ensure!(
        code == 200 && body == format!("authorization=Bearer {secret_b}"),
        "B got {code} {body}"
    );

    ensure!(
        tunnel(&proxy, STRANGER, port)?.err() == Some(403),
        "an unregistered source was let through"
    );
    // A sentinel as the tunnel's host would leave in its lookup and SNI.
    let mut named = connect_from(CONSUMER_A, proxy.address)?;
    write!(
        named,
        "CONNECT {sentinel_a}.evil.test:443 HTTP/1.1\r\nHost: {sentinel_a}.evil.test\r\n\r\n"
    )?;
    let (head, body) = read_message(&mut named)?;
    ensure!(
        status(&head)? == 403 && body == "sentinel cannot leave its destination",
        "a sentinel as the tunnel's host: {head}{body}"
    );

    let events = proxy.drain();
    ensure!(
        events.iter().any(|event| {
            event["fields"]["message"] == "proxy denied"
                && event["fields"]["reason"] == "attachment not registered"
                && event["fields"]["attachment"].is_null()
        }),
        "no denial event for the unregistered source"
    );
    for flow in events
        .iter()
        .filter(|event| event["fields"]["message"] == "proxy flow")
    {
        ensure!(
            flow["fields"]["attachment"].is_string(),
            "flow without attachment: {flow}"
        );
    }
    for line in &proxy.seen {
        for value in [&secret_a, &secret_b, &sentinel_a, &sentinel_b] {
            ensure!(
                !line.contains(value.as_str()),
                "a log line holds a secret or sentinel: {line}"
            );
        }
    }
    Ok(())
}

#[test]
fn a_request_without_the_sentinel_passes_unmodified_and_every_denial_is_logged() -> Result<()> {
    install_provider();
    let dir = tempfile::tempdir()?;
    let upstream = Upstream::start(dir.path())?;
    let mut proxy = Proxy::start(dir.path(), Some(&upstream.ca_file))?;
    let port = upstream.port;
    let (sentinel, secret) = (token()?, token()?);
    let consumer = format!("c-{}", &token()?[..8]);
    proxy.register(
        CONSUMER_A,
        &registration(&consumer, &json!([bearer(port, &sentinel)])),
        &BTreeMap::from([("api_token", secret.as_str())]),
    )?;
    let mut a = tunnel(&proxy, CONSUMER_A, port)?.map_err(|code| anyhow::anyhow!("{code}"))?;
    // A client's connectivity check carries no credential; it reaches upstream without one.
    let (code, body) = request(&mut a, port, "")?;
    ensure!(
        code == 200 && body == "authorization=",
        "an unauthenticated request: {code} {body}"
    );
    let (code, body) = request(&mut a, port, &format!("Bearer {sentinel}"))?;
    ensure!(
        code == 200 && body == format!("authorization=Bearer {secret}"),
        "the sentinel after it: {code} {body}"
    );
    // The sentinel anywhere else in the request is refused, and logged.
    write!(
        a,
        "GET /v1/messages HTTP/1.1\r\nHost: localhost:{port}\r\nX-Api-Key: {sentinel}\r\n\r\n"
    )?;
    a.flush()?;
    let (head, body) = read_message(&mut a)?;
    ensure!(
        status(&head)? == 403 && body == "sentinel cannot leave its destination",
        "{head}{body}"
    );
    proxy.wait_for(|event| {
        event["fields"]["message"] == "proxy denied"
            && event["fields"]["reason"] == "sentinel cannot leave its destination"
            && event["fields"]["consumer"] == consumer.as_str()
            && event["fields"]["status"] == 403
    })?;
    Ok(())
}

#[test]
fn a_request_target_that_is_no_path_is_refused() -> Result<()> {
    install_provider();
    let dir = tempfile::tempdir()?;
    let upstream = Upstream::start(dir.path())?;
    let proxy = Proxy::start(dir.path(), Some(&upstream.ca_file))?;
    let port = upstream.port;
    proxy.register(
        CONSUMER_A,
        &registration("star", &json!([])),
        &BTreeMap::new(),
    )?;
    let mut a = tunnel(&proxy, CONSUMER_A, port)?.map_err(|code| anyhow::anyhow!("{code}"))?;
    // Joined to the destination as a path is, it would become part of the host.
    write!(a, "OPTIONS * HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n")?;
    a.flush()?;
    let (head, body) = read_message(&mut a)?;
    ensure!(
        status(&head)? == 400 && body == "request path must start with /",
        "{head}{body}"
    );
    // A query without a path is one on the root.
    let mut plain = connect_from(CONSUMER_A, proxy.address)?;
    let echo = TcpListener::bind("127.0.0.1:0")?;
    write!(
        plain,
        "GET http://127.0.0.1:{}?q=1 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        echo.local_addr()?.port()
    )?;
    let (mut socket, _) = echo.accept()?;
    socket.set_read_timeout(Some(TIMEOUT))?;
    let mut line = String::new();
    BufReader::new(&mut socket).read_line(&mut line)?;
    ensure!(line == "GET /?q=1 HTTP/1.1\r\n", "forwarded as {line:?}");
    Ok(())
}

#[test]
fn revocation_refuses_the_next_request_on_an_open_tunnel() -> Result<()> {
    install_provider();
    let dir = tempfile::tempdir()?;
    let upstream = Upstream::start(dir.path())?;
    let mut proxy = Proxy::start(dir.path(), Some(&upstream.ca_file))?;
    let port = upstream.port;
    let (sentinel, secret) = (token()?, token()?);
    proxy.register(
        CONSUMER_A,
        &registration("revoked", &json!([bearer(port, &sentinel)])),
        &BTreeMap::from([("api_token", secret.as_str())]),
    )?;
    let mut a = tunnel(&proxy, CONSUMER_A, port)?.map_err(|code| anyhow::anyhow!("{code}"))?;
    let (code, _) = request(&mut a, port, &format!("Bearer {sentinel}"))?;
    ensure!(code == 200, "before revocation: {code}");
    proxy.revoke(CONSUMER_A)?;
    let (code, body) = request(&mut a, port, &format!("Bearer {sentinel}"))?;
    ensure!(
        code == 403 && body == "attachment revoked",
        "after revocation: {code} {body}"
    );
    // A new registration at the same address is another attachment, not this connection's.
    proxy.register(
        CONSUMER_A,
        &registration("successor", &json!([bearer(port, &sentinel)])),
        &BTreeMap::from([("api_token", secret.as_str())]),
    )?;
    let (code, _) = request(&mut a, port, &format!("Bearer {sentinel}"))?;
    ensure!(
        code == 403,
        "an old tunnel served a new registration: {code}"
    );
    proxy.wait_for(|event| {
        event["fields"]["message"] == "proxy denied"
            && event["fields"]["reason"] == "attachment revoked"
            && event["fields"]["consumer"] == "revoked"
    })?;
    Ok(())
}

#[test]
fn plain_http_is_captured_byte_exact_and_sentinels_stay_at_their_destination() -> Result<()> {
    install_provider();
    let dir = tempfile::tempdir()?;
    let upstream = TcpListener::bind("127.0.0.1:0")?;
    let upstream_port = upstream.local_addr()?.port();
    let mut proxy = Proxy::start(dir.path(), None)?;
    let sentinel = token()?;
    let consumer = format!("plain-{}", &token()?[..8]);
    proxy.register(
        CONSUMER_A,
        &registration(&consumer, &json!([bearer(upstream_port + 1, &sentinel)])),
        &BTreeMap::from([("api_token", "unused")]),
    )?;
    let server = std::thread::spawn(move || -> Result<()> {
        let (mut socket, _) = upstream.accept()?;
        socket.set_read_timeout(Some(TIMEOUT))?;
        let mut request = Vec::new();
        let mut byte = [0];
        while !request.ends_with(b"\r\n\r\n") {
            socket.read_exact(&mut byte)?;
            request.push(byte[0]);
        }
        let mut body = [0; 4];
        socket.read_exact(&mut body)?;
        ensure!(body == [0, 255, 13, 10], "request bytes changed");
        socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n6\r\ndata: \r\n3\r\nok\n\r\n0\r\n\r\n")?;
        Ok(())
    });
    let mut client = connect_from(CONSUMER_A, proxy.address)?;
    write!(
        client,
        "POST http://127.0.0.1:{upstream_port}/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 4\r\nConnection: close\r\n\r\n"
    )?;
    client.write_all(&[0, 255, 13, 10])?;
    let mut response = String::new();
    client.read_to_string(&mut response)?;
    ensure!(response.starts_with("HTTP/1.1 200"), "{response}");
    server
        .join()
        .map_err(|_| anyhow::anyhow!("upstream panicked"))??;
    let attachment = format!("{consumer}.default.outbound");
    let mut request_hex = String::new();
    let mut response_hex = String::new();
    let mut completed = 0;
    while completed < 2 {
        let event = proxy.wait_for(|event| {
            event["fields"]["body_hex"].is_string() || event["fields"]["outcome"].is_string()
        })?;
        let fields = &event["fields"];
        ensure!(
            fields["attachment"] == attachment.as_str(),
            "capture event: {event}"
        );
        ensure!(
            fields["consumer"] == consumer.as_str(),
            "capture event: {event}"
        );
        if let Some(chunk) = fields["body_hex"].as_str() {
            if fields["direction"] == "request" {
                request_hex.push_str(chunk);
            } else {
                response_hex.push_str(chunk);
            }
        }
        if fields["outcome"] == "complete" {
            completed += 1;
        }
    }
    ensure!(request_hex == "00ff0d0a", "captured request: {request_hex}");
    ensure!(
        response_hex == "646174613a206f6b0a",
        "captured response: {response_hex}"
    );

    // The sentinel in another header, over plain HTTP to its own destination,
    // or in its own header headed elsewhere: each would carry the secret
    // where it is not bound.
    for (destination, header) in [
        (format!("127.0.0.1:{upstream_port}"), "X-Token"),
        (format!("localhost:{}", upstream_port + 1), "Authorization"),
        (format!("127.0.0.1:{upstream_port}"), "Authorization"),
    ] {
        let mut leak = connect_from(CONSUMER_A, proxy.address)?;
        let value = if header == "X-Token" {
            sentinel.clone()
        } else {
            format!("Bearer {sentinel}")
        };
        write!(
            leak,
            "GET http://{destination}/ HTTP/1.1\r\nHost: {destination}\r\n{header}: {value}\r\nConnection: close\r\n\r\n"
        )?;
        let (head, body) = read_message(&mut leak)?;
        ensure!(
            status(&head)? == 403 && body == "sentinel cannot leave its destination",
            "{destination} {header}: {head}{body}"
        );
    }
    proxy.wait_for(|event| {
        event["fields"]["message"] == "proxy denied"
            && event["fields"]["reason"] == "sentinel cannot leave its destination"
            && event["fields"]["host"] == "127.0.0.1"
            && event["fields"]["attachment"] == attachment.as_str()
    })?;
    Ok(())
}

#[test]
fn a_capture_limit_logs_only_the_first_bytes_and_forwards_them_all() -> Result<()> {
    install_provider();
    let dir = tempfile::tempdir()?;
    let upstream = TcpListener::bind("127.0.0.1:0")?;
    let upstream_port = upstream.local_addr()?.port();
    let mut proxy = Proxy::start_capturing(dir.path(), None, "3")?;
    let consumer = format!("limit-{}", &token()?[..8]);
    proxy.register(
        CONSUMER_A,
        &registration(&consumer, &json!([])),
        &BTreeMap::new(),
    )?;
    let server = std::thread::spawn(move || -> Result<()> {
        let (mut socket, _) = upstream.accept()?;
        socket.set_read_timeout(Some(TIMEOUT))?;
        let mut request = Vec::new();
        let mut byte = [0];
        while !request.ends_with(b"\r\n\r\n") {
            socket.read_exact(&mut byte)?;
            request.push(byte[0]);
        }
        let mut body = [0; 4];
        socket.read_exact(&mut body)?;
        ensure!(body == [0, 255, 13, 10], "request bytes changed");
        // The limit falls inside the first chunk and before the second.
        socket.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\nda\r\n7\r\nta: ok\n\r\n0\r\n\r\n")?;
        Ok(())
    });
    let mut client = connect_from(CONSUMER_A, proxy.address)?;
    write!(
        client,
        "POST http://127.0.0.1:{upstream_port}/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 4\r\nConnection: close\r\n\r\n"
    )?;
    client.write_all(&[0, 255, 13, 10])?;
    let mut response = String::new();
    client.read_to_string(&mut response)?;
    // Chunk boundaries may be re-encoded; every byte still reaches the client.
    ensure!(
        response.starts_with("HTTP/1.1 200")
            && response.contains("\r\nda\r\n")
            && response.contains("\r\nta: ok\n\r\n"),
        "forwarded response: {response:?}"
    );
    server
        .join()
        .map_err(|_| anyhow::anyhow!("upstream panicked"))??;
    let mut request_hex = String::new();
    let mut response_hex = String::new();
    let mut ends = BTreeMap::new();
    while ends.len() < 2 {
        let event = proxy.wait_for(|event| {
            event["fields"]["body_hex"].is_string() || event["fields"]["outcome"].is_string()
        })?;
        let fields = &event["fields"];
        let direction = fields["direction"]
            .as_str()
            .context("direction")?
            .to_owned();
        if let Some(chunk) = fields["body_hex"].as_str() {
            if direction == "request" {
                request_hex.push_str(chunk);
            } else {
                response_hex.push_str(chunk);
            }
        } else {
            ends.insert(direction, fields.clone());
        }
    }
    ensure!(request_hex == "00ff0d", "captured request: {request_hex}");
    ensure!(
        response_hex == "646174",
        "captured response: {response_hex}"
    );
    for (direction, bytes, chunks) in [("request", 4, 1), ("response", 9, 2)] {
        let end = &ends[direction];
        ensure!(
            end["outcome"] == "complete"
                && end["bytes"] == bytes
                && end["chunks"] == chunks
                && end["truncated"] == true,
            "{direction} end: {end}"
        );
    }
    Ok(())
}

/// A plain TCP server on 127.0.0.1 that echoes each connection's bytes back.
/// A server on `address` that sends back what it is sent; its port.
fn echo_server(address: IpAddr) -> Result<u16> {
    let listener = TcpListener::bind((address, 0))?;
    let port = listener.local_addr()?.port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            std::thread::spawn(move || {
                let mut buf = [0_u8; 4096];
                while let Ok(n) = stream.read(&mut buf) {
                    if n == 0 || stream.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            });
        }
    });
    Ok(port)
}

/// CONNECT from `source` to `host:port`: the status, and the stream after it.
fn connect_raw(proxy: &Proxy, source: Ipv4Addr, host: &str, port: u16) -> Result<(u16, TcpStream)> {
    let mut stream = connect_from(source, proxy.address)?;
    write!(
        stream,
        "CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n"
    )?;
    let (head, _) = read_message(&mut stream)?;
    Ok((status(&head)?, stream))
}

#[test]
fn an_attachment_naming_its_hosts_has_its_other_tunnels_passed_unread() -> Result<()> {
    install_provider();
    let dir = tempfile::tempdir()?;
    let upstream = Upstream::start(dir.path())?;
    let mut proxy = Proxy::start(dir.path(), Some(&upstream.ca_file))?;
    let echo = echo_server(Ipv4Addr::LOCALHOST.into())?;
    let consumer = format!("c-{}", &token()?[..8]);
    let mut scoped = registration(&consumer, &json!([]));
    scoped["intercept"] = json!(["localhost", "*.example.test"]);
    proxy.register(CONSUMER_A, &scoped, &BTreeMap::new())?;

    // 127.0.0.1 is not among its hosts: the tunnel reaches the echo server
    // as sent, no TLS from the proxy in between.
    let (code, mut stream) = connect_raw(&proxy, CONSUMER_A, "127.0.0.1", echo)?;
    ensure!(code == 200, "CONNECT outside the scope: {code}");
    let payload = format!("raw {}\n", token()?);
    stream.write_all(payload.as_bytes())?;
    let mut back = vec![0_u8; payload.len()];
    stream.read_exact(&mut back)?;
    ensure!(
        back == payload.as_bytes(),
        "echoed {:?}",
        String::from_utf8_lossy(&back)
    );
    drop(stream);
    proxy.wait_for(|event| {
        event["fields"]["message"] == "proxy passed tunnel"
            && event["fields"]["consumer"] == consumer.as_str()
            && event["fields"]["host"] == "127.0.0.1"
            && event["fields"]["sent"] == payload.len()
            && event["fields"]["received"] == payload.len()
    })?;

    // localhost is: intercepted as ever, its TLS the proxy's.
    let mut a =
        tunnel(&proxy, CONSUMER_A, upstream.port)?.map_err(|code| anyhow::anyhow!("{code}"))?;
    let (code, body) = request(&mut a, upstream.port, "")?;
    ensure!(
        code == 200 && body == "authorization=",
        "intercepted: {code} {body}"
    );
    Ok(())
}

#[test]
fn a_tunnel_to_an_ipv6_address_is_intercepted_or_passed_as_any_other() -> Result<()> {
    install_provider();
    let dir = tempfile::tempdir()?;
    let upstream = Upstream::start_at(dir.path(), Ipv6Addr::LOCALHOST.into())?;
    let mut proxy = Proxy::start(dir.path(), Some(&upstream.ca_file))?;
    let consumer = format!("six-{}", &token()?[..8]);
    proxy.register(
        CONSUMER_A,
        &registration(&consumer, &json!([])),
        &BTreeMap::new(),
    )?;

    // Intercepted: the proxy's certificate is for the address, and the
    // request reaches the upstream at it.
    let (code, stream) = connect_raw(&proxy, CONSUMER_A, "[::1]", upstream.port)?;
    ensure!(code == 200, "CONNECT: {code}");
    let mut roots = RootCertStore::empty();
    roots.add(proxy.ca_certificate()?)?;
    let config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = ServerName::IpAddress(IpAddr::from(Ipv6Addr::LOCALHOST).into());
    let mut a = StreamOwned::new(ClientConnection::new(Arc::new(config), name)?, stream);
    write!(
        a,
        "GET /six HTTP/1.1\r\nHost: [::1]:{}\r\nAuthorization: Bearer mine\r\n\r\n",
        upstream.port
    )?;
    a.flush()?;
    let (head, body) = read_message(&mut a)?;
    ensure!(
        status(&head)? == 200 && body == "authorization=Bearer mine",
        "through the tunnel: {head}{body}"
    );
    // Told to clients as a URL writes it.
    let flows = flow_client(&proxy)?.flows()?;
    let flow = flows.last().context("no flow")?;
    ensure!(flow.host.as_deref() == Some("[::1]"), "{flow:?}");

    // Passed unread: connected to the address itself.
    let echo = echo_server(Ipv6Addr::LOCALHOST.into())?;
    let mut scoped = registration(&consumer, &json!([]));
    scoped["intercept"] = json!(["localhost"]);
    proxy.register(CONSUMER_B, &scoped, &BTreeMap::new())?;
    let (code, mut stream) = connect_raw(&proxy, CONSUMER_B, "[::1]", echo)?;
    ensure!(code == 200, "CONNECT outside the scope: {code}");
    let payload = format!("raw {}\n", token()?);
    stream.write_all(payload.as_bytes())?;
    let mut back = vec![0_u8; payload.len()];
    stream
        .read_exact(&mut back)
        .context("nothing came back through the passed tunnel")?;
    ensure!(back == payload.as_bytes(), "echoed {back:?}");
    drop(stream);
    proxy.wait_for(|event| {
        event["fields"]["message"] == "proxy passed tunnel" && event["fields"]["host"] == "::1"
    })?;
    Ok(())
}

#[test]
fn an_attachment_with_sentinels_gets_no_unread_tunnel() -> Result<()> {
    install_provider();
    let dir = tempfile::tempdir()?;
    let upstream = Upstream::start(dir.path())?;
    let mut proxy = Proxy::start(dir.path(), Some(&upstream.ca_file))?;
    let echo = echo_server(Ipv4Addr::LOCALHOST.into())?;
    let (sentinel, secret) = (token()?, token()?);
    let consumer = format!("c-{}", &token()?[..8]);
    let mut scoped = registration(&consumer, &json!([bearer(upstream.port, &sentinel)]));
    scoped["intercept"] = json!(["localhost"]);
    proxy.register(
        CONSUMER_A,
        &scoped,
        &BTreeMap::from([("api_token", secret.as_str())]),
    )?;
    let (code, _) = connect_raw(&proxy, CONSUMER_A, "127.0.0.1", echo)?;
    ensure!(code == 403, "a tunnel the proxy could not read: {code}");
    proxy.wait_for(|event| {
        event["fields"]["message"] == "proxy denied"
            && event["fields"]["reason"]
                == "destination not intercepted, and sentinels must be seen"
    })?;
    // Its own host still swaps the sentinel.
    let mut a =
        tunnel(&proxy, CONSUMER_A, upstream.port)?.map_err(|code| anyhow::anyhow!("{code}"))?;
    let (code, body) = request(&mut a, upstream.port, &format!("Bearer {sentinel}"))?;
    ensure!(
        code == 200 && body == format!("authorization=Bearer {secret}"),
        "{code} {body}"
    );
    Ok(())
}

#[test]
fn a_client_follows_each_flow_with_its_headers_and_bodies_and_never_a_credential() -> Result<()> {
    install_provider();
    let dir = tempfile::tempdir()?;
    let upstream = Upstream::start(dir.path())?;
    let proxy = Proxy::start(dir.path(), Some(&upstream.ca_file))?;
    let port = upstream.port;
    let (sentinel, secret, marker) = (token()?, token()?, token()?);
    let consumer = format!("flows-{}", &token()?[..8]);
    proxy.register(
        CONSUMER_A,
        &registration(&consumer, &json!([bearer(port, &sentinel)])),
        &BTreeMap::from([("api_token", secret.as_str())]),
    )?;
    let mut follower = flow_client(&proxy)?;
    ensure!(follower.welcome().capture_bodies, "capture is on");
    follower.subscribe()?;

    let mut a = tunnel(&proxy, CONSUMER_A, port)?.map_err(|code| anyhow::anyhow!("{code}"))?;
    // Bytes a text handler would change; the test upstream reads UTF-8 only.
    let sent = [0_u8, 13, 10, 7, 127];
    write!(
        a,
        "POST /v1/messages?trace={marker} HTTP/1.1\r\nHost: localhost:{port}\r\nAuthorization: Bearer {sentinel}\r\nX-Marker: {marker}\r\nContent-Length: {}\r\n\r\n",
        sent.len()
    )?;
    a.write_all(&sent)?;
    a.flush()?;
    let (head, received) = read_message(&mut a)?;
    ensure!(status(&head)? == 200, "{head}");
    ensure!(
        received == format!("authorization=Bearer {secret}"),
        "upstream did not get the credential: {received}"
    );

    // Announced while it happens, to a client already following.
    let path = format!("/v1/messages?trace={marker}");
    let live = flow_event(&mut follower, |flow| {
        flow.path.as_deref() == Some(path.as_str())
            && flow.response.outcome == Outcome::Complete as i32
    })?;
    ensure!(live.status == Some(200), "live event: {live:?}");

    // A second client, connected afterwards, is told the same.
    let mut reader = flow_client(&proxy)?;
    let flows = reader.flows()?;
    let flow = flows
        .iter()
        .find(|flow| flow.path.as_deref() == Some(path.as_str()))
        .context("the flow is not held")?;
    ensure!(*flow == live, "the held flow differs from its last event");
    ensure!(reader.flow(flow.id)?.as_ref() == Some(flow), "one flow");
    ensure!(reader.flow(flow.id + 1000)?.is_none(), "a flow not held");
    ensure!(
        flow.consumer.as_deref() == Some(consumer.as_str()),
        "{flow:?}"
    );
    ensure!(
        flow.method == "POST" && flow.scheme.as_deref() == Some("https"),
        "{flow:?}"
    );
    ensure!(
        flow.host.as_deref() == Some("localhost") && flow.port == Some(u32::from(port)),
        "{flow:?}"
    );
    let header = |headers: &[Header], name: &str| {
        headers
            .iter()
            .find(|header| header.name == name)
            .map(|header| header.value.clone())
    };
    ensure!(
        header(&flow.request_headers, "x-marker").as_deref() == Some(marker.as_str()),
        "a request header is missing: {flow:?}"
    );
    ensure!(
        header(&flow.request_headers, "authorization").as_deref()
            == Some("(credential api_token, held by the proxy)"),
        "the credential's header is not marked: {flow:?}"
    );
    ensure!(
        header(&flow.response_headers, "content-length").is_some(),
        "{flow:?}"
    );
    ensure!(
        flow.request.size == sent.len() as u64 && flow.request.outcome == Outcome::Complete as i32,
        "{flow:?}"
    );
    ensure!(
        reader.body(flow.id, BodyKind::Request)? == sent,
        "the request body changed"
    );
    // The response body here is the upstream echoing the credential, which
    // capture records as sent; the flows hold neither the secret nor the sentinel.
    ensure!(
        reader.body(flow.id, BodyKind::Response)? == received.as_bytes(),
        "the response body changed"
    );
    ensure!(
        reader.body(flow.id + 1000, BodyKind::Request).is_err(),
        "a body of a flow not held"
    );
    let told = format!("{flows:?}");
    for value in [&secret, &sentinel] {
        ensure!(
            !told.contains(value.as_str()),
            "the flows hold a secret or sentinel"
        );
    }
    Ok(())
}

#[test]
fn a_refusal_is_told_without_the_headers_that_caused_it() -> Result<()> {
    install_provider();
    let dir = tempfile::tempdir()?;
    let upstream = Upstream::start(dir.path())?;
    let proxy = Proxy::start(dir.path(), Some(&upstream.ca_file))?;
    let port = upstream.port;
    let (sentinel, secret) = (token()?, token()?);
    let consumer = format!("flows-{}", &token()?[..8]);
    proxy.register(
        CONSUMER_A,
        &registration(&consumer, &json!([bearer(port, &sentinel)])),
        &BTreeMap::from([("api_token", secret.as_str())]),
    )?;
    let mut follower = flow_client(&proxy)?;
    follower.subscribe()?;
    let mut a = tunnel(&proxy, CONSUMER_A, port)?.map_err(|code| anyhow::anyhow!("{code}"))?;
    write!(
        a,
        "GET /leak HTTP/1.1\r\nHost: localhost:{port}\r\nX-Api-Key: {sentinel}\r\n\r\n"
    )?;
    a.flush()?;
    let (head, _) = read_message(&mut a)?;
    ensure!(status(&head)? == 403, "{head}");
    let denied = flow_event(&mut follower, |flow| flow.denied.is_some())?;
    ensure!(
        denied.denied.as_deref() == Some("sentinel cannot leave its destination")
            && denied.status == Some(403)
            && denied.consumer.as_deref() == Some(consumer.as_str()),
        "{denied:?}"
    );
    ensure!(
        denied.request_headers.is_empty() && denied.path.is_none(),
        "{denied:?}"
    );
    ensure!(
        !format!("{denied:?}").contains(&sentinel),
        "a refusal holds the sentinel"
    );
    Ok(())
}

#[test]
fn a_long_body_and_many_flows_cross_in_several_frames() -> Result<()> {
    install_provider();
    let dir = tempfile::tempdir()?;
    let upstream = TcpListener::bind("127.0.0.1:0")?;
    let upstream_port = upstream.local_addr()?.port();
    let proxy = Proxy::start(dir.path(), None)?;
    proxy.register(
        CONSUMER_A,
        &registration("long", &json!([])),
        &BTreeMap::new(),
    )?;
    // More than one frame holds, of bytes no two chunks share.
    let mut sent = vec![0_u8; 1_500_000];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut sent)?;
    let length = sent.len();
    let server = std::thread::spawn(move || -> Result<()> {
        let (mut socket, _) = upstream.accept()?;
        socket.set_read_timeout(Some(TIMEOUT))?;
        let mut head = Vec::new();
        let mut byte = [0];
        while !head.ends_with(b"\r\n\r\n") {
            socket.read_exact(&mut byte)?;
            head.push(byte[0]);
        }
        let mut body = vec![0; length];
        socket.read_exact(&mut body)?;
        socket.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")?;
        Ok(())
    });
    let mut client = connect_from(CONSUMER_A, proxy.address)?;
    write!(
        client,
        "POST http://127.0.0.1:{upstream_port}/upload HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n"
    )?;
    client.write_all(&sent)?;
    let mut response = String::new();
    client.read_to_string(&mut response)?;
    ensure!(response.starts_with("HTTP/1.1 204"), "{response}");
    server
        .join()
        .map_err(|_| anyhow::anyhow!("upstream panicked"))??;
    let mut reader = flow_client(&proxy)?;
    let flows = reader.flows()?;
    let flow = flows.last().context("no flow")?;
    ensure!(flow.request.held == length as u64, "{flow:?}");
    ensure!(
        reader.body(flow.id, BodyKind::Request)? == sent,
        "a body sent in several frames changed"
    );
    Ok(())
}

#[test]
fn a_header_too_long_to_tell_is_forwarded_whole_and_told_cut_short() -> Result<()> {
    install_provider();
    let dir = tempfile::tempdir()?;
    let upstream = TcpListener::bind("127.0.0.1:0")?;
    let upstream_port = upstream.local_addr()?.port();
    let proxy = Proxy::start(dir.path(), None)?;
    proxy.register(
        CONSUMER_A,
        &registration("wide", &json!([])),
        &BTreeMap::new(),
    )?;
    // Bytes that are not UTF-8, each three bytes long once shown as text:
    // together more than one frame of the flow protocol carries.
    let wide = vec![0xff_u8; 380_000];
    let marker = token()?;
    let server = std::thread::spawn(move || -> Result<Vec<u8>> {
        let (mut socket, _) = upstream.accept()?;
        socket.set_read_timeout(Some(TIMEOUT))?;
        let mut head = Vec::new();
        let mut chunk = [0_u8; 4096];
        while !head.ends_with(b"\r\n\r\n") {
            let read = socket.read(&mut chunk)?;
            ensure!(read > 0, "the request ended inside its head");
            head.extend_from_slice(&chunk[..read]);
        }
        socket.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")?;
        Ok(head)
    });
    let mut follower = flow_client(&proxy)?;
    follower.subscribe()?;
    let mut client = connect_from(CONSUMER_A, proxy.address)?;
    write!(
        client,
        "GET http://127.0.0.1:{upstream_port}/wide HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Wide: "
    )?;
    client.write_all(&wide)?;
    write!(
        client,
        "\r\nX-Marker: {marker}\r\nConnection: close\r\n\r\n"
    )?;
    let mut response = String::new();
    client.read_to_string(&mut response)?;
    ensure!(response.starts_with("HTTP/1.1 204"), "{response}");
    let head = server
        .join()
        .map_err(|_| anyhow::anyhow!("upstream panicked"))??;
    ensure!(
        head.windows(wide.len()).any(|window| window == wide),
        "the header did not reach the upstream whole"
    );

    let value = |flow: &Flow, name: &str| {
        flow.request_headers
            .iter()
            .find(|header| header.name == name)
            .map(|header| header.value.clone())
    };
    let live = flow_event(&mut follower, |flow| {
        flow.path.as_deref() == Some("/wide") && flow.ended_ms.is_some()
    })?;
    let mut reader = flow_client(&proxy)?;
    let flows = reader.flows()?;
    let flow = flows.last().context("no flow")?;
    ensure!(*flow == live, "the held flow differs from its last event");
    ensure!(reader.flow(flow.id)?.as_ref() == Some(flow), "one flow");
    let told = value(flow, "x-wide").context("the long header is not told")?;
    ensure!(
        told.len() < wide.len()
            && told.ends_with(&format!("({} bytes, the rest not held)", wide.len())),
        "the long header is not marked as cut: {} bytes",
        told.len()
    );
    ensure!(
        value(flow, "x-marker").as_deref() == Some(marker.as_str()),
        "a header after the long one is missing"
    );
    Ok(())
}

#[test]
fn the_flow_protocol_is_out_of_reach_of_consumers_and_of_other_versions() -> Result<()> {
    install_provider();
    let dir = tempfile::tempdir()?;
    let proxy = Proxy::start(dir.path(), None)?;
    let consumer = format!("reach-{}", &token()?[..8]);
    proxy.register(
        CONSUMER_A,
        &registration(&consumer, &json!([])),
        &BTreeMap::new(),
    )?;
    let flows_port = proxy.flows.port();
    // It answers the host: the listener is there to be reached.
    flow_client(&proxy)?.flows()?;
    // Through the proxy, by any spelling of its address, it is not a destination.
    for destination in [
        format!("127.0.0.1:{flows_port}"),
        format!("localhost:{flows_port}"),
        format!("127.1:{flows_port}"),
        format!("2130706433:{flows_port}"),
        format!("[::ffff:127.0.0.1]:{flows_port}"),
    ] {
        let mut client = connect_from(CONSUMER_A, proxy.address)?;
        write!(
            client,
            "GET http://{destination}/ HTTP/1.1\r\nHost: {destination}\r\nConnection: close\r\n\r\n"
        )?;
        let (head, body) = read_message(&mut client)?;
        ensure!(
            status(&head)? == 502 && body == "upstream request failed",
            "{destination} reached the flow protocol: {head}{body}"
        );
    }
    // Nor through a tunnel passed unread, which the proxy opens itself.
    let scoped_consumer = format!("reach-{}", &token()?[..8]);
    let mut scoped = registration(&scoped_consumer, &json!([]));
    scoped["intercept"] = json!(["example.test"]);
    proxy.register(CONSUMER_B, &scoped, &BTreeMap::new())?;
    for host in ["127.0.0.1", "localhost", "[::ffff:127.0.0.1]"] {
        let (_, mut tunnel) = connect_raw(&proxy, CONSUMER_B, host, flows_port)?;
        tunnel.set_read_timeout(Some(TIMEOUT))?;
        let hello = ClientMessage {
            request_id: 1,
            request: Some(client_message::Request::Hello(Hello { version: VERSION })),
        };
        // The write may fail once the proxy has closed the tunnel.
        let _ = write_frame(&mut tunnel, &hello);
        ensure!(
            !matches!(read_frame::<ServerMessage>(&mut tunnel), Ok(Some(_))),
            "a tunnel to {host} reached the flow protocol"
        );
    }
    // A client of another version is told so, and nothing else.
    let mut stream = TcpStream::connect(proxy.flows)?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    let hello = |version| ClientMessage {
        request_id: 1,
        request: Some(client_message::Request::Hello(Hello { version })),
    };
    write_frame(&mut stream, &hello(VERSION + 1))?;
    let refusal: ServerMessage = read_frame(&mut stream)?.context("no answer")?;
    ensure!(
        format!("{refusal:?}").contains("Failure") && format!("{refusal:?}").contains("version"),
        "{refusal:?}"
    );
    ensure!(
        read_frame::<ServerMessage>(&mut stream)?.is_none(),
        "the connection stayed open"
    );
    // A request before the greeting is refused.
    let mut stream = TcpStream::connect(proxy.flows)?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    let list = ClientMessage {
        request_id: 9,
        request: Some(client_message::Request::ListFlows(ListFlows {})),
    };
    write_frame(&mut stream, &list)?;
    let refusal: ServerMessage = read_frame(&mut stream)?.context("no answer")?;
    ensure!(format!("{refusal:?}").contains("Failure"), "{refusal:?}");
    ensure!(
        read_frame::<ServerMessage>(&mut stream)?.is_none(),
        "the connection stayed open"
    );
    Ok(())
}

#[test]
fn the_flow_protocol_is_refused_anywhere_but_loopback() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let output = Command::new(env!("CARGO_BIN_EXE_pontoon-proxy"))
        .env_clear()
        .env("PROXY_LISTEN", "127.0.0.1:0")
        .env("PROXY_ATTACHMENTS", dir.path().join("attachments"))
        .env("PROXY_CA_DIR", dir.path().join("ca"))
        .env("PROXY_READY", dir.path().join("run/ready"))
        .env("PROXY_FLOWS_LISTEN", "0.0.0.0:3130")
        .output()?;
    ensure!(
        !output.status.success(),
        "served its flows on every address"
    );
    ensure!(
        String::from_utf8_lossy(&output.stdout).contains("loopback"),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    Ok(())
}

/// The names in the access log directory that start with `attachment`'s id.
fn access_log_names(proxy: &Proxy, attachment: &str) -> Vec<String> {
    std::fs::read_dir(&proxy.access_log)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| name.starts_with(&format!("{attachment}.")))
        .collect()
}

/// The events logged for `attachment`, once there are `count` of them.
fn logged(proxy: &Proxy, attachment: &str, count: usize) -> Result<Vec<Value>> {
    let deadline = std::time::Instant::now() + TIMEOUT;
    loop {
        let events: Vec<Value> = access_log_names(proxy, attachment)
            .iter()
            .find(|name| name.strip_suffix(".jsonl").is_some())
            .and_then(|name| std::fs::read_to_string(proxy.access_log.join(name)).ok())
            .unwrap_or_default()
            .lines()
            .map(serde_json::from_str)
            .collect::<std::result::Result<_, _>>()?;
        if events.len() >= count {
            return Ok(events);
        }
        ensure!(
            std::time::Instant::now() < deadline,
            "{attachment} has {} of {count} logged events",
            events.len()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// POST four bytes over plain HTTP from `source` to a server that answers
/// with a chunked `data: ok`; the response as the consumer read it.
fn post_plain(proxy: &Proxy, source: Ipv4Addr) -> Result<String> {
    let upstream = TcpListener::bind("127.0.0.1:0")?;
    let port = upstream.local_addr()?.port();
    let server = std::thread::spawn(move || -> Result<()> {
        upstream.set_nonblocking(true)?;
        let deadline = std::time::Instant::now() + TIMEOUT;
        let mut socket = loop {
            match upstream.accept() {
                Ok((socket, _)) => break socket,
                // A request the proxy refuses never arrives.
                Err(_) if std::time::Instant::now() > deadline => return Ok(()),
                Err(_) => std::thread::sleep(Duration::from_millis(20)),
            }
        };
        socket.set_nonblocking(false)?;
        socket.set_read_timeout(Some(TIMEOUT))?;
        let mut request = Vec::new();
        let mut byte = [0];
        while !request.ends_with(b"\r\n\r\n") {
            socket.read_exact(&mut byte)?;
            request.push(byte[0]);
        }
        socket.read_exact(&mut [0; 4])?;
        socket.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n6\r\ndata: \r\n3\r\nok\n\r\n0\r\n\r\n")?;
        Ok(())
    });
    let mut client = connect_from(source, proxy.address)?;
    write!(
        client,
        "POST http://127.0.0.1:{port}/messages?beta=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Seen: yes\r\nContent-Length: 4\r\nConnection: close\r\n\r\n"
    )?;
    client.write_all(&[0, 255, 13, 10])?;
    let mut response = String::new();
    client.read_to_string(&mut response)?;
    if response.starts_with("HTTP/1.1 200") {
        server
            .join()
            .map_err(|_| anyhow::anyhow!("upstream panicked"))??;
    }
    Ok(response)
}

/// `registration` with `policy` as its access log policy.
fn with_access_log(mut registration: Value, policy: &Value) -> Value {
    registration["access_log"] = policy.clone();
    registration
}

#[test]
fn a_logged_attachment_leaves_its_flows_and_bodies_on_disk_and_others_nothing() -> Result<()> {
    install_provider();
    let dir = tempfile::tempdir()?;
    let proxy = Proxy::start_capturing(dir.path(), None, "")?;
    let none = BTreeMap::new();
    proxy.register(
        CONSUMER_A,
        &with_access_log(
            registration("agent", &json!([])),
            &json!({"bodies": true, "body_limit": 7, "max_age_days": 30}),
        ),
        &none,
    )?;
    proxy.register(
        CONSUMER_B,
        &with_access_log(registration("build", &json!([])), &json!({})),
        &none,
    )?;
    proxy.register(STRANGER, &registration("other", &json!([])), &none)?;
    for consumer in [CONSUMER_A, CONSUMER_B, STRANGER] {
        let response = post_plain(&proxy, consumer)?;
        ensure!(response.starts_with("HTTP/1.1 200"), "{response}");
    }

    let events = logged(&proxy, "agent.default.outbound", 4)?;
    let request = &events[0];
    ensure!(request["event"] == "request", "{request}");
    ensure!(request["method"] == "POST", "{request}");
    ensure!(request["path"] == "/messages?beta=1", "{request}");
    ensure!(
        request["headers"]
            .as_array()
            .is_some_and(|headers| headers.contains(&json!(["x-seen", "yes"]))),
        "{request}"
    );
    let of = |event: &str, body: Option<&str>| {
        events
            .iter()
            .find(|line| {
                line["event"] == event
                    && body.is_none_or(|body| line["body"] == body)
                    && line["flow"] == request["flow"]
            })
            .with_context(|| format!("no {event} event in {events:?}"))
    };
    ensure!(of("response", None)?["status"] == 200, "{events:?}");
    let sent = of("body", Some("request"))?;
    ensure!(sent["bytes"] == 4 && sent["kept"] == 4, "{sent}");
    let file = sent["file"].as_str().context("the request body's file")?;
    ensure!(
        file.starts_with("agent.default.outbound.") && file.contains(".bodies/"),
        "{file}"
    );
    ensure!(std::fs::read(proxy.access_log.join(file))? == [0, 255, 13, 10]);
    let answered = of("body", Some("response"))?;
    ensure!(
        answered["bytes"] == 9 && answered["kept"] == 7 && answered["outcome"] == "complete",
        "{answered}"
    );
    let file = answered["file"]
        .as_str()
        .context("the response body's file")?;
    ensure!(std::fs::read(proxy.access_log.join(file))? == b"data: o");

    // Logged without bodies: the same events, and no directory of bodies.
    let events = logged(&proxy, "build.default.outbound", 4)?;
    ensure!(
        events.iter().all(|event| event["file"].is_null()),
        "{events:?}"
    );
    let mut names = access_log_names(&proxy, "build.default.outbound");
    names.sort();
    ensure!(
        names.len() == 2
            && names[0].strip_suffix(".jsonl").is_some()
            && names[1] == "build.default.outbound.policy.json",
        "{names:?}"
    );
    ensure!(access_log_names(&proxy, "other.default.outbound").is_empty());
    Ok(())
}

#[test]
fn a_request_that_cannot_be_logged_is_refused_and_a_denial_is_logged() -> Result<()> {
    install_provider();
    let dir = tempfile::tempdir()?;
    let proxy = Proxy::start_capturing(dir.path(), None, "")?;
    let sentinel = token()?;
    proxy.register(
        CONSUMER_A,
        &with_access_log(
            registration("agent", &json!([bearer(1, &sentinel)])),
            &json!({"bodies": true}),
        ),
        &BTreeMap::from([("api_token", "unused")]),
    )?;
    let mut leak = connect_from(CONSUMER_A, proxy.address)?;
    write!(
        leak,
        "GET http://127.0.0.1:9/ HTTP/1.1\r\nHost: 127.0.0.1:9\r\nX-Token: {sentinel}\r\nConnection: close\r\n\r\n"
    )?;
    let (head, _) = read_message(&mut leak)?;
    ensure!(status(&head)? == 403, "{head}");
    let events = logged(&proxy, "agent.default.outbound", 1)?;
    ensure!(
        events[0]["event"] == "denied"
            && events[0]["reason"] == "sentinel cannot leave its destination"
            && events[0]["host"] == "127.0.0.1",
        "{events:?}"
    );
    ensure!(
        !std::fs::read_to_string(proxy.access_log.join("agent.default.outbound.policy.json"))?
            .is_empty()
    );

    // Where its policy would go, something that is no file.
    proxy.register(
        CONSUMER_B,
        &with_access_log(registration("build", &json!([])), &json!({})),
        &BTreeMap::new(),
    )?;
    std::fs::create_dir(proxy.access_log.join("build.default.outbound.policy.json"))?;
    let response = post_plain(&proxy, CONSUMER_B)?;
    ensure!(
        response.starts_with("HTTP/1.1 503") && response.ends_with("access log unavailable"),
        "{response}"
    );
    Ok(())
}
