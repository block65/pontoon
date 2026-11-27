//! sftp-probe probe for russh with russh-sftp, the pure-Rust SSH stack.
//!
//!     probe name
//!     probe put HOST PORT USER LOCAL REMOTE
//!     probe exec HOST PORT USER COMMAND
//!     probe shell HOST PORT USER
//!
//! It signs in with the password SFTP_PROBE_PASSWORD (then keyboard-
//! interactive answered with it), or, when SFTP_PROBE_KEY names a private
//! key in OpenSSH's format, with that key alone. It prints the one-line JSON
//! report sftp-probe reads and exits 0 only when the action succeeded.
//!
//! russh does not say what it negotiated, so the probe reads both sides'
//! KEXINIT, which travel in the clear, off the connection and agrees the
//! algorithms as RFC 4253 section 7.1 does: the client's first that the
//! server offers.

use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine as _;
use russh::client::{self, AuthResult, KeyboardInteractiveAuthResponse};
use russh::keys::{HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate, load_secret_key};
use russh::{ChannelMsg, Disconnect};
use russh_sftp::client::SftpSession;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

/// The crates this probe pins in Cargo.toml, which name it.
const RUSSH: &str = "0.65.4";
const RUSSH_SFTP: &str = "4.0.0";
const FIELD_MAX: usize = 4096;
/// Bytes of each direction kept for the KEXINITs: they come first.
const KEEP: usize = 1 << 16;

fn name() -> String {
    format!("russh-sftp-{RUSSH_SFTP}")
}

/// `s` cut to its last FIELD_MAX bytes, or null when empty.
fn text(s: &str) -> Value {
    if s.is_empty() {
        return Value::Null;
    }
    let mut start = s.len().saturating_sub(FIELD_MAX);
    while !s.is_char_boundary(start) {
        start += 1;
    }
    Value::String(s[start..].to_owned())
}

/// A TCP stream that keeps the first bytes each way, for the KEXINITs.
struct Tap {
    inner: TcpStream,
    read: Arc<Mutex<Vec<u8>>>,
    written: Arc<Mutex<Vec<u8>>>,
}

fn keep(buf: &Mutex<Vec<u8>>, bytes: &[u8]) {
    let mut kept = buf.lock().unwrap();
    let room = KEEP.saturating_sub(kept.len());
    kept.extend_from_slice(&bytes[..bytes.len().min(room)]);
}

impl AsyncRead for Tap {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let polled = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = polled {
            keep(&self.read, &buf.filled()[before..]);
        }
        polled
    }
}

impl AsyncWrite for Tap {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<std::io::Result<usize>> {
        let polled = Pin::new(&mut self.inner).poll_write(cx, data);
        if let Poll::Ready(Ok(n)) = polled {
            keep(&self.written, &data[..n]);
        }
        polled
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// The name-lists of the first KEXINIT after the banner in `stream`:
/// kex, host key, cipher c2s, cipher s2c, mac c2s, mac s2c.
fn kexinit(stream: &[u8]) -> Option<Vec<Vec<String>>> {
    let mut rest = stream;
    loop {
        let nl = rest.iter().position(|&b| b == b'\n')?;
        let line = &rest[..nl];
        rest = &rest[nl + 1..];
        if line.starts_with(b"SSH-") {
            break;
        }
    }
    if rest.len() < 6 {
        return None;
    }
    let length = u32::from_be_bytes(rest[..4].try_into().ok()?) as usize;
    let padding = rest[4] as usize;
    let payload = rest.get(5..4 + length - padding)?;
    if payload.first() != Some(&20) {
        return None;
    }
    let mut at = 17;
    let mut lists = Vec::new();
    for _ in 0..6 {
        let size = u32::from_be_bytes(payload.get(at..at + 4)?.try_into().ok()?) as usize;
        at += 4;
        let names = std::str::from_utf8(payload.get(at..at + size)?).ok()?;
        at += size;
        lists.push(names.split(',').filter(|n| !n.is_empty()).map(str::to_owned).collect());
    }
    Some(lists)
}

/// The client's first algorithm in `mine` that `theirs` offers.
fn agree(mine: &[String], theirs: &[String]) -> Value {
    mine.iter().find(|n| theirs.contains(n)).map_or(Value::Null, |n| Value::String(n.clone()))
}

/// The host key it was shown, kept by the handler.
#[derive(Default)]
struct Seen {
    host_key: Option<(String, String)>,
}

struct Handler(Arc<Mutex<Seen>>);

impl client::Handler for Handler {
    type Error = russh::Error;

    /// Every host key is accepted; its type and fingerprint are kept.
    async fn check_server_key(&mut self, key: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        let key = match key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key.clone(),
            PublicKeyOrCertificate::Certificate(cert) => cert.public_key().clone().into(),
        };
        let blob = key.to_bytes().unwrap_or_default();
        let sum = Sha256::digest(&blob);
        let fingerprint = format!("SHA256:{}", base64::engine::general_purpose::STANDARD_NO_PAD.encode(sum));
        self.0.lock().unwrap().host_key = Some((key.algorithm().to_string(), fingerprint));
        Ok(true)
    }
}

struct Probe {
    report: serde_json::Map<String, Value>,
    log: Vec<String>,
}

impl Probe {
    fn set(&mut self, key: &str, value: impl Into<Value>) {
        self.report.insert(key.to_owned(), value.into());
    }
    fn stage(&mut self, stage: &str) {
        self.set("stage", stage);
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() == 1 && args[0] == "name" {
        println!("{}", name());
        return;
    }
    let shape = match args.first().map(String::as_str) {
        Some("put") => 6,
        Some("exec") => 5,
        Some("shell") => 4,
        _ => 0,
    };
    if shape == 0 || args.len() != shape {
        eprintln!("usage: probe put HOST PORT USER LOCAL REMOTE | exec HOST PORT USER COMMAND | shell HOST PORT USER");
        std::process::exit(2);
    }
    let key_path = std::env::var("SFTP_PROBE_KEY").ok().filter(|k| !k.is_empty());
    let password = std::env::var("SFTP_PROBE_PASSWORD").ok();
    if key_path.is_none() && password.is_none() {
        eprintln!("set SFTP_PROBE_PASSWORD or SFTP_PROBE_KEY");
        std::process::exit(2);
    }
    let Ok(port) = args[2].parse::<u16>() else {
        eprintln!("PORT must be a number");
        std::process::exit(2);
    };
    let mut probe = Probe { report: serde_json::Map::new(), log: Vec::new() };
    for key in [
        "probe", "client", "version", "action", "host", "port", "user", "ok", "stage", "kex", "host_key",
        "cipher", "mac", "fingerprint", "auth", "key_alg", "exit_status", "stdout", "stderr", "error", "log",
    ] {
        probe.set(key, Value::Null);
    }
    probe.set("probe", name());
    probe.set("client", "russh-sftp");
    probe.set("version", RUSSH_SFTP);
    probe.set("action", args[0].clone());
    probe.set("host", args[1].clone());
    probe.set("port", port);
    probe.set("user", args[3].clone());
    probe.set("ok", false);
    probe.set("auth", if key_path.is_some() { "publickey" } else { "password" });
    probe.stage("connect");
    probe.log.push(format!("russh {RUSSH}, russh-sftp {RUSSH_SFTP}"));

    let seen = Arc::new(Mutex::new(Seen::default()));
    let read = Arc::new(Mutex::new(Vec::new()));
    let written = Arc::new(Mutex::new(Vec::new()));
    let outcome = tokio::time::timeout(
        Duration::from_secs(25),
        run(&args, port, key_path.as_deref(), password.as_deref(), &mut probe, &seen, &read, &written),
    )
    .await;
    match outcome {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            probe.log.push(format!("error: {e}"));
            probe.set("error", text(&e));
        }
        Err(_) => probe.set("error", "timed out after 25s"),
    }

    // What was agreed, from both KEXINITs.
    let (mine, theirs) = (kexinit(&written.lock().unwrap()), kexinit(&read.lock().unwrap()));
    if let (Some(mine), Some(theirs)) = (&mine, &theirs) {
        probe.set("kex", agree(&mine[0], &theirs[0]));
        probe.set("host_key", agree(&mine[1], &theirs[1]));
        let cipher = agree(&mine[2], &theirs[2]);
        let aead = cipher.as_str().is_some_and(|c| c.contains("poly1305") || c.contains("gcm"));
        probe.set("mac", if aead { Value::Null } else { agree(&mine[4], &theirs[4]) });
        probe.set("cipher", cipher);
        probe.log.push(format!("client kex {}", mine[0].join(",")));
        probe.log.push(format!("server kex {}", theirs[0].join(",")));
        probe.log.push(format!("client host key {}", mine[1].join(",")));
        probe.log.push(format!("server host key {}", theirs[1].join(",")));
    }
    if let Some((_, fingerprint)) = &seen.lock().unwrap().host_key {
        probe.set("fingerprint", fingerprint.clone());
    }
    let signed_in = matches!(probe.report["stage"].as_str(), Some("session" | "done"));
    if !signed_in {
        probe.set("key_alg", Value::Null);
    }
    let log = probe.log.join("\n");
    probe.set("log", text(&log));
    let ok = probe.report["ok"] == Value::Bool(true);
    println!("{}", Value::Object(probe.report));
    std::process::exit(if ok { 0 } else { 1 });
}

#[allow(clippy::too_many_arguments)]
async fn run(
    args: &[String],
    port: u16,
    key_path: Option<&str>,
    password: Option<&str>,
    probe: &mut Probe,
    seen: &Arc<Mutex<Seen>>,
    read: &Arc<Mutex<Vec<u8>>>,
    written: &Arc<Mutex<Vec<u8>>>,
) -> Result<(), String> {
    let (host, user) = (args[1].as_str(), args[3].as_str());
    // A key it cannot load is a sign-in failure, said before connecting.
    let key = match key_path {
        Some(path) => match load_secret_key(path, None) {
            Ok(key) => Some(key),
            Err(e) => {
                probe.stage("auth");
                return Err(format!("russh cannot read the key {path}: {e}"));
            }
        },
        None => None,
    };
    let tcp = TcpStream::connect((host, port)).await.map_err(|e| format!("connect: {e}"))?;
    probe.stage("handshake");
    let tap = Tap { inner: tcp, read: read.clone(), written: written.clone() };
    let config = Arc::new(client::Config::default());
    let mut session = client::connect_stream(config, tap, Handler(seen.clone()))
        .await
        .map_err(|e| format!("handshake: {e}"))?;
    probe.stage("auth");

    let signed_in = match key {
        Some(key) => {
            let key = Arc::new(key);
            // As a developer would: the RSA hash the server's server-sig-algs
            // allows, else ssh-rsa (SHA-1).
            let hash = if key.algorithm().is_rsa() {
                session.best_supported_rsa_hash().await.map_err(|e| format!("server-sig-algs: {e}"))?.flatten()
            } else {
                None
            };
            let alg = match (key.algorithm().is_rsa(), hash) {
                (true, Some(HashAlg::Sha512)) => "rsa-sha2-512".to_owned(),
                (true, Some(HashAlg::Sha256)) => "rsa-sha2-256".to_owned(),
                (true, _) => "ssh-rsa".to_owned(),
                (false, _) => key.algorithm().to_string(),
            };
            probe.set("key_alg", alg.clone());
            probe.log.push(format!("signing with {alg}"));
            let result = session
                .authenticate_publickey(user, PrivateKeyWithHashAlg::new(key, hash))
                .await
                .map_err(|e| format!("publickey: {e}"))?;
            result.success()
        }
        None => {
            let password = password.unwrap_or_default();
            let result =
                session.authenticate_password(user, password).await.map_err(|e| format!("password: {e}"))?;
            match result {
                AuthResult::Success => true,
                AuthResult::Failure { remaining_methods, .. } => {
                    probe.log.push(format!("password refused; the server allows {remaining_methods:?}"));
                    keyboard_interactive(&mut session, user, password, probe).await?
                }
            }
        }
    };
    if !signed_in {
        return Err("sign-in refused".to_owned());
    }
    probe.stage("session");

    let mut channel = session.channel_open_session().await.map_err(|e| format!("session channel: {e}"))?;
    match args[0].as_str() {
        "put" => {
            channel.request_subsystem(true, "sftp").await.map_err(|e| format!("sftp subsystem: {e}"))?;
            let sftp = SftpSession::new(channel.into_stream()).await.map_err(|e| format!("sftp: {e}"))?;
            let data = std::fs::read(&args[4]).map_err(|e| format!("read {}: {e}", args[4]))?;
            let mut file = sftp.create(&args[5]).await.map_err(|e| format!("create {}: {e}", args[5]))?;
            file.write_all(&data).await.map_err(|e| format!("write: {e}"))?;
            file.shutdown().await.map_err(|e| format!("close: {e}"))?;
            let _ = sftp.close().await;
            probe.set("ok", true);
        }
        "exec" => {
            channel.exec(true, args[4].as_bytes()).await.map_err(|e| format!("exec: {e}"))?;
            drain(&mut channel, probe, "exec", None).await?;
        }
        _ => {
            channel
                .request_pty(true, "xterm", 80, 24, 0, 0, &[])
                .await
                .map_err(|e| format!("pty: {e}"))?;
            if !answered(&mut channel, probe, "pty").await? {
                return Err("the server refused the pty request".to_owned());
            }
            channel.request_shell(true).await.map_err(|e| format!("shell: {e}"))?;
            drain(&mut channel, probe, "shell", Some(b"exit\n")).await?;
        }
    }
    if probe.report["ok"] == Value::Bool(true) {
        probe.stage("done");
    }
    let _ = session.disconnect(Disconnect::ByApplication, "", "").await;
    Ok(())
}

/// Keyboard-interactive, answering every prompt with the password.
async fn keyboard_interactive(
    session: &mut client::Handle<Handler>,
    user: &str,
    password: &str,
    probe: &mut Probe,
) -> Result<bool, String> {
    let mut response = session
        .authenticate_keyboard_interactive_start(user, None)
        .await
        .map_err(|e| format!("keyboard-interactive: {e}"))?;
    for _ in 0..5 {
        match response {
            KeyboardInteractiveAuthResponse::Success => return Ok(true),
            KeyboardInteractiveAuthResponse::Failure { .. } => return Ok(false),
            KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                probe.log.push(format!("keyboard-interactive: {} prompts", prompts.len()));
                let answers = prompts.iter().map(|_| password.to_owned()).collect();
                response = session
                    .authenticate_keyboard_interactive_respond(answers)
                    .await
                    .map_err(|e| format!("keyboard-interactive: {e}"))?;
            }
        }
    }
    Ok(false)
}

/// Whether the server answered the last request with success.
async fn answered(channel: &mut russh::Channel<client::Msg>, probe: &mut Probe, what: &str) -> Result<bool, String> {
    loop {
        match channel.wait().await {
            Some(ChannelMsg::Success) => return Ok(true),
            Some(ChannelMsg::Failure) => {
                probe.log.push(format!("{what} request refused"));
                return Ok(false);
            }
            Some(ChannelMsg::WindowAdjusted { .. }) => {}
            Some(other) => probe.log.push(format!("{what}: {other:?}")),
            None => return Err(format!("the channel closed before the {what} request was answered")),
        }
    }
}

/// Read a channel whose request (`what`) was just sent, until it closes:
/// ok when the server accepted it, with its output and exit status.
async fn drain(
    channel: &mut russh::Channel<client::Msg>,
    probe: &mut Probe,
    what: &str,
    input: Option<&[u8]>,
) -> Result<(), String> {
    if !answered(channel, probe, what).await? {
        return Err(format!("the server refused the {what} request"));
    }
    probe.set("ok", true);
    if let Some(input) = input {
        channel.data(input).await.map_err(|e| format!("send: {e}"))?;
    }
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    while let Ok(Some(msg)) = tokio::time::timeout(Duration::from_secs(10), channel.wait()).await {
        match msg {
            ChannelMsg::Data { data } => stdout.extend_from_slice(&data),
            ChannelMsg::ExtendedData { data, ext: 1 } => stderr.extend_from_slice(&data),
            ChannelMsg::ExitStatus { exit_status } => probe.set("exit_status", exit_status),
            ChannelMsg::Close => break,
            _ => {}
        }
    }
    probe.set("stdout", text(&String::from_utf8_lossy(&stdout)));
    probe.set("stderr", text(&String::from_utf8_lossy(&stderr)));
    Ok(())
}
