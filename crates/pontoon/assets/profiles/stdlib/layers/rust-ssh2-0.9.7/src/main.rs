//! sftp-probe probe for Rust's `ssh2` crate, the bindings to libssh2.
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
//! libssh2 says what it negotiated; it does not say which RSA signature
//! algorithm a key signed with.

use std::ffi::CStr;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::time::Duration;

use base64::Engine as _;
use serde_json::Value;
use ssh2::{HashType, HostKeyType, KeyboardInteractivePrompt, MethodType, Prompt, Session};

/// The crate this probe pins in Cargo.toml, which names it.
const SSH2: &str = "0.9.7";
const FIELD_MAX: usize = 4096;

fn name() -> String {
    format!("rust-ssh2-{SSH2}")
}

unsafe extern "C" {
    /// libssh2's own version, which libssh2-sys does not bind.
    fn libssh2_version(required: std::ffi::c_int) -> *const std::ffi::c_char;
}

/// The libssh2 it is linked with.
fn libssh2_version_text() -> String {
    // SAFETY: with 0, libssh2_version returns its static NUL-terminated version.
    unsafe { CStr::from_ptr(libssh2_version(0)) }.to_string_lossy().into_owned()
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

/// Answers every keyboard-interactive prompt with the password.
struct Answer<'a>(&'a str);

impl KeyboardInteractivePrompt for Answer<'_> {
    fn prompt<'b>(&mut self, _user: &str, _instructions: &str, prompts: &[Prompt<'b>]) -> Vec<String> {
        prompts.iter().map(|_| self.0.to_owned()).collect()
    }
}

fn main() {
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
    probe.set("client", "rust-ssh2");
    probe.set("version", SSH2);
    probe.set("action", args[0].clone());
    probe.set("host", args[1].clone());
    probe.set("port", port);
    probe.set("user", args[3].clone());
    probe.set("ok", false);
    probe.set("auth", if key_path.is_some() { "publickey" } else { "password" });
    probe.stage("connect");
    probe.log.push(format!("ssh2 {SSH2}, libssh2 {}", libssh2_version_text()));

    let mut session = None;
    if let Err(e) = run(&args, port, key_path.as_deref(), password.as_deref(), &mut probe, &mut session) {
        probe.log.push(format!("error: {e}"));
        probe.set("error", text(&e));
    }
    if let Some(session) = &session {
        // What libssh2 agreed, where it got that far.
        let method = |kind| session.methods(kind).map_or(Value::Null, |m: &str| Value::String(m.to_owned()));
        probe.set("kex", method(MethodType::Kex));
        probe.set("host_key", method(MethodType::HostKey));
        let cipher = method(MethodType::CryptCs);
        let aead = cipher.as_str().is_some_and(|c| c.contains("poly1305") || c.contains("gcm"));
        probe.set("mac", if aead { Value::Null } else { method(MethodType::MacCs) });
        probe.set("cipher", cipher);
        if let Some(hash) = session.host_key_hash(HashType::Sha256) {
            probe.set(
                "fingerprint",
                format!("SHA256:{}", base64::engine::general_purpose::STANDARD_NO_PAD.encode(hash)),
            );
        }
    }
    if !matches!(probe.report["stage"].as_str(), Some("session" | "done")) {
        probe.set("key_alg", Value::Null);
    }
    let log = probe.log.join("\n");
    probe.set("log", text(&log));
    let ok = probe.report["ok"] == Value::Bool(true);
    println!("{}", Value::Object(probe.report));
    std::process::exit(if ok { 0 } else { 1 });
}

fn run(
    args: &[String],
    port: u16,
    key_path: Option<&str>,
    password: Option<&str>,
    probe: &mut Probe,
    kept: &mut Option<Session>,
) -> Result<(), String> {
    let (host, user) = (args[1].as_str(), args[3].as_str());
    let tcp = TcpStream::connect((host, port)).map_err(|e| format!("connect: {e}"))?;
    tcp.set_read_timeout(Some(Duration::from_secs(20))).ok();
    probe.stage("handshake");
    let mut session = Session::new().map_err(|e| format!("session: {e}"))?;
    session.set_timeout(20_000);
    session.set_tcp_stream(tcp);
    let shook = session.handshake();
    *kept = Some(session.clone());
    shook.map_err(|e| format!("handshake: {e}"))?;
    // Every host key is accepted; its type is said.
    if let Some((_, kind)) = session.host_key() {
        let kind = match kind {
            HostKeyType::Rsa => "rsa",
            HostKeyType::Dss => "dss",
            HostKeyType::Ecdsa256 | HostKeyType::Ecdsa384 | HostKeyType::Ecdsa521 => "ecdsa",
            HostKeyType::Ed25519 => "ed25519",
            _ => "unknown",
        };
        probe.log.push(format!("host key: {kind}"));
    }
    probe.stage("auth");

    match key_path {
        Some(path) => {
            // The public key beside it, as libssh2 asks for one.
            let public = format!("{path}.pub");
            let public = Path::new(&public);
            let kind = std::fs::read_to_string(public)
                .ok()
                .and_then(|line| line.split_whitespace().next().map(str::to_owned));
            session
                .userauth_pubkey_file(user, public.exists().then_some(public), Path::new(path), None)
                .map_err(|e| format!("publickey: {e}"))?;
            // libssh2 picks an RSA key's signature by server-sig-algs and
            // does not say which; any other key signs with its own.
            if let Some(kind) = kind.filter(|k| k != "ssh-rsa") {
                probe.set("key_alg", kind);
            }
        }
        None => {
            let password = password.unwrap_or_default();
            if let Err(e) = session.userauth_password(user, password) {
                probe.log.push(format!("password refused: {e}"));
                let methods = session.auth_methods(user).unwrap_or_default().to_owned();
                if !methods.contains("keyboard-interactive") {
                    return Err(format!("password: {e}"));
                }
                session
                    .userauth_keyboard_interactive(user, &mut Answer(password))
                    .map_err(|e| format!("keyboard-interactive: {e}"))?;
            }
        }
    }
    if !session.authenticated() {
        return Err("sign-in refused".to_owned());
    }
    probe.stage("session");

    match args[0].as_str() {
        "put" => {
            let sftp = session.sftp().map_err(|e| format!("sftp: {e}"))?;
            let data = std::fs::read(&args[4]).map_err(|e| format!("read {}: {e}", args[4]))?;
            let mut file = sftp.create(Path::new(&args[5])).map_err(|e| format!("create {}: {e}", args[5]))?;
            file.write_all(&data).map_err(|e| format!("write: {e}"))?;
            drop(file);
            probe.set("ok", true);
        }
        "exec" => {
            let mut channel = session.channel_session().map_err(|e| format!("session channel: {e}"))?;
            channel.exec(&args[4]).map_err(|e| format!("the server refused the exec request: {e}"))?;
            probe.set("ok", true);
            finish(&mut channel, probe)?;
        }
        _ => {
            let mut channel = session.channel_session().map_err(|e| format!("session channel: {e}"))?;
            channel
                .request_pty("xterm", None, None)
                .map_err(|e| format!("the server refused the pty request: {e}"))?;
            channel.shell().map_err(|e| format!("the server refused the shell request: {e}"))?;
            probe.set("ok", true);
            channel.write_all(b"exit\n").map_err(|e| format!("send: {e}"))?;
            finish(&mut channel, probe)?;
        }
    }
    if probe.report["ok"] == Value::Bool(true) {
        probe.stage("done");
    }
    let _ = session.disconnect(None, "", None);
    Ok(())
}

/// Read a channel until it closes: its output and exit status.
fn finish(channel: &mut ssh2::Channel, probe: &mut Probe) -> Result<(), String> {
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let _ = channel.read_to_end(&mut stdout);
    let _ = channel.stderr().read_to_end(&mut stderr);
    let _ = channel.wait_close();
    if let Ok(status) = channel.exit_status() {
        probe.set("exit_status", status);
    }
    probe.set("stdout", text(&String::from_utf8_lossy(&stdout)));
    probe.set("stderr", text(&String::from_utf8_lossy(&stderr)));
    Ok(())
}
