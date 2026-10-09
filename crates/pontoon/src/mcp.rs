//! `pontoon mcp`: an MCP server on stdin and stdout, one JSON-RPC message per line.
//!
//! It serves both protocol eras. A request whose `_meta` names a protocol
//! version is served statelessly as revision [`MODERN_VERSION`] defines; one
//! without is served as the `initialize`-handshake revisions up to
//! [`LEGACY_VERSIONS`]`[0]` define. A client probing with `server/discover`
//! learns both.
//!
//! stdout carries protocol messages and nothing else. A tool that fails comes
//! back as a tool result with `isError`; only a malformed or unknown request
//! gets a JSON-RPC error. Requests are served one at a time, in order.

use std::ffi::OsString;
use std::io::{self, BufRead, Read as _, Write};
use std::process::ExitCode;

use anyhow::Result;
use serde_json::{Map, Value, json};

use crate::mcp_tools::Tools;
use crate::project::Project;

/// The stateless protocol revision this server speaks.
pub const MODERN_VERSION: &str = "2026-07-28";
/// The handshake revisions this server speaks, newest first.
pub const LEGACY_VERSIONS: [&str; 4] = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
/// The longest message read; a longer line is answered with a parse error and skipped.
pub const MAX_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
/// How long a modern client may cache the tool list and discovery result.
const CACHE_TTL_MS: u64 = 60 * 60 * 1000;

const META_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const META_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
const META_SERVER_INFO: &str = "io.modelcontextprotocol/serverInfo";

const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
pub(crate) const INVALID_PARAMS: i64 = -32602;
const UNSUPPORTED_PROTOCOL_VERSION: i64 = -32022;

const USAGE: &str = "\
usage: pontoon mcp

Serve the project's VMs to an MCP client on stdin and stdout.
";

/// A JSON-RPC error: its code and message, and data when the code defines some.
#[derive(Debug, Clone, PartialEq)]
pub struct RpcError {
    /// The JSON-RPC error code.
    pub code: i64,
    /// What went wrong.
    pub message: String,
    /// What the code's definition says to attach.
    pub data: Option<Value>,
}

impl RpcError {
    pub(crate) fn new(code: i64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }
}

/// Which protocol era a request is served under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Era {
    Legacy,
    Modern,
}

/// The server: the tools, and how to answer each message.
pub struct Server<'a> {
    tools: Tools<'a>,
}

impl<'a> Server<'a> {
    /// A server whose tools load the project with `load` for each call.
    #[must_use]
    pub fn new(load: &'a dyn Fn() -> Result<Project>) -> Self {
        Self {
            tools: Tools::new(load),
        }
    }

    /// Answer every message on `input` until it ends, writing replies to `output`.
    ///
    /// # Errors
    /// `input` cannot be read or `output` written.
    pub fn serve(&self, input: &mut impl BufRead, output: &mut impl Write) -> io::Result<()> {
        let mut line = Vec::new();
        loop {
            line.clear();
            let reply = match read_line(input, &mut line)? {
                Line::End => return Ok(()),
                Line::TooLong => Some(error_response(
                    &Value::Null,
                    &RpcError::new(
                        PARSE_ERROR,
                        format!("message longer than {MAX_MESSAGE_BYTES} bytes"),
                    ),
                )),
                Line::Message => {
                    if line.trim_ascii().is_empty() {
                        continue;
                    }
                    self.handle(&line)
                }
            };
            if let Some(reply) = reply {
                serde_json::to_writer(&mut *output, &reply)?;
                output.write_all(b"\n")?;
                output.flush()?;
            }
        }
    }

    /// The reply to one message, or `None` for a notification or a response.
    #[must_use]
    pub fn handle(&self, line: &[u8]) -> Option<Value> {
        let Ok(message) = serde_json::from_slice::<Value>(line) else {
            return Some(error_response(
                &Value::Null,
                &RpcError::new(PARSE_ERROR, "invalid JSON"),
            ));
        };
        let Value::Object(message) = message else {
            return Some(error_response(
                &Value::Null,
                &RpcError::new(INVALID_REQUEST, "a message must be a JSON object"),
            ));
        };
        let method = message.get("method").and_then(Value::as_str);
        let Some(id) = message.get("id") else {
            // A notification: nothing a notification says needs an answer from this server.
            return None;
        };
        let Some(method) = method else {
            // A response to a request; this server sends none.
            if message.contains_key("result") || message.contains_key("error") {
                return None;
            }
            return Some(error_response(
                id,
                &RpcError::new(INVALID_REQUEST, "a request needs a method"),
            ));
        };
        if !(id.is_string() || id.is_number()) {
            return Some(error_response(
                &Value::Null,
                &RpcError::new(INVALID_REQUEST, "a request id must be a string or a number"),
            ));
        }
        let params = message.get("params");
        Some(match self.request(method, params) {
            Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
            Err(error) => error_response(id, &error),
        })
    }

    fn request(&self, method: &str, params: Option<&Value>) -> Result<Value, RpcError> {
        let params = match params {
            None => &Map::new(),
            Some(Value::Object(params)) => params,
            Some(_) => return Err(RpcError::new(INVALID_PARAMS, "params must be an object")),
        };
        let era = request_era(params)?;
        let result = match (method, era) {
            ("initialize", _) => initialize(params),
            ("server/discover", Era::Modern) => discover(),
            ("server/discover", Era::Legacy) => {
                return Err(RpcError::new(
                    INVALID_PARAMS,
                    format!("server/discover needs _meta[{META_VERSION:?}]"),
                ));
            }
            ("ping", _) => json!({}),
            ("tools/list", Era::Legacy) => json!({"tools": self.tools.list()}),
            ("tools/list", Era::Modern) => json!({
                "tools": self.tools.list(),
                "ttlMs": CACHE_TTL_MS,
                "cacheScope": "public",
            }),
            ("tools/call", _) => {
                let Some(name) = params.get("name").and_then(Value::as_str) else {
                    return Err(RpcError::new(
                        INVALID_PARAMS,
                        "tools/call needs a tool name",
                    ));
                };
                let empty = Map::new();
                let arguments = match params.get("arguments") {
                    None | Some(Value::Null) => &empty,
                    Some(Value::Object(arguments)) => arguments,
                    Some(_) => {
                        return Err(RpcError::new(INVALID_PARAMS, "arguments must be an object"));
                    }
                };
                self.tools.call(name, arguments)?
            }
            (other, _) => {
                return Err(RpcError::new(
                    METHOD_NOT_FOUND,
                    format!("method not found: {other}"),
                ));
            }
        };
        Ok(match era {
            Era::Legacy => result,
            Era::Modern => modern_result(result),
        })
    }
}

/// Which era a request's `_meta` puts it in, refusing a modern version this server does not speak.
fn request_era(params: &Map<String, Value>) -> Result<Era, RpcError> {
    let Some(meta) = params.get("_meta").and_then(Value::as_object) else {
        return Ok(Era::Legacy);
    };
    let Some(version) = meta.get(META_VERSION) else {
        return Ok(Era::Legacy);
    };
    if version.as_str() != Some(MODERN_VERSION) {
        return Err(RpcError {
            code: UNSUPPORTED_PROTOCOL_VERSION,
            message: "Unsupported protocol version".to_owned(),
            data: Some(json!({"supported": supported_versions(), "requested": version})),
        });
    }
    if !meta.get(META_CAPABILITIES).is_some_and(Value::is_object) {
        return Err(RpcError::new(
            INVALID_PARAMS,
            format!("_meta[{META_CAPABILITIES:?}] must be an object"),
        ));
    }
    Ok(Era::Modern)
}

fn supported_versions() -> Vec<&'static str> {
    std::iter::once(MODERN_VERSION)
        .chain(LEGACY_VERSIONS)
        .collect()
}

fn server_info() -> Value {
    json!({"name": "pontoon", "version": env!("CARGO_PKG_VERSION")})
}

/// The handshake: the client's version when this server speaks it, else the newest handshake version.
fn initialize(params: &Map<String, Value>) -> Value {
    let requested = params.get("protocolVersion").and_then(Value::as_str);
    let version = LEGACY_VERSIONS
        .into_iter()
        .find(|version| Some(*version) == requested)
        .unwrap_or(LEGACY_VERSIONS[0]);
    json!({
        "protocolVersion": version,
        "capabilities": {"tools": {}},
        "serverInfo": server_info(),
    })
}

fn discover() -> Value {
    json!({
        "supportedVersions": supported_versions(),
        "capabilities": {"tools": {}},
        "ttlMs": CACHE_TTL_MS,
        "cacheScope": "public",
    })
}

/// A result as the modern revision requires: typed, and naming the server.
fn modern_result(mut result: Value) -> Value {
    if let Value::Object(fields) = &mut result {
        fields.insert("resultType".to_owned(), json!("complete"));
        fields.insert("_meta".to_owned(), json!({META_SERVER_INFO: server_info()}));
    }
    result
}

fn error_response(id: &Value, error: &RpcError) -> Value {
    let mut body = json!({"code": error.code, "message": error.message});
    if let Some(data) = &error.data {
        body["data"] = data.clone();
    }
    json!({"jsonrpc": "2.0", "id": id, "error": body})
}

enum Line {
    Message,
    TooLong,
    End,
}

/// Read one line into `line`, holding at most [`MAX_MESSAGE_BYTES`] of it.
fn read_line(input: &mut impl BufRead, line: &mut Vec<u8>) -> io::Result<Line> {
    let limit = u64::try_from(MAX_MESSAGE_BYTES).unwrap_or(u64::MAX);
    let read = input.by_ref().take(limit + 1).read_until(b'\n', line)?;
    if read == 0 {
        return Ok(Line::End);
    }
    if line.len() <= MAX_MESSAGE_BYTES || line.ends_with(b"\n") {
        return Ok(Line::Message);
    }
    // Skip the rest of the oversized line without holding it.
    loop {
        line.clear();
        if input.by_ref().take(limit).read_until(b'\n', line)? == 0 || line.ends_with(b"\n") {
            line.clear();
            return Ok(Line::TooLong);
        }
    }
}

/// Run `pontoon mcp` with the words after `mcp`, loading the project with `load` for each tool call.
#[must_use]
pub fn main(rest: &[OsString], load: &dyn Fn() -> Result<Project>) -> ExitCode {
    match rest {
        [] => {}
        [flag] if flag == "-h" || flag == "--help" => {
            return match io::stdout().lock().write_all(USAGE.as_bytes()) {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => ExitCode::FAILURE,
            };
        }
        _ => {
            eprint!("{USAGE}");
            eprintln!("error: mcp takes no arguments");
            return ExitCode::from(crate::cli::USAGE_ERROR);
        }
    }
    let server = Server::new(load);
    match server.serve(&mut io::stdin().lock(), &mut io::stdout().lock()) {
        Ok(()) => ExitCode::SUCCESS,
        // The client has gone; there is no one left to answer.
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: mcp: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn no_project() -> Result<Project> {
        anyhow::bail!("no project in this test")
    }

    fn reply(message: &str) -> Option<Value> {
        Server::new(&no_project).handle(message.as_bytes())
    }

    #[test]
    fn notifications_and_responses_get_no_reply() {
        assert_eq!(
            reply(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#),
            None
        );
        assert_eq!(reply(r#"{"jsonrpc":"2.0","method":"bogus"}"#), None);
        assert_eq!(reply(r#"{"jsonrpc":"2.0","id":1,"result":{}}"#), None);
    }

    #[test]
    fn malformed_messages_get_errors_with_a_null_id() {
        assert_eq!(reply("{").unwrap()["error"]["code"], PARSE_ERROR);
        assert_eq!(reply("[1]").unwrap()["error"]["code"], INVALID_REQUEST);
        let null_id = reply(r#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#).unwrap();
        assert_eq!(null_id["error"]["code"], INVALID_REQUEST);
        assert_eq!(null_id["id"], Value::Null);
    }

    #[test]
    fn an_oversized_line_is_skipped_with_a_parse_error() {
        let mut input = vec![b'x'; MAX_MESSAGE_BYTES + 10];
        input.extend_from_slice(b"\n{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ping\"}\n");
        let mut output = Vec::new();
        Server::new(&no_project)
            .serve(&mut input.as_slice(), &mut output)
            .unwrap();
        let replies: Vec<Value> = output
            .split(|&b| b == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_slice(line).unwrap())
            .collect();
        assert_eq!(replies.len(), 2, "{replies:?}");
        assert_eq!(replies[0]["error"]["code"], PARSE_ERROR);
        assert_eq!(replies[1]["id"], 7);
    }

    #[test]
    fn initialize_echoes_a_known_version_and_offers_the_newest_otherwise() {
        let version = |requested: &str| {
            let message = format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"{requested}","capabilities":{{}},"clientInfo":{{"name":"t","version":"0"}}}}}}"#
            );
            reply(&message).unwrap()["result"]["protocolVersion"].clone()
        };
        assert_eq!(version("2024-11-05"), "2024-11-05");
        assert_eq!(version("2025-11-25"), "2025-11-25");
        assert_eq!(version("1999-01-01"), LEGACY_VERSIONS[0]);
        assert_eq!(version(MODERN_VERSION), LEGACY_VERSIONS[0]);
    }
}
