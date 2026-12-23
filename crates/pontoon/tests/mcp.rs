//! `pontoon mcp` driven over its pipes as an MCP client drives it, against fake exec agents.

#[path = "support/fake_agent.rs"]
mod fake_agent;

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use fake_agent::{FakeAgent, exit, frame};
use pontoon::agent_proto::{EXIT_CODE, STDERR, STDOUT};
use serde_json::{Value, json};

/// A project `demo` with VMs `a` (10.10.0.10) and `b` (10.10.0.11), its runtime under a private `XDG_RUNTIME_DIR`.
struct Fixture {
    dir: tempfile::TempDir,
}

/// What one session printed: each stdout line parsed, and stderr.
struct Session {
    replies: Vec<Value>,
    stderr: String,
}

impl Session {
    fn reply(&self, id: i64) -> &Value {
        self.replies
            .iter()
            .find(|reply| reply["id"] == id)
            .unwrap_or_else(|| panic!("no reply to {id}: {:?}", self.replies))
    }

    /// A tool call's text, asserting whether it was an error.
    fn text(&self, id: i64, is_error: bool) -> String {
        let result = &self.reply(id)["result"];
        assert_eq!(result["isError"], is_error, "{result}");
        result["content"][0]["text"].as_str().unwrap().to_owned()
    }
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::Builder::new()
            .prefix("mcp-")
            .tempdir_in("/tmp")
            .unwrap();
        fs::write(
            dir.path().join("pontoon.yml"),
            "networks:\n  net: {subnet: 10.10.0.0/24}\nservices:\n  a:\n    layers: [base]\n    networks: {net: {ipv4_address: 10.10.0.10}}\n    environment: {SECRET: hunter2}\n    env_file: app.env\n  b:\n    layers: [base]\n    networks: {net: {ipv4_address: 10.10.0.11}}\n",
        )
        .unwrap();
        fs::write(dir.path().join("app.env"), "TOKEN=from-env-file\n").unwrap();
        for vm in ["a", "b"] {
            fs::create_dir_all(dir.path().join(format!("run/pontoon/demo/{vm}/share"))).unwrap();
        }
        Self { dir }
    }

    fn agent_sock(&self, vm: &str) -> PathBuf {
        self.dir
            .path()
            .join(format!("run/pontoon/demo/{vm}/agent.sock"))
    }

    fn audit_log(&self) -> PathBuf {
        self.dir.path().join("state/pontoon/demo/mcp-audit.log")
    }

    /// Send `messages`, one per line, close stdin, and collect what the server answered.
    fn session(&self, messages: &[Value]) -> Session {
        self.session_with(messages, &[])
    }

    /// As [`Fixture::session`], the server run with `env` as well.
    fn session_with(&self, messages: &[Value], env: &[(&str, &str)]) -> Session {
        let mut child = Command::new(env!("CARGO_BIN_EXE_pontoon"))
            .args(["-p", "demo", "mcp"])
            .current_dir(self.dir.path())
            .env_remove("PONTOON_PROJECT_NAME")
            .env("XDG_RUNTIME_DIR", self.dir.path().join("run"))
            .env("XDG_STATE_HOME", self.dir.path().join("state"))
            .env("XDG_CONFIG_HOME", self.dir.path().join("config"))
            .envs(env.iter().copied())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        for message in messages {
            writeln!(stdin, "{message}").unwrap();
        }
        drop(stdin);
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "{output:?}");
        let replies = String::from_utf8(output.stdout)
            .unwrap()
            .lines()
            .map(|line| {
                serde_json::from_str(line)
                    .unwrap_or_else(|error| panic!("stdout line is not JSON ({error}): {line}"))
            })
            .collect();
        Session {
            replies,
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        }
    }
}

fn call(id: i64, tool: &str, arguments: Value) -> Value {
    let mut message =
        json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": tool}});
    message["params"]["arguments"] = arguments;
    message
}

fn modern(id: i64, method: &str, version: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": method, "params": {"_meta": {
        "io.modelcontextprotocol/protocolVersion": version,
        "io.modelcontextprotocol/clientCapabilities": {},
    }}})
}

#[test]
fn mcp_handshakes_lists_its_tools_and_answers_only_requests() {
    let session = Fixture::new().session(&[
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}}),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}),
        json!({"jsonrpc": "2.0", "id": 4, "method": "resources/list"}),
        json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 2}}),
        json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "vm_ps"}}),
    ]);
    assert_eq!(session.replies.len(), 5, "{:?}", session.replies);
    let init = &session.reply(1)["result"];
    assert_eq!(init["protocolVersion"], "2025-11-25");
    assert_eq!(init["serverInfo"]["name"], "pontoon");
    assert_eq!(init["capabilities"], json!({"tools": {}}));
    assert_eq!(session.reply(2)["result"], json!({}));
    let names: Vec<&str> = session.reply(3)["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, pontoon::mcp_tools::TOOL_NAMES);
    assert_eq!(session.reply(4)["error"]["code"], -32601);
    assert_eq!(session.reply(5)["error"]["code"], -32602);
}

#[test]
fn mcp_serves_modern_requests_statelessly_and_refuses_unknown_versions() {
    let session = Fixture::new().session(&[
        modern(1, "server/discover", "2026-07-28"),
        modern(2, "tools/list", "2026-07-28"),
        modern(3, "tools/list", "1900-01-01"),
        json!({"jsonrpc": "2.0", "id": 4, "method": "tools/list", "params": {"_meta": {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28"}}}),
        json!({"jsonrpc": "2.0", "id": 5, "method": "server/discover"}),
    ]);
    let discover = &session.reply(1)["result"];
    assert_eq!(discover["resultType"], "complete");
    assert_eq!(discover["supportedVersions"][0], "2026-07-28");
    assert!(
        discover["supportedVersions"]
            .as_array()
            .unwrap()
            .contains(&json!("2025-11-25"))
    );
    assert_eq!(
        discover["_meta"]["io.modelcontextprotocol/serverInfo"]["name"],
        "pontoon"
    );
    let list = &session.reply(2)["result"];
    assert_eq!(list["resultType"], "complete");
    assert_eq!(list["tools"].as_array().unwrap().len(), 12);
    assert!(list["ttlMs"].is_u64() && list["cacheScope"] == "public");
    let refused = &session.reply(3)["error"];
    assert_eq!(refused["code"], -32022);
    assert_eq!(refused["data"]["requested"], "1900-01-01");
    assert_eq!(session.reply(4)["error"]["code"], -32602);
    assert_eq!(session.reply(5)["error"]["code"], -32602);
}

#[test]
fn vm_exec_runs_in_the_vm_named_or_addressed_and_reports_failure_as_a_result() {
    let fixture = Fixture::new();
    let agent = FakeAgent::start(
        &fixture.agent_sock("a"),
        Box::new(|conn, request, _| {
            let status = if request.command == b"false" { 3 } else { 0 };
            let mut reply = frame(STDOUT, b"out\x1b[2J\n");
            reply.extend(frame(STDERR, b"err"));
            reply.extend(exit(EXIT_CODE, status, b""));
            conn.write_all(&reply).unwrap();
        }),
    );
    let session = fixture.session(&[
        call(1, "vm_exec", json!({"vm": "a", "command": "echo hi"})),
        call(
            2,
            "vm_exec",
            json!({"vm": "10.10.0.10", "command": "false", "user": "root", "timeout_s": 7}),
        ),
        call(3, "vm_exec", json!({"vm": "nope", "command": "true"})),
        call(4, "vm_exec", json!({"vm": "b", "command": "true"})),
        call(5, "vm_exec", json!({"vm": "a"})),
        call(
            6,
            "vm_exec",
            json!({"vm": "a", "command": "x", "timeout_s": 0}),
        ),
        json!({"jsonrpc": "2.0", "id": 7, "method": "ping"}),
    ]);
    assert_eq!(session.text(1, false), "out\\x1b[2J\nerr");
    assert_eq!(session.text(2, false), "out\\x1b[2J\nerr\n[exit status 3]");
    assert!(session.text(3, true).contains("unknown VM or IP 'nope'"));
    assert!(session.text(4, true).contains("no agent port at"));
    assert!(session.text(5, true).contains("command is required"));
    assert!(
        session
            .text(6, true)
            .contains("timeout_s must be an integer")
    );
    assert_eq!(session.reply(7)["result"], json!({}));

    let requests = agent.requests.lock().unwrap().clone();
    assert_eq!(requests.len(), 2);
    assert_eq!(
        (requests[0].user.as_slice(), requests[0].timeout_ms),
        (&b"pontoon"[..], 30_000)
    );
    assert_eq!(
        (requests[1].user.as_slice(), requests[1].timeout_ms),
        (&b"root"[..], 7_000)
    );

    let audit = fs::read_to_string(fixture.audit_log()).unwrap();
    let lines: Vec<&str> = audit.lines().collect();
    assert_eq!(lines.len(), 12, "{audit}");
    assert!(lines.iter().all(|line| line.starts_with('[')), "{audit}");
    assert!(
        lines[0].ends_with(r#"REQ vm_exec {"vm":"a","command":"echo hi"}"#),
        "{audit}"
    );
    assert!(
        lines[1].ends_with(r"RES vm_exec ok out\x1b[2J\nerr"),
        "{audit}"
    );
    assert!(session.stderr.is_empty(), "{}", session.stderr);
}

#[test]
fn vm_bulk_exec_answers_for_each_vm_as_the_caller_named_it() {
    let fixture = Fixture::new();
    let _agent = FakeAgent::start(
        &fixture.agent_sock("a"),
        Box::new(|conn, _, _| {
            let mut reply = frame(STDOUT, b"from a\n");
            reply.extend(exit(EXIT_CODE, 0, b""));
            conn.write_all(&reply).unwrap();
        }),
    );
    let session = fixture.session(&[
        call(
            1,
            "vm_bulk_exec",
            json!({"vms": ["10.10.0.10", "b"], "command": "hostname"}),
        ),
        call(
            2,
            "vm_bulk_exec",
            json!({"vms": ["a", "c"], "command": "x"}),
        ),
        call(3, "vm_bulk_exec", json!({"vms": [], "command": "x"})),
    ]);
    let results: Value = serde_json::from_str(&session.text(1, false)).unwrap();
    assert_eq!(results["10.10.0.10"], "from a\n");
    assert!(
        results["b"]
            .as_str()
            .unwrap()
            .starts_with("error: exec in b: b is not started (no agent port"),
        "{results}"
    );
    assert!(session.text(2, true).contains("unknown VM or IP 'c'"));
    assert!(session.text(3, true).contains("non-empty array"));
}

#[test]
fn vm_bulk_exec_runs_a_vm_named_more_than_once_once() {
    let fixture = Fixture::new();
    let agent = FakeAgent::start(
        &fixture.agent_sock("a"),
        Box::new(|conn, _, _| {
            let mut reply = frame(STDOUT, b"from a\n");
            reply.extend(exit(EXIT_CODE, 0, b""));
            conn.write_all(&reply).unwrap();
        }),
    );
    let session = fixture.session(&[call(
        1,
        "vm_bulk_exec",
        json!({"vms": ["a", "10.10.0.10", "a"], "command": "hostname"}),
    )]);
    let results: Value = serde_json::from_str(&session.text(1, false)).unwrap();
    assert_eq!(results, json!({"a": "from a\n", "10.10.0.10": "from a\n"}));
    assert_eq!(agent.requests.lock().unwrap().len(), 1);
}

#[test]
fn vm_cp_refuses_files_outside_the_project_and_vms_not_running() {
    let fixture = Fixture::new();
    let outside = tempfile::NamedTempFile::new().unwrap();
    fs::create_dir(fixture.dir.path().join("sub")).unwrap();
    std::os::unix::fs::symlink(outside.path(), fixture.dir.path().join("sub/link")).unwrap();
    let session = fixture.session(&[
        call(
            1,
            "vm_cp",
            json!({"vm": "a", "src": outside.path(), "dst": "/tmp/x"}),
        ),
        call(
            2,
            "vm_cp",
            json!({"vm": "a", "src": "../../etc/hostname", "dst": "/tmp/x"}),
        ),
        call(
            3,
            "vm_cp",
            json!({"vm": "a", "src": "sub/link", "dst": "/tmp/x"}),
        ),
        call(
            4,
            "vm_cp",
            json!({"vm": "a", "src": "app.env", "dst": "/tmp/x"}),
        ),
        call(
            5,
            "vm_cp",
            json!({"vm": "a", "src": "missing", "dst": "/tmp/x"}),
        ),
    ]);
    for id in 1..=3 {
        assert!(
            session
                .text(id, true)
                .contains("is outside the project directory"),
            "{}",
            session.text(id, true)
        );
    }
    assert_eq!(session.text(4, true), "error: a is not started");
    assert!(session.text(5, true).contains("cannot resolve missing"));
}

#[test]
fn topology_names_environment_variables_without_their_values() {
    let session = Fixture::new().session(&[call(1, "topology_get", json!({}))]);
    let text = session.text(1, false);
    let topology: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(topology["name"], "demo");
    let a = &topology["services"]["a"];
    assert!(a.get("env_file").is_none(), "{a}");
    assert_eq!(a["environment"]["SECRET"], "");
    assert!(
        !text.contains("hunter2") && !text.contains("from-env-file"),
        "{text}"
    );
}

#[test]
fn range_status_and_vm_logs_read_the_host_side() {
    let fixture = Fixture::new();
    let log = fixture.dir.path().join("state/pontoon/demo/a/console.log");
    fs::create_dir_all(log.parent().unwrap()).unwrap();
    fs::write(&log, "one\ntwo\x1b]0;x\x07\nthree\n").unwrap();
    let session = fixture.session(&[
        call(1, "range_status", json!({})),
        call(2, "vm_logs", json!({"vm": "a", "lines": 2})),
        call(3, "vm_logs", json!({"vm": "b"})),
        call(4, "helo", json!({})),
    ]);
    let status = session.text(1, false);
    assert!(status.contains("[a] exited"), "{status}");
    assert_eq!(session.text(2, false), "two\\x1b]0;x\\x07\nthree\n");
    assert!(session.text(3, false).starts_with("no log for b at "));
    let helo: Value = serde_json::from_str(&session.text(4, false)).unwrap();
    assert_eq!(helo["vms"], "0/2 running");
}

/// A `docker` that records each run and fails it, saying so on both its outputs.
const FAILING_DOCKER: &str = "#!/bin/sh\necho \"$*\" >> \"$FAKE_DOCKER_LOG\"\necho docker stdout\necho docker stderr >&2\nexit 1\n";

#[test]
fn range_up_and_vm_restart_build_what_is_missing_as_up_and_restart_do() {
    let fixture = Fixture::new();
    let bin = fixture.dir.path().join("fakebin");
    fs::create_dir(&bin).unwrap();
    fs::write(bin.join("docker"), FAILING_DOCKER).unwrap();
    fs::set_permissions(bin.join("docker"), fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let log = fixture.dir.path().join("docker.log");
    // An empty cache: no kernel is built yet.
    let cache = fixture.dir.path().join("cache");
    let session = fixture.session_with(
        &[
            call(1, "range_up", json!({})),
            call(2, "vm_restart", json!({"vm": "a"})),
        ],
        &[
            ("PATH", &path),
            ("FAKE_DOCKER_LOG", log.to_str().unwrap()),
            ("XDG_CACHE_HOME", cache.to_str().unwrap()),
        ],
    );

    // The build is tried, and its failure and what was said before it are the call's result.
    for (id, verb) in [(1, "up"), (2, "restart")] {
        let text = session.text(id, true);
        assert!(text.starts_with("error: building the kernel: "), "{text}");
        assert!(
            text.contains(&format!("\n{verb}: no kernel built yet; building it\n")),
            "{text}"
        );
    }
    assert_eq!(fs::read_to_string(&log).unwrap().lines().count(), 2);
    // Docker's own output is the server's stderr, never its stdout, which
    // carries only replies (each line of it parsed as one above).
    assert_eq!(session.stderr.matches("docker stdout\n").count(), 2);
    assert_eq!(session.stderr.matches("docker stderr\n").count(), 2);
}

#[test]
fn a_broken_pontoon_yml_fails_each_call_but_not_the_server() {
    let fixture = Fixture::new();
    fs::write(fixture.dir.path().join("pontoon.yml"), "services: [\n").unwrap();
    let session = fixture.session(&[
        call(1, "helo", json!({})),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
    ]);
    assert!(session.text(1, true).starts_with("error: "));
    assert_eq!(
        session.reply(2)["result"]["tools"]
            .as_array()
            .unwrap()
            .len(),
        12
    );
}
