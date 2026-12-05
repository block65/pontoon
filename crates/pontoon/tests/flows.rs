//! `pontoon flows` and the MCP proxy tools, run as a user runs them, against
//! a proxy that speaks the flow protocol over a real socket.

use std::fs;
use std::io::Write as _;
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, Output, Stdio};

use pontoon_proxy_proto::{
    Body, BodyChunk, ClientMessage, Failure, FailureCode, Flow, FlowBatch, Header, Outcome,
    ServerMessage, VERSION, Welcome, client_message::Request, read_frame, response::Answer,
    write_frame,
};
use serde_json::{Value, json};

/// The response body the proxy holds for flow 2: bytes a terminal would act on.
const BODY: &[u8] = b"{\"ok\":true}\x1b[2J\xff";

fn flows() -> Vec<Flow> {
    let complete = |size| Body {
        size,
        held: size,
        outcome: Outcome::Complete as i32,
    };
    vec![
        Flow {
            id: 1,
            revision: 1,
            started_ms: 1_800_000_000_000,
            ended_ms: Some(1_800_000_000_000),
            consumer: Some("agent-one".to_owned()),
            attachment: Some("agent-one.default.outbound".to_owned()),
            method: "GET".to_owned(),
            host: Some("evil.test".to_owned()),
            port: Some(443),
            status: Some(403),
            denied: Some("sentinel cannot leave its destination".to_owned()),
            ..Flow::default()
        },
        Flow {
            id: 2,
            revision: 5,
            started_ms: 1_800_000_001_000,
            ended_ms: Some(1_800_000_002_500),
            log_flow_id: Some(1),
            consumer: Some("agent-two".to_owned()),
            attachment: Some("agent-two.default.outbound".to_owned()),
            method: "POST".to_owned(),
            scheme: Some("https".to_owned()),
            host: Some("api.example.test".to_owned()),
            port: Some(443),
            // A path that would clear a terminal.
            path: Some("/v1/messages?x=\u{1b}[2J".to_owned()),
            request_headers: vec![Header {
                name: "authorization".to_owned(),
                value: "(credential api-token, held by the proxy)".to_owned(),
            }],
            status: Some(200),
            response_headers: vec![Header {
                name: "content-type".to_owned(),
                value: "application/json".to_owned(),
            }],
            elapsed_ms: Some(40),
            request: complete(120),
            response: complete(BODY.len() as u64),
            ..Flow::default()
        },
    ]
}

/// Answer one client as the proxy does, until it closes the connection.
fn serve(mut stream: TcpStream) {
    let mut writer = stream.try_clone().unwrap();
    let mut answer = |id: u64, answer: Answer| {
        write_frame(&mut writer, &ServerMessage::response(id, answer)).unwrap();
    };
    while let Ok(Some(message)) = read_frame::<ClientMessage>(&mut stream) {
        let id = message.request_id;
        match message.request.unwrap() {
            Request::Hello(hello) => {
                assert_eq!(hello.version, VERSION);
                answer(
                    id,
                    Answer::Welcome(Welcome {
                        version: VERSION,
                        instance: 1,
                        capture_bodies: true,
                        body_max: 2 * 1024 * 1024,
                    }),
                );
            }
            Request::ListFlows(_) => answer(
                id,
                Answer::Flows(FlowBatch {
                    flows: flows(),
                    last: true,
                }),
            ),
            Request::GetFlow(get) => answer(
                id,
                Answer::Flows(FlowBatch {
                    flows: flows()
                        .into_iter()
                        .filter(|flow| flow.id == get.id)
                        .collect(),
                    last: true,
                }),
            ),
            Request::GetBody(get) if get.id == 2 => {
                // In two frames, as a long body arrives.
                let (first, second) = BODY.split_at(4);
                for (data, last) in [(first, false), (second, true)] {
                    answer(
                        id,
                        Answer::Body(BodyChunk {
                            data: data.to_vec(),
                            last,
                        }),
                    );
                }
            }
            Request::GetBody(_) => answer(
                id,
                Answer::Failure(Failure {
                    code: FailureCode::NotFound as i32,
                    message: "the flow is not held".to_owned(),
                }),
            ),
            Request::Subscribe(_) => panic!("nothing here subscribes"),
        }
    }
}

/// A project whose `proxy` service serves its flows on a port the host
/// publishes, and the proxy behind that port.
struct Fixture {
    dir: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                std::thread::spawn(move || serve(stream));
            }
        });
        let dir = tempfile::Builder::new()
            .prefix("flows-")
            .tempdir_in("/tmp")
            .unwrap();
        fs::write(
            dir.path().join("pontoon.yml"),
            format!(
                "services:\n  proxy:\n    layers: [base]\n    ports: [\"{port}:3130\"]\n    \
                 environment: {{PROXY_FLOWS_LISTEN: \"127.0.0.1:3130\"}}\n  other:\n    layers: [base]\n"
            ),
        )
        .unwrap();
        Self { dir }
    }

    fn command(&self, dir: &Path) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_pontoon"));
        command
            .current_dir(dir)
            .env_remove("PONTOON_PROJECT_NAME")
            .env("XDG_RUNTIME_DIR", self.dir.path().join("run"))
            .env("XDG_STATE_HOME", self.dir.path().join("state"))
            .env("XDG_CONFIG_HOME", self.dir.path().join("config"));
        command
    }

    fn flows(&self, args: &[&str]) -> Output {
        self.command(self.dir.path())
            .args(["-p", "demo", "flows"])
            .args(args)
            .output()
            .unwrap()
    }

    fn stdout(&self, args: &[&str]) -> String {
        let output = self.flows(args);
        assert!(output.status.success(), "{args:?}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    }
}

#[test]
fn flows_lists_shows_and_writes_what_the_proxy_holds() {
    let fixture = Fixture::new();
    let list = fixture.stdout(&[]);
    let lines: Vec<&str> = list.lines().collect();
    assert_eq!(lines.len(), 3, "{list}");
    assert!(lines[0].contains("CONSUMER"), "{list}");
    assert!(
        lines[1].contains("agent-one")
            && lines[1].contains("403!")
            && lines[1].contains("evil.test:443 (sentinel cannot leave its destination)"),
        "{list}"
    );
    assert!(
        lines[2].contains("agent-two")
            && lines[2].contains("POST")
            && lines[2].contains("200")
            && lines[2].contains("1.50s")
            && lines[2].contains("https://api.example.test:443/v1/messages"),
        "{list}"
    );
    assert!(
        !list.contains('\u{1b}'),
        "an escape reached the terminal: {list:?}"
    );

    let detail = fixture.stdout(&["2"]);
    assert!(
        detail.starts_with("POST https://api.example.test:443/v1/messages"),
        "{detail}"
    );
    assert!(
        detail.contains("authorization: (credential api-token, held by the proxy)")
            && detail.contains("content-type: application/json")
            && detail.contains("log flow_id 1"),
        "{detail}"
    );
    assert!(!detail.contains('\u{1b}'), "{detail:?}");

    let listed: Value = serde_json::from_str(&fixture.stdout(&["--json"])).unwrap();
    assert_eq!(listed[1]["consumer"], "agent-two");
    assert_eq!(listed[1]["response"]["outcome"], "complete");
    assert_eq!(listed[0]["denied"], "sentinel cannot leave its destination");
    let one: Value = serde_json::from_str(&fixture.stdout(&["2", "--json"])).unwrap();
    assert_eq!(one["request_headers"][0][0], "authorization");

    // Not a terminal here: the body's bytes as they were sent.
    let body = fixture.flows(&["2", "response"]);
    assert!(body.status.success(), "{body:?}");
    assert_eq!(body.stdout, BODY);
}

#[test]
fn flows_says_what_is_missing() {
    let fixture = Fixture::new();
    let gone = fixture.flows(&["99"]);
    assert!(!gone.status.success());
    assert!(
        String::from_utf8_lossy(&gone.stderr).contains("does not hold flow 99"),
        "{gone:?}"
    );
    let usage = fixture.flows(&["2", "sideways"]);
    assert_eq!(usage.status.code(), Some(2), "{usage:?}");

    // A project with no proxy serving its flows names the setting to add.
    let plain = fixture.dir.path().join("plain");
    fs::create_dir(&plain).unwrap();
    fs::write(
        plain.join("pontoon.yml"),
        "services:\n  a:\n    layers: [base]\n",
    )
    .unwrap();
    let output = fixture
        .command(&plain)
        .args(["-p", "plain", "flows"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("PROXY_FLOWS_LISTEN"),
        "{output:?}"
    );

    // One that serves them without publishing the port names the port.
    let unpublished = fixture.dir.path().join("unpublished");
    fs::create_dir(&unpublished).unwrap();
    fs::write(
        unpublished.join("pontoon.yml"),
        "services:\n  proxy:\n    layers: [base]\n    environment: {PROXY_FLOWS_LISTEN: \"127.0.0.1:3130\"}\n",
    )
    .unwrap();
    let output = fixture
        .command(&unpublished)
        .args(["-p", "unpublished", "flows"])
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("ports: [\"3130\"]"),
        "{output:?}"
    );
}

#[test]
fn the_mcp_tools_read_the_same_flows() {
    let fixture = Fixture::new();
    let call = |id: i64, tool: &str, arguments: Value| {
        json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
               "params": {"name": tool, "arguments": arguments}})
    };
    let mut child = fixture
        .command(fixture.dir.path())
        .args(["-p", "demo", "mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    for message in [
        call(1, "proxy_flows", json!({})),
        call(
            2,
            "proxy_flows",
            json!({"consumer": "agent-one", "limit": 5}),
        ),
        call(
            3,
            "proxy_flow",
            json!({"id": 2, "body": "response", "max_bytes": 6}),
        ),
        call(4, "proxy_flow", json!({"id": 99})),
    ] {
        writeln!(stdin, "{message}").unwrap();
    }
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let replies: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let text = |id: i64, is_error: bool| {
        let reply = replies.iter().find(|reply| reply["id"] == id).unwrap();
        assert_eq!(reply["result"]["isError"], is_error, "{reply}");
        reply["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let all: Value = serde_json::from_str(&text(1, false)).unwrap();
    assert_eq!(all.as_array().unwrap().len(), 2);
    assert!(all[1].get("request_headers").is_none(), "{all}");
    let one: Value = serde_json::from_str(&text(2, false)).unwrap();
    assert_eq!(one.as_array().unwrap().len(), 1);
    assert_eq!(one[0]["consumer"], "agent-one");
    let flow = text(3, false);
    assert!(
        flow.contains("(credential api-token, held by the proxy)"),
        "{flow}"
    );
    assert!(
        flow.contains("response body, the first 6 of 16 bytes held") && flow.ends_with("{\"ok\":"),
        "{flow}"
    );
    assert!(!flow.contains('\u{1b}'), "{flow:?}");
    assert!(text(4, true).contains("does not hold flow 99"));
}
