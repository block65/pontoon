//! `pontoon flows`: the requests passing through a project's proxy, read from
//! the proxy's flow protocol (the `pontoon-proxy-proto` crate).
//!
//! The proxy serves the protocol on its VM's loopback when its service sets
//! `PROXY_FLOWS_LISTEN`, and the service's `ports` publish that port on the
//! host: that published address is where this command, and `pontoon mcp`,
//! connect. Everything a flow holds was chosen by a consumer or an upstream,
//! so it reaches a terminal only through [`printable`].

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io::{IsTerminal as _, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use anyhow::{Context as _, Result, anyhow, bail};
use pontoon_proxy_proto::{Client, Direction, Flow, Header, Outcome, event};
use serde_json::{Value, json};

use crate::commands::UsageError;
use crate::project::Project;
use crate::term::{printable, printable_bytes, time_of_day};
use crate::yaml::Node;

/// The proxy service's setting that serves the flow protocol.
pub const LISTEN: &str = "PROXY_FLOWS_LISTEN";

/// What `pontoon flows` was asked for.
#[derive(Debug, Default, PartialEq, Eq)]
struct Options {
    follow: bool,
    json: bool,
    flow: Option<u64>,
    body: Option<Direction>,
}

fn parse(args: Vec<OsString>) -> Result<Options, UsageError> {
    use lexopt::prelude::*;
    let mut parser = lexopt::Parser::from_args(args);
    let mut options = Options::default();
    while let Some(arg) = parser.next()? {
        match arg {
            Long("follow") => options.follow = true,
            Long("json") => options.json = true,
            Value(value) if options.flow.is_none() => {
                let value = value.string()?;
                let id = value
                    .parse()
                    .map_err(|_| UsageError(format!("flows: {value:?} is not a flow's number")))?;
                options.flow = Some(id);
            }
            Value(value) if options.body.is_none() => {
                let value = value.string()?;
                let direction = Direction::from_name(&value).ok_or_else(|| {
                    UsageError(format!("flows: {value:?} is neither request nor response"))
                })?;
                options.body = Some(direction);
            }
            other => return Err(other.unexpected().into()),
        }
    }
    if options.follow && options.flow.is_some() {
        return Err(UsageError("flows: --follow takes no flow".to_owned()));
    }
    Ok(options)
}

/// Where the host reaches the flow protocol of `project`'s proxy.
///
/// # Errors
/// No service serves it, or the one that does publishes no port for it.
pub fn address(project: &Project) -> Result<SocketAddr> {
    for (name, svc) in project.compose.services() {
        let Some(listen) = svc
            .get("environment")
            .and_then(Node::as_map)
            .and_then(|env| env.get(LISTEN))
            .map(Node::to_text)
            .filter(|listen| !listen.is_empty())
        else {
            continue;
        };
        let guest: SocketAddr = listen
            .parse()
            .with_context(|| format!("services.{name}: {LISTEN} must be an IP:port"))?;
        let Some(port) = crate::publish::ports(svc)
            .into_iter()
            .find(|port| port.target == guest.port())
        else {
            bail!(
                "services.{name} serves its flows on port {} but does not publish it; \
                 add `ports: [\"{}\"]` to it",
                guest.port(),
                guest.port()
            );
        };
        let host = port.host();
        // Published on every address: reached on loopback.
        let ip = match host.ip() {
            IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
            ip => ip,
        };
        return Ok(SocketAddr::new(ip, host.port()));
    }
    bail!(
        "no service of this project serves its flows; set {LISTEN} (a port on 127.0.0.1) \
         on the proxy's service and publish that port with `ports`"
    )
}

/// A client of `project`'s proxy.
///
/// # Errors
/// The project serves no flows, or its proxy does not answer.
pub fn connect(project: &Project) -> Result<Client> {
    let address = address(project)?;
    Client::connect(address)
        .with_context(|| format!("the proxy's flows at {address} (is the proxy running?)"))
}

fn headers_json(headers: &[Header]) -> Value {
    headers
        .iter()
        .map(|header| json!([header.name, header.value]))
        .collect()
}

fn body_json(flow: &Flow, direction: Direction) -> Value {
    let body = flow.body(direction);
    let outcome = Outcome::try_from(body.outcome).ok().and_then(Outcome::name);
    json!({"size": body.size, "held": body.held, "outcome": outcome})
}

/// `flow` as JSON: all of it but its bodies.
#[must_use]
pub fn flow_json(flow: &Flow) -> Value {
    json!({
        "id": flow.id,
        "started_ms": flow.started_ms,
        "ended_ms": flow.ended_ms,
        "log_flow_id": flow.log_flow_id,
        "attachment": flow.attachment,
        "consumer": flow.consumer,
        "method": flow.method,
        "url": url(flow),
        "status": flow.status,
        "denied": flow.denied,
        "error": flow.error,
        "elapsed_ms": flow.elapsed_ms,
        "request_headers": headers_json(&flow.request_headers),
        "response_headers": headers_json(&flow.response_headers),
        "request": body_json(flow, Direction::Request),
        "response": body_json(flow, Direction::Response),
    })
}

/// Where `flow` went, as far as it is known.
#[must_use]
pub fn url(flow: &Flow) -> String {
    let host = flow.host.as_deref().unwrap_or("");
    let port = flow.port.map_or_default(|port| format!(":{port}"));
    let path = flow.path.as_deref().unwrap_or("");
    match &flow.scheme {
        Some(scheme) => format!("{scheme}://{host}{port}{path}"),
        None => format!("{host}{port}{path}"),
    }
}

/// What became of `flow`, in a word.
fn outcome(flow: &Flow) -> String {
    match (&flow.denied, &flow.error, flow.status) {
        (Some(_), _, Some(status)) => format!("{status}!"),
        (Some(_), _, None) => "denied".to_owned(),
        (None, Some(_), _) => "failed".to_owned(),
        (None, None, Some(status)) => status.to_string(),
        (None, None, None) => "…".to_owned(),
    }
}

fn size(bytes: u64) -> String {
    // REASON: a size shown to one decimal place.
    #[allow(clippy::cast_precision_loss)]
    let bytes_f = bytes as f64;
    match bytes {
        0..1024 => format!("{bytes}B"),
        1024..1_048_576 => format!("{:.1}k", bytes_f / 1024.0),
        _ => format!("{:.1}M", bytes_f / 1_048_576.0),
    }
}

fn duration(flow: &Flow) -> String {
    match flow.total_ms() {
        None => String::new(),
        Some(ms @ 0..1000) => format!("{ms}ms"),
        // REASON: a duration shown to two decimal places.
        #[allow(clippy::cast_precision_loss)]
        Some(ms) => format!("{:.2}s", ms as f64 / 1000.0),
    }
}

fn started(flow: &Flow) -> String {
    // The platform's time type, whatever its width.
    time_of_day((flow.started_ms / 1000).try_into().unwrap_or(0))
}

const HEADING: &str =
    "    ID  TIME      CONSUMER          METHOD   STATUS     SENT  RECEIVED     TOOK  URL";

/// `flow` as one line of the list.
fn line(flow: &Flow) -> String {
    let mut target = url(flow);
    if let Some(reason) = flow.denied.as_deref().or(flow.error.as_deref()) {
        target = format!("{target} ({reason})");
    }
    printable(&format!(
        "{:>6}  {}  {:<16}  {:<7}  {:<6}  {:>7}  {:>8}  {:>7}  {}",
        flow.id,
        started(flow),
        flow.consumer.as_deref().unwrap_or("(unregistered)"),
        flow.method,
        outcome(flow),
        size(flow.request.size),
        size(flow.response.size),
        duration(flow),
        target,
    ))
}

/// `flow` in full, without its bodies.
fn detail(flow: &Flow, out: &mut impl Write) -> Result<()> {
    writeln!(out, "{} {}", printable(&flow.method), printable(&url(flow)))?;
    let mut fact = |name: &str, value: Option<String>| -> Result<()> {
        if let Some(value) = value {
            writeln!(out, "  {name:<11} {}", printable(&value))?;
        }
        Ok(())
    };
    fact("status", flow.status.map(|status| status.to_string()))?;
    fact("denied", flow.denied.clone())?;
    fact("error", flow.error.clone())?;
    fact("consumer", flow.consumer.clone())?;
    fact("attachment", flow.attachment.clone())?;
    fact("log flow_id", flow.log_flow_id.map(|id| id.to_string()))?;
    fact("started", Some(started(flow)))?;
    fact("first byte", flow.elapsed_ms.map(|ms| format!("{ms}ms")))?;
    fact("took", Some(duration(flow)).filter(|took| !took.is_empty()))?;
    for direction in [Direction::Request, Direction::Response] {
        let body = flow.body(direction);
        let ended = Outcome::try_from(body.outcome)
            .ok()
            .and_then(Outcome::name)
            .unwrap_or("open");
        writeln!(
            out,
            "\n{} ({} body, {} held, {ended})",
            direction.name(),
            size(body.size),
            size(body.held)
        )?;
        for header in flow.headers(direction) {
            writeln!(
                out,
                "  {}: {}",
                printable(&header.name),
                printable(&header.value)
            )?;
        }
    }
    Ok(())
}

/// Print the flows held, then each one as it ends, until interrupted.
fn follow<S: Read + Write>(client: &mut Client<S>, json: bool, out: &mut impl Write) -> Result<()> {
    // The flows printed, of those the proxy still holds. A flow is told again
    // each time it changes after it ended, as when its request body outlasts
    // its response, and is printed the first time only.
    let mut shown = BTreeSet::new();
    if !json {
        writeln!(out, "{HEADING}")?;
    }
    let mut show = |flow: &Flow, shown: &mut BTreeSet<u64>| -> Result<()> {
        if flow.ended_ms.is_none() || !shown.insert(flow.id) {
            return Ok(());
        }
        if json {
            writeln!(out, "{}", flow_json(flow))?;
        } else {
            writeln!(out, "{}", line(flow))?;
        }
        out.flush()?;
        Ok(())
    };
    loop {
        // Subscribed first, so no flow ends unseen between the list and the events.
        client.subscribe()?;
        let flows = client.flows()?;
        // Nothing more is told of a flow the proxy let go.
        if let Some(first) = flows.first() {
            shown = shown.split_off(&first.id);
        }
        for flow in &flows {
            show(flow, &mut shown)?;
        }
        loop {
            match client.event()?.kind {
                Some(event::Kind::Flow(flow)) => show(&flow, &mut shown)?,
                Some(event::Kind::Trimmed(trimmed)) => shown = shown.split_off(&trimmed.first),
                // Events were missed, as when many flows end while a long
                // list is read: the flows are listed again.
                Some(event::Kind::Lagged(_)) => break,
                _ => {}
            }
        }
    }
}

/// `pontoon flows [--follow] [--json] [FLOW [request|response]]`.
///
/// # Errors
/// A malformed command line ([`UsageError`]), a project that serves no flows,
/// a proxy that does not answer, or a flow it no longer holds.
pub fn flows(project: &Project, args: Vec<OsString>, out: &mut impl Write) -> Result<()> {
    let options = parse(args)?;
    let mut client = connect(project)?;
    if options.follow {
        return follow(&mut client, options.json, out);
    }
    let Some(id) = options.flow else {
        let flows = client.flows()?;
        if options.json {
            let flows: Vec<Value> = flows.iter().map(flow_json).collect();
            writeln!(out, "{}", serde_json::to_string_pretty(&flows)?)?;
        } else {
            writeln!(out, "{HEADING}")?;
            for flow in &flows {
                writeln!(out, "{}", line(flow))?;
            }
        }
        return Ok(());
    };
    let flow = client
        .flow(id)?
        .ok_or_else(|| anyhow!("the proxy does not hold flow {id}"))?;
    let Some(direction) = options.body else {
        if options.json {
            writeln!(out, "{}", serde_json::to_string_pretty(&flow_json(&flow))?)?;
        } else {
            detail(&flow, out)?;
        }
        return Ok(());
    };
    let body = client.body(id, direction)?;
    let held = flow.body(direction);
    if body.is_empty() && held.size > 0 {
        bail!(
            "the proxy holds none of flow {id}'s {} body; it captures bodies with \
             PROXY_CAPTURE_BODIES set, as -1",
            direction.name()
        );
    }
    // Bytes as they were sent, unless a terminal would act on them.
    if std::io::stdout().is_terminal() {
        out.write_all(printable_bytes(&body).as_bytes())?;
    } else {
        out.write_all(&body)?;
    }
    out.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use pontoon_proxy_proto::response::Answer;
    use pontoon_proxy_proto::{FlowBatch, Lagged, ServerMessage, Subscribed, Trimmed, Welcome};

    use super::*;

    fn parsed(words: &[&str]) -> Result<Options, UsageError> {
        parse(words.iter().map(OsString::from).collect())
    }

    #[test]
    fn a_flow_and_its_body_are_named_in_order() {
        let options = parsed(&["12", "response"]).unwrap();
        assert_eq!(options.flow, Some(12));
        assert_eq!(options.body, Some(Direction::Response));
        assert!(parsed(&["--json", "--follow"]).unwrap().follow);
        assert!(parsed(&["response"]).is_err());
        assert!(parsed(&["12", "both"]).is_err());
        assert!(parsed(&["12", "request", "more"]).is_err());
        assert!(parsed(&["--follow", "12"]).is_err());
    }

    /// A proxy that has said all of `frames` and then closes; requests to it go nowhere.
    struct Scripted {
        frames: std::io::Cursor<Vec<u8>>,
    }

    impl Scripted {
        fn new(messages: &[ServerMessage]) -> Result<Self> {
            let mut frames = Vec::new();
            for message in messages {
                pontoon_proxy_proto::write_frame(&mut frames, message)?;
            }
            Ok(Self {
                frames: std::io::Cursor::new(frames),
            })
        }
    }

    impl Read for Scripted {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            self.frames.read(buffer)
        }
    }

    impl Write for Scripted {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            Ok(buffer.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// A flow that ended, with `path` to tell it by.
    fn ended(id: u64, revision: u64, path: &str) -> Flow {
        Flow {
            id,
            revision,
            ended_ms: Some(1),
            method: "GET".to_owned(),
            path: Some(path.to_owned()),
            ..Flow::default()
        }
    }

    fn flows_answer(request_id: u64, flows: Vec<Flow>) -> ServerMessage {
        ServerMessage::response(request_id, Answer::Flows(FlowBatch { flows, last: true }))
    }

    fn flow_event(flow: Flow) -> ServerMessage {
        ServerMessage::event(event::Kind::Flow(Box::new(flow)))
    }

    /// What `--follow` prints of a proxy that says `messages` after its welcome.
    fn followed(messages: Vec<ServerMessage>) -> Result<String> {
        let mut script = vec![ServerMessage::response(
            1,
            Answer::Welcome(Welcome::default()),
        )];
        script.extend(messages);
        let mut client = Client::greet(Scripted::new(&script)?)?;
        let mut out = Vec::new();
        let ending = follow(&mut client, false, &mut out);
        let closed = ending
            .as_ref()
            .err()
            .and_then(|error| error.downcast_ref::<pontoon_proxy_proto::Error>());
        anyhow::ensure!(
            matches!(closed, Some(pontoon_proxy_proto::Error::Closed)),
            "followed until {ending:?}"
        );
        Ok(String::from_utf8(out)?)
    }

    #[test]
    fn a_followed_flow_is_printed_once_however_often_it_changes_after_it_ends() -> Result<()> {
        let printed = followed(vec![
            ServerMessage::response(2, Answer::Subscribed(Subscribed {})),
            flows_answer(3, vec![ended(1, 1, "/listed")]),
            // Its response ended before its request body did: two changes.
            flow_event(ended(2, 2, "/early-response")),
            flow_event(ended(2, 3, "/early-response")),
            ServerMessage::event(event::Kind::Trimmed(Trimmed { first: 2 })),
            flow_event(ended(2, 4, "/early-response")),
            flow_event(ended(3, 5, "/after")),
        ])?;
        let paths: Vec<&str> = printed
            .lines()
            .skip(1)
            .filter_map(|line| line.split_whitespace().last())
            .collect();
        assert_eq!(paths, ["/listed", "/early-response", "/after"], "{printed}");
        Ok(())
    }

    #[test]
    fn a_follower_that_fell_behind_lists_again_and_carries_on() -> Result<()> {
        let printed = followed(vec![
            ServerMessage::response(2, Answer::Subscribed(Subscribed {})),
            flows_answer(3, vec![ended(1, 1, "/listed")]),
            ServerMessage::event(event::Kind::Lagged(Lagged {})),
            ServerMessage::response(4, Answer::Subscribed(Subscribed {})),
            flows_answer(5, vec![ended(1, 1, "/listed"), ended(2, 2, "/missed")]),
            flow_event(ended(3, 3, "/after")),
        ])?;
        let paths: Vec<&str> = printed
            .lines()
            .skip(1)
            .filter_map(|line| line.split_whitespace().last())
            .collect();
        assert_eq!(paths, ["/listed", "/missed", "/after"], "{printed}");
        Ok(())
    }

    #[test]
    fn a_line_escapes_what_a_consumer_chose() {
        let flow = Flow {
            id: 3,
            method: "GET".to_owned(),
            scheme: Some("https".to_owned()),
            host: Some("example.test".to_owned()),
            port: Some(443),
            path: Some("/\u{1b}[2Jcleared".to_owned()),
            status: Some(200),
            ..Flow::default()
        };
        let line = line(&flow);
        assert!(!line.contains('\u{1b}'), "{line:?}");
        assert!(line.contains("https://example.test:443/"), "{line}");
    }
}
