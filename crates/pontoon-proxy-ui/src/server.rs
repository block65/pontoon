//! The server's side of the flow protocol: a connection that follows the
//! proxy's changes for every open page, and a short one for each question.

use std::io::Read as _;
use std::net::SocketAddr;
use std::sync::OnceLock;
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow};
use leptos::prelude::ServerFnError;
use pontoon_proxy_proto::{self as proto, Client, Flow, Header, Outcome, event};
use tokio::sync::broadcast;

use crate::model::{BodyInfo, BodyKind, BodyView, Change, FlowView, Snapshot};

/// Changes an open page may fall behind by before it is told to load afresh.
const BACKLOG: usize = 4096;
/// How long before the proxy is tried again.
const RETRY: Duration = Duration::from_secs(1);
/// Most of a body's start shown as a hex dump.
const HEX_SHOWN: usize = 64 * 1024;
/// Most of a decoded body kept: a small body can decode to a very large one.
const DECODED_MAX: u64 = 16 * 1024 * 1024;

struct State {
    proxy: SocketAddr,
    /// Each change as the JSON the page reads.
    changes: broadcast::Sender<String>,
}

static STATE: OnceLock<State> = OnceLock::new();

fn state() -> Result<&'static State> {
    STATE
        .get()
        .ok_or_else(|| anyhow!("the server is not started"))
}

/// Follow the proxy at `proxy` from now on, for every page.
pub fn start(proxy: SocketAddr) {
    let (changes, _) = broadcast::channel(BACKLOG);
    let state = STATE.get_or_init(|| State { proxy, changes });
    std::thread::spawn(move || {
        loop {
            if let Err(error) = follow(state) {
                tracing::warn!(error = %format!("{error:#}"), proxy = %state.proxy, "not following the proxy");
            }
            std::thread::sleep(RETRY);
        }
    });
}

/// Every change from now on, as JSON.
///
/// # Errors
/// The server is not started.
pub fn changes() -> Result<broadcast::Receiver<String>> {
    Ok(state()?.changes.subscribe())
}

/// The JSON that tells a page to load the flows again.
#[must_use]
pub fn reset() -> String {
    serde_json::to_string(&Change::Reset).unwrap_or_default()
}

fn tell(state: &State, change: &Change) {
    if let Ok(json) = serde_json::to_string(change) {
        // No page is open: nobody to tell.
        let _ = state.changes.send(json);
    }
}

/// Tell the pages every change until the connection ends or this side lags.
fn follow(state: &State) -> Result<()> {
    let mut client = Client::connect(state.proxy)?;
    client.subscribe()?;
    // Whatever was missed while not connected, the pages load now.
    tell(state, &Change::Reset);
    loop {
        if let Some(kind) = client.event()?.kind {
            tell(state, &change(kind)?);
        }
    }
}

/// What the pages are told of `kind`.
///
/// # Errors
/// This side lagged, or the proxy names a body this side does not know.
fn change(kind: event::Kind) -> Result<Change> {
    Ok(match kind {
        event::Kind::Flow(flow) => Change::Flow {
            flow: Box::new(FlowView::from(&*flow)),
        },
        event::Kind::Progress(progress) => Change::Progress {
            id: progress.id,
            body_kind: proto::BodyKind::try_from(progress.body_kind)
                .context("the proxy reports progress of an unknown body")?
                .into(),
            size: progress.size,
            held: progress.held,
        },
        event::Kind::Trimmed(trimmed) => Change::Trimmed {
            first: trimmed.first,
        },
        event::Kind::Lagged(_) => return Err(anyhow!("fell behind the proxy's changes")),
    })
}

impl From<proto::BodyKind> for BodyKind {
    fn from(body_kind: proto::BodyKind) -> Self {
        match body_kind {
            proto::BodyKind::Request => Self::Request,
            proto::BodyKind::Response => Self::Response,
        }
    }
}

impl From<BodyKind> for proto::BodyKind {
    fn from(body_kind: BodyKind) -> Self {
        match body_kind {
            BodyKind::Request => Self::Request,
            BodyKind::Response => Self::Response,
        }
    }
}

fn headers(headers: &[Header]) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|header| (header.name.clone(), header.value.clone()))
        .collect()
}

fn body_info(flow: &Flow, body_kind: proto::BodyKind) -> BodyInfo {
    let body = flow.body(body_kind);
    BodyInfo {
        size: body.size,
        held: body.held,
        outcome: Outcome::try_from(body.outcome)
            .ok()
            .and_then(Outcome::name)
            .map(str::to_owned),
    }
}

impl From<&Flow> for FlowView {
    fn from(flow: &Flow) -> Self {
        Self {
            id: flow.id,
            revision: flow.revision,
            started_ms: flow.started_ms,
            ended_ms: flow.ended_ms,
            log_flow_id: flow.log_flow_id,
            attachment: flow.attachment.clone(),
            consumer: flow.consumer.clone(),
            method: flow.method.clone(),
            scheme: flow.scheme.clone(),
            host: flow.host.clone(),
            port: flow.port,
            path: flow.path.clone(),
            request_headers: headers(&flow.request_headers),
            status: flow.status,
            response_headers: headers(&flow.response_headers),
            elapsed_ms: flow.elapsed_ms,
            error: flow.error.clone(),
            denied: flow.denied.clone(),
            request: body_info(flow, proto::BodyKind::Request),
            response: body_info(flow, proto::BodyKind::Response),
        }
    }
}

fn client() -> Result<Client> {
    let proxy = state()?.proxy;
    Client::connect(proxy).with_context(|| format!("the proxy's flows at {proxy}"))
}

/// Every flow the proxy holds.
///
/// # Errors
/// The proxy does not answer.
pub fn snapshot() -> Result<Snapshot> {
    let mut client = client()?;
    let welcome = *client.welcome();
    Ok(Snapshot {
        instance: welcome.instance,
        capture_bodies: welcome.capture_bodies,
        flows: client.flows()?.iter().map(FlowView::from).collect(),
    })
}

/// What the proxy holds of flow `id`'s `body_kind` body, as sent.
///
/// # Errors
/// The proxy does not answer, or no longer holds the flow.
pub fn body(id: u64, body_kind: BodyKind) -> Result<Vec<u8>> {
    Ok(client()?.body(id, body_kind.into())?)
}

/// `bytes` with the `coding` of a Content-Encoding header undone, as far as
/// they go, and what was done; the bytes as they are when it cannot be.
fn decoded(bytes: Vec<u8>, coding: &str) -> (Vec<u8>, Option<String>) {
    let mut out = Vec::new();
    let read = match coding {
        "" | "identity" => return (bytes, None),
        "gzip" | "x-gzip" => flate2::read::MultiGzDecoder::new(bytes.as_slice())
            .take(DECODED_MAX)
            .read_to_end(&mut out),
        "deflate" => flate2::read::ZlibDecoder::new(bytes.as_slice())
            .take(DECODED_MAX)
            .read_to_end(&mut out),
        "br" => brotli::Decompressor::new(bytes.as_slice(), 4096)
            .take(DECODED_MAX)
            .read_to_end(&mut out),
        other => {
            let note = format!("Content-Encoding {other} is shown as sent.");
            return (bytes, Some(note));
        }
    };
    match (read, out.is_empty()) {
        (Ok(_), _) => (out, Some(format!("Decoded from {coding}."))),
        // A body still arriving, or held only in part, decodes up to where it stops.
        (Err(_), false) => (
            out,
            Some(format!("Decoded from {coding} as far as it goes.")),
        ),
        (Err(_), true) => (
            bytes,
            Some(format!("Could not decode {coding}; shown as sent.")),
        ),
    }
}

/// `bytes` as text, when they are; a body cut short may end inside a character.
fn text(bytes: &[u8], partial: bool) -> Option<String> {
    match std::str::from_utf8(bytes) {
        Ok(text) => Some(text.to_owned()),
        Err(error) if partial && bytes.len() - error.valid_up_to() < 4 => {
            Some(String::from_utf8_lossy(bytes).into_owned())
        }
        Err(_) => None,
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut dump = String::new();
    for (row, chunk) in bytes[..bytes.len().min(HEX_SHOWN)].chunks(16).enumerate() {
        let digits: Vec<String> = chunk.iter().map(|byte| format!("{byte:02x}")).collect();
        let shown: String = chunk
            .iter()
            .map(|&byte| {
                if byte.is_ascii_graphic() || byte == b' ' {
                    char::from(byte)
                } else {
                    '.'
                }
            })
            .collect();
        let _ = writeln!(dump, "{:08x}  {:<47}  {shown}", row * 16, digits.join(" "));
    }
    if bytes.len() > HEX_SHOWN {
        let _ = writeln!(
            dump,
            "… {} more bytes; download to see them all",
            bytes.len() - HEX_SHOWN
        );
    }
    dump
}

/// What the proxy holds of flow `id`'s `body_kind` body, ready to show.
///
/// # Errors
/// The proxy does not answer, or no longer holds the flow.
pub fn body_view(id: u64, body_kind: BodyKind) -> Result<BodyView> {
    let mut client = client()?;
    let flow = client
        .flow(id)?
        .ok_or_else(|| anyhow!("the proxy no longer holds flow {id}"))?;
    let body_kind = proto::BodyKind::from(body_kind);
    let bytes = client.body(id, body_kind)?;
    let info = flow.body(body_kind);
    let partial = info.held < info.size || info.outcome != Outcome::Complete as i32;
    let coding = flow
        .headers(body_kind)
        .iter()
        .find(|header| header.name.eq_ignore_ascii_case("content-encoding"))
        .map_or_default(|header| header.value.trim().to_ascii_lowercase());
    let (bytes, note) = decoded(bytes, &coding);
    let text = text(&bytes, partial);
    let pretty = text
        .as_deref()
        .and_then(|text| serde_json::from_str::<serde_json::Value>(text).ok())
        .and_then(|value| serde_json::to_string_pretty(&value).ok());
    Ok(BodyView {
        note,
        text,
        pretty,
        hex: hex(&bytes),
    })
}

/// Run `ask`, which talks to the proxy over a blocking socket, off the async threads.
///
/// # Errors
/// What `ask` fails with.
pub async fn blocking<T: Send + 'static>(
    ask: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T, ServerFnError> {
    tokio::task::spawn_blocking(ask)
        .await
        .map_err(|error| ServerFnError::new(error.to_string()))?
        .map_err(|error| ServerFnError::new(format!("{error:#}")))
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use pontoon_proxy_proto::Progress;

    use super::*;

    #[test]
    fn progress_of_an_unknown_body_is_an_error_and_not_a_request() {
        let progress = |body_kind| {
            change(event::Kind::Progress(Progress {
                id: 1,
                body_kind,
                size: 2,
                held: 2,
            }))
        };
        assert!(matches!(
            progress(1),
            Ok(Change::Progress {
                body_kind: BodyKind::Response,
                ..
            })
        ));
        assert!(progress(2).is_err());
    }

    #[test]
    fn a_gzip_body_is_decoded_whole_and_as_far_as_it_goes() {
        let plain = br#"{"ok":true,"items":[1,2,3]}"#.repeat(200);
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&plain).expect("in memory");
        let packed = encoder.finish().expect("in memory");
        let (whole, note) = decoded(packed.clone(), "gzip");
        assert_eq!(whole, plain);
        assert_eq!(note.as_deref(), Some("Decoded from gzip."));
        let (part, note) = decoded(packed[..packed.len() / 2].to_vec(), "gzip");
        assert!(!part.is_empty() && plain.starts_with(&part));
        assert_eq!(
            note.as_deref(),
            Some("Decoded from gzip as far as it goes.")
        );
        let (as_sent, note) = decoded(b"not gzip".to_vec(), "gzip");
        assert_eq!(as_sent, b"not gzip");
        assert!(note.is_some_and(|note| note.starts_with("Could not decode")));
        let (as_sent, note) = decoded(vec![1, 2, 3], "zstd");
        assert_eq!(as_sent, [1, 2, 3]);
        assert!(note.is_some_and(|note| note.contains("zstd")));
    }

    #[test]
    fn text_is_told_from_bytes_and_a_cut_character_is_allowed_at_the_end() {
        assert_eq!(text(b"plain", false).as_deref(), Some("plain"));
        assert_eq!(text(&[0, 255, 13, 10], false), None);
        let cut = &"caf\u{e9}".as_bytes()[..4];
        assert_eq!(text(cut, false), None);
        assert!(text(cut, true).is_some_and(|text| text.starts_with("caf")));
        assert!(hex(&[0x41, 0x00]).starts_with("00000000  41 00"));
    }
}
