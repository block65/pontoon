//! The flows the proxy can tell its clients about: the most recent requests
//! with their headers, and their bodies when capture is on, held in memory
//! within a fixed budget and announced to every subscriber as they change.
//! Nothing here is written to the log, and a credential the proxy put into a
//! request is never held: its header is recorded as a note naming the binding.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use hyper::HeaderMap;
use hyper::body::Bytes;
use hyper::header::HeaderName;
use pontoon_proxy_proto::{
    Body, Direction, Flow, Header, Outcome, Progress, ServerMessage, Trimmed, VERSION, Welcome,
    encode, event,
};
use prost::Message as _;
use tokio::sync::mpsc;
use tracing::warn;

use crate::Ident;

/// Most of one body held; what follows is counted, not kept.
pub const BODY_MAX: usize = 2 * 1024 * 1024;
/// The smallest budget: room for a few flows with both bodies at [`BODY_MAX`].
pub const BUDGET_MIN: usize = 4 * BODY_MAX;
/// Most flows held, whatever they cost.
const FLOWS_MAX: usize = 5000;
/// Most of one method, host, path, error or header value held. With
/// [`HEADERS_MAX`] it keeps a flow well inside one frame of the protocol.
const TEXT_MAX: usize = 16 * 1024;
/// Most of one message's headers held, names and values together.
const HEADERS_MAX: usize = 64 * 1024;

/// `text` as it is held: whole, or its first [`TEXT_MAX`] bytes and a note of
/// the `sent` bytes it stands for.
fn bounded(text: &str, sent: usize) -> String {
    if text.len() <= TEXT_MAX {
        return text.to_owned();
    }
    let kept = &text[..text.floor_char_boundary(TEXT_MAX)];
    format!("{kept}… ({sent} bytes, the rest not held)")
}
/// Events a subscriber may fall behind by before its subscription ends.
const SUBSCRIBER_BACKLOG: usize = 1024;
/// Bytes of events a subscriber may fall behind by before its subscription ends.
const SUBSCRIBER_BACKLOG_BYTES: usize = 4 * 1024 * 1024;

/// `map` as clients see it. Each header in `held` carries a credential the
/// proxy put there: it is shown as a note naming its binding, never its value.
/// A value longer than [`TEXT_MAX`] is cut, and the headers past
/// [`HEADERS_MAX`] are left out, each with a note saying so.
#[must_use]
pub fn headers(map: &HeaderMap, held: &[(HeaderName, String)]) -> Vec<Header> {
    let mut shown = Vec::new();
    let mut bytes = 0;
    for (name, value) in map {
        let value = held.iter().find(|(header, _)| header == name).map_or_else(
            || bounded(&String::from_utf8_lossy(value.as_bytes()), value.len()),
            |(_, binding)| format!("(credential {binding}, held by the proxy)"),
        );
        bytes += name.as_str().len() + value.len();
        if bytes > HEADERS_MAX {
            shown.push(Header {
                name: "(not held)".to_owned(),
                value: format!("{} more headers", map.len() - shown.len()),
            });
            break;
        }
        shown.push(Header {
            name: name.as_str().to_owned(),
            value,
        });
    }
    shown
}

/// A request as it enters the store: forwarded, or refused with `denied`.
pub struct Record<'a> {
    pub ident: &'a Ident,
    /// The flow's number in the log; a refused request has none.
    pub flow_id: Option<u64>,
    pub method: &'a str,
    pub scheme: Option<&'static str>,
    pub host: Option<&'a str>,
    pub port: Option<u16>,
    /// The path and query.
    pub path: Option<&'a str>,
    pub headers: Vec<Header>,
    /// The status and reason of a refusal.
    pub denied: Option<(u16, &'static str)>,
}

/// A flow as clients see it, and what is held of its bodies.
struct Held {
    flow: Flow,
    request: Vec<u8>,
    response: Vec<u8>,
    /// Bytes held, counted against the budget: [`Self::size`] when last changed.
    cost: usize,
}

impl Held {
    /// The bytes this flow holds: itself as it is sent, which counts every
    /// text in it, the room it takes here, and what is held of its bodies.
    fn size(&self) -> usize {
        size_of::<Self>() + self.flow.encoded_len() + self.request.len() + self.response.len()
    }

    fn data_mut(&mut self, direction: Direction) -> (&mut Body, &mut Vec<u8>) {
        match direction {
            Direction::Request => (&mut self.flow.request, &mut self.request),
            Direction::Response => (&mut self.flow.response, &mut self.response),
        }
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| u64::try_from(elapsed.as_millis()).ok())
        .unwrap_or(0)
}

struct Store {
    /// Oldest first; identifiers ascend.
    flows: VecDeque<Held>,
    next_id: u64,
    revision: u64,
    cost: usize,
    subscribers: Vec<Subscriber>,
}

/// One subscriber's queue of frames, as the store fills it.
struct Subscriber {
    frames: mpsc::Sender<Bytes>,
    /// Bytes of frames in the queue.
    queued: Arc<AtomicUsize>,
}

impl Subscriber {
    /// Queue `frame`; `false` when the subscriber has gone or fallen too far behind.
    fn send(&self, frame: &Bytes) -> bool {
        if self.queued.load(Ordering::Relaxed) + frame.len() > SUBSCRIBER_BACKLOG_BYTES {
            return false;
        }
        // Counted before it is queued, where the subscriber may take it at once.
        self.queued.fetch_add(frame.len(), Ordering::Relaxed);
        self.frames.try_send(frame.clone()).is_ok()
    }
}

/// Every event from when it was asked for, each a frame ready to send.
pub struct Subscription {
    frames: mpsc::Receiver<Bytes>,
    queued: Arc<AtomicUsize>,
}

impl Subscription {
    /// The next frame; `None` once the subscriber fell too far behind.
    pub async fn next(&mut self) -> Option<Bytes> {
        let frame = self.frames.recv().await?;
        self.queued.fetch_sub(frame.len(), Ordering::Relaxed);
        Some(frame)
    }
}

impl Store {
    fn find(&mut self, id: u64) -> Option<&mut Held> {
        let at = self
            .flows
            .binary_search_by_key(&id, |held| held.flow.id)
            .ok()?;
        self.flows.get_mut(at)
    }

    /// Send `kind` to every subscriber. One that has gone, or fallen
    /// [`SUBSCRIBER_BACKLOG`] events or [`SUBSCRIBER_BACKLOG_BYTES`] behind,
    /// is dropped: its queue closes, and its connection tells it that it lagged.
    fn publish(&mut self, kind: impl FnOnce() -> event::Kind) {
        if self.subscribers.is_empty() {
            return;
        }
        match encode(&ServerMessage::event(kind())) {
            Ok(frame) => {
                let frame = Bytes::from(frame);
                self.subscribers
                    .retain(|subscriber| subscriber.send(&frame));
            }
            Err(error) => warn!(%error, "a flow event does not fit a frame"),
        }
    }

    /// Change flow `id` and announce it whole; nothing when it is no longer held.
    fn update(&mut self, id: u64, change: impl FnOnce(&mut Held)) {
        self.revision += 1;
        let revision = self.revision;
        let Some(held) = self.find(id) else { return };
        let before = held.cost;
        change(held);
        held.flow.revision = revision;
        held.cost = held.size();
        let (after, flow) = (held.cost, held.flow.clone());
        self.cost = self.cost - before + after;
        self.publish(|| event::Kind::Flow(Box::new(flow)));
    }

    /// Let the oldest flows go until what is held fits `budget`.
    fn trim(&mut self, budget: usize) {
        let mut trimmed = false;
        while self.flows.len() > 1 && (self.cost > budget || self.flows.len() > FLOWS_MAX) {
            if let Some(oldest) = self.flows.pop_front() {
                self.cost -= oldest.cost;
                trimmed = true;
            }
        }
        if trimmed && let Some(first) = self.flows.front().map(|held| held.flow.id) {
            self.publish(|| event::Kind::Trimmed(Trimmed { first }));
        }
    }
}

/// The flows held for the proxy's clients.
pub struct Flows {
    store: Mutex<Store>,
    budget: usize,
    keep_bodies: bool,
    /// When this proxy started: tells a client its flows are another run's.
    instance: u64,
}

impl Flows {
    /// A store of at most `budget` bytes, holding bodies when `keep_bodies`.
    #[must_use]
    pub fn new(budget: usize, keep_bodies: bool) -> Self {
        Self {
            store: Mutex::new(Store {
                flows: VecDeque::new(),
                next_id: 1,
                revision: 0,
                cost: 0,
                subscribers: Vec::new(),
            }),
            budget,
            keep_bodies,
            instance: now_ms(),
        }
    }

    fn store(&self) -> MutexGuard<'_, Store> {
        self.store.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What the proxy says of itself to a client it greets.
    #[must_use]
    pub fn welcome(&self) -> Welcome {
        Welcome {
            version: VERSION,
            instance: self.instance,
            capture_bodies: self.keep_bodies,
            body_max: BODY_MAX as u64,
        }
    }

    /// Hold `record`; its identifier here, for what happens to it next.
    pub fn open(&self, record: Record<'_>) -> u64 {
        let now = now_ms();
        let mut store = self.store();
        store.revision += 1;
        let id = store.next_id;
        store.next_id += 1;
        let flow = Flow {
            id,
            revision: store.revision,
            started_ms: now,
            ended_ms: record.denied.map(|_| now),
            log_flow_id: record.flow_id,
            attachment: record.ident.attachment.clone(),
            consumer: record.ident.consumer.clone(),
            method: bounded(record.method, record.method.len()),
            scheme: record.scheme.map(str::to_owned),
            host: record.host.map(|host| bounded(host, host.len())),
            port: record.port.map(u32::from),
            path: record.path.map(|path| bounded(path, path.len())),
            request_headers: record.headers,
            status: record.denied.map(|(status, _)| u32::from(status)),
            response_headers: Vec::new(),
            elapsed_ms: None,
            error: None,
            denied: record.denied.map(|(_, reason)| reason.to_owned()),
            request: Body::default(),
            response: Body::default(),
        };
        let announced = flow.clone();
        let mut held = Held {
            flow,
            request: Vec::new(),
            response: Vec::new(),
            cost: 0,
        };
        held.cost = held.size();
        store.cost += held.cost;
        store.flows.push_back(held);
        store.publish(|| event::Kind::Flow(Box::new(announced)));
        store.trim(self.budget);
        id
    }

    /// The upstream answered flow `id` with `status` and `headers`.
    pub fn responded(&self, id: u64, status: u16, headers: Vec<Header>, elapsed_ms: u64) {
        let mut store = self.store();
        store.update(id, |held| {
            held.flow.status = Some(u32::from(status));
            held.flow.response_headers = headers;
            held.flow.elapsed_ms = Some(elapsed_ms);
        });
        store.trim(self.budget);
    }

    /// Flow `id` got no answer from upstream.
    pub fn failed(&self, id: u64, error: &str) {
        let mut store = self.store();
        store.update(id, |held| {
            held.flow.error = Some(bounded(error, error.len()));
            held.flow.ended_ms = Some(now_ms());
        });
        store.trim(self.budget);
    }

    /// More of one of flow `id`'s bodies passed through.
    pub fn body_chunk(&self, id: u64, direction: Direction, data: &[u8]) {
        let mut store = self.store();
        let Some(held) = store.find(id) else { return };
        let (body, kept_data) = held.data_mut(direction);
        body.size += data.len() as u64;
        let kept = if self.keep_bodies {
            data.len().min(BODY_MAX - kept_data.len())
        } else {
            0
        };
        kept_data.extend_from_slice(&data[..kept]);
        body.held = kept_data.len() as u64;
        let progress = Progress {
            id,
            direction: direction as i32,
            size: body.size,
            held: body.held,
        };
        held.cost += kept;
        store.cost += kept;
        store.publish(|| event::Kind::Progress(progress));
        store.trim(self.budget);
    }

    /// One of flow `id`'s bodies ended.
    pub fn body_end(&self, id: u64, direction: Direction, outcome: Outcome) {
        self.store().update(id, |held| {
            held.data_mut(direction).0.outcome = outcome as i32;
            if direction == Direction::Response {
                held.flow.ended_ms = Some(now_ms());
            }
        });
    }

    /// Every flow held, oldest first, without bodies.
    #[must_use]
    pub fn list(&self) -> Vec<Flow> {
        self.store()
            .flows
            .iter()
            .map(|held| held.flow.clone())
            .collect()
    }

    /// Flow `id`, when held.
    #[must_use]
    pub fn get(&self, id: u64) -> Option<Flow> {
        self.store().find(id).map(|held| held.flow.clone())
    }

    /// What is held of one of flow `id`'s bodies; `None` when the flow is not.
    #[must_use]
    pub fn body(&self, id: u64, direction: Direction) -> Option<Bytes> {
        let mut store = self.store();
        let held = store.find(id)?;
        Some(Bytes::copy_from_slice(held.data_mut(direction).1))
    }

    /// Every event from now on. The subscription ends when the subscriber
    /// falls too far behind.
    #[must_use]
    pub fn subscribe(&self) -> Subscription {
        let (sender, receiver) = mpsc::channel(SUBSCRIBER_BACKLOG);
        let queued = Arc::new(AtomicUsize::new(0));
        self.store().subscribers.push(Subscriber {
            frames: sender,
            queued: Arc::clone(&queued),
        });
        Subscription {
            frames: receiver,
            queued,
        }
    }
}

#[cfg(test)]
mod tests {
    use pontoon_proxy_proto::FRAME_MAX;

    use super::*;

    fn record(ident: &Ident) -> Record<'_> {
        Record {
            ident,
            flow_id: Some(1),
            method: "GET",
            scheme: Some("https"),
            host: Some("example.test"),
            port: Some(443),
            path: Some("/"),
            headers: Vec::new(),
            denied: None,
        }
    }

    #[test]
    fn a_body_is_held_to_its_limit_and_counted_beyond_it() {
        let flows = Flows::new(BUDGET_MIN, true);
        let ident = Ident::default();
        let id = flows.open(record(&ident));
        let chunk = vec![7_u8; BODY_MAX / 2 + 1];
        for _ in 0..3 {
            flows.body_chunk(id, Direction::Response, &chunk);
        }
        let held = flows.body(id, Direction::Response).map(|body| body.len());
        assert_eq!(held, Some(BODY_MAX));
        let body = flows.get(id).expect("the flow").response;
        assert_eq!(body.size, 3 * chunk.len() as u64);
        assert_eq!(body.held, BODY_MAX as u64);
    }

    #[test]
    fn the_oldest_flows_go_when_the_budget_is_spent() {
        let flows = Flows::new(BUDGET_MIN, true);
        let ident = Ident::default();
        // A flow with this body, and all else it holds, is a quarter of the budget.
        let chunk = vec![0_u8; BODY_MAX - 1024];
        let ids: Vec<u64> = (0..6)
            .map(|_| {
                let id = flows.open(record(&ident));
                flows.body_chunk(id, Direction::Request, &chunk);
                id
            })
            .collect();
        assert!(flows.body(ids[0], Direction::Request).is_none());
        assert!(flows.body(ids[1], Direction::Request).is_none());
        for id in &ids[2..] {
            assert!(flows.body(*id, Direction::Request).is_some(), "flow {id}");
        }
        assert!(flows.store().cost <= BUDGET_MIN);
    }

    #[test]
    fn long_paths_and_errors_are_counted_against_the_budget() {
        let flows = Flows::new(BUDGET_MIN, false);
        let ident = Ident::default();
        let long = "p".repeat(TEXT_MAX);
        // Twice the budget, in what is not a header or a body.
        for _ in 0..BUDGET_MIN / TEXT_MAX {
            let id = flows.open(Record {
                path: Some(&long),
                ..record(&ident)
            });
            flows.failed(id, &long);
        }
        let held: usize = flows.list().iter().map(Flow::encoded_len).sum();
        assert!(held <= BUDGET_MIN, "{held} bytes held");
        assert!(flows.store().cost >= held);
    }

    #[test]
    fn a_subscriber_is_dropped_before_its_unread_events_outgrow_their_bytes() {
        let flows = Flows::new(BUDGET_MIN, false);
        let ident = Ident::default();
        let mut subscription = flows.subscribe();
        let long = "p".repeat(TEXT_MAX);
        // Fewer events than a subscriber may fall behind by, of more bytes.
        let events = SUBSCRIBER_BACKLOG / 2;
        assert!(events * TEXT_MAX > SUBSCRIBER_BACKLOG_BYTES);
        for _ in 0..events {
            flows.open(Record {
                path: Some(&long),
                ..record(&ident)
            });
        }
        let mut queued = 0;
        while let Ok(frame) = subscription.frames.try_recv() {
            queued += frame.len();
        }
        assert!(queued <= SUBSCRIBER_BACKLOG_BYTES, "{queued} bytes queued");
        assert!(queued > SUBSCRIBER_BACKLOG_BYTES - 2 * TEXT_MAX);
        assert!(subscription.frames.is_closed(), "the subscriber was kept");
    }

    #[test]
    fn without_capture_a_body_is_counted_and_not_held() {
        let flows = Flows::new(BUDGET_MIN, false);
        let ident = Ident::default();
        let id = flows.open(record(&ident));
        flows.body_chunk(id, Direction::Request, b"secret");
        let held = flows.body(id, Direction::Request).map(|body| body.len());
        assert_eq!(held, Some(0));
        assert_eq!(flows.get(id).expect("the flow").request.size, 6);
    }

    #[test]
    fn a_flow_longer_than_a_frame_is_held_cut_short_and_says_so() {
        let flows = Flows::new(BUDGET_MIN, true);
        let ident = Ident::default();
        let long = format!("/{}", "é".repeat(FRAME_MAX));
        let mut map = HeaderMap::new();
        for index in 0..100 {
            let value = "v".repeat(TEXT_MAX / 2);
            map.insert(
                HeaderName::from_bytes(format!("x-{index}").as_bytes()).expect("name"),
                value.parse().expect("value"),
            );
        }
        let id = flows.open(Record {
            method: &long,
            host: Some(&long),
            path: Some(&long),
            headers: headers(&map, &[]),
            ..record(&ident)
        });
        flows.responded(id, 200, headers(&map, &[]), 1);
        flows.failed(id, &long);
        let flow = flows.get(id).expect("the flow");
        let event = ServerMessage::event(event::Kind::Flow(Box::new(flow.clone())));
        assert!(encode(&event).is_ok(), "the flow does not fit a frame");
        let note = format!("… ({} bytes, the rest not held)", long.len());
        for text in [Some(&flow.method), flow.host.as_ref(), flow.path.as_ref()] {
            let text = text.expect("held");
            assert!(text.starts_with("/éé") && text.ends_with(&note), "{text}");
        }
        assert!(flow.error.expect("the error").ends_with(&note));
        for shown in [&flow.request_headers, &flow.response_headers] {
            let last = shown.last().expect("headers");
            assert_eq!(last.name, "(not held)");
            assert_eq!(
                last.value,
                format!("{} more headers", map.len() + 1 - shown.len())
            );
            assert_eq!(shown[0].value, "v".repeat(TEXT_MAX / 2));
        }
    }

    #[test]
    fn a_credential_header_is_shown_as_its_binding() {
        let mut map = HeaderMap::new();
        map.insert("authorization", "Bearer real-token".parse().expect("value"));
        map.insert("accept", "*/*".parse().expect("value"));
        let held = [(hyper::header::AUTHORIZATION, "api_token".to_owned())];
        let shown = headers(&map, &held);
        assert!(
            shown
                .iter()
                .all(|header| !header.value.contains("real-token"))
        );
        assert!(shown.contains(&Header {
            name: "accept".to_owned(),
            value: "*/*".to_owned()
        }));
    }
}
