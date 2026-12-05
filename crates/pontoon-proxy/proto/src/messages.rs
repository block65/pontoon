//! The messages. Field numbers are the wire format: never reuse one.

/// Which of a flow's two bodies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum Direction {
    Request = 0,
    Response = 1,
}

impl Direction {
    /// Its name in commands, logs and URLs.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Response => "response",
        }
    }

    /// The direction `name` names.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "request" => Some(Self::Request),
            "response" => Some(Self::Response),
            _ => None,
        }
    }
}

/// How a body ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum Outcome {
    /// Still passing through, or never started.
    Open = 0,
    /// All of it passed.
    Complete = 1,
    /// Its sender failed.
    Error = 2,
    /// Its reader went away first.
    Interrupted = 3,
}

impl Outcome {
    /// Its name in the proxy's log; none while open.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self {
            Self::Open => None,
            Self::Complete => Some("complete"),
            Self::Error => Some("error"),
            Self::Interrupted => Some("interrupted"),
        }
    }
}

/// One header, as sent; a value that is not UTF-8 is shown lossily. A header
/// in which the proxy put a credential carries a note naming its binding.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct Header {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(string, tag = "2")]
    pub value: String,
}

/// What the proxy knows of one of a flow's bodies.
#[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
pub struct Body {
    /// Bytes that passed.
    #[prost(uint64, tag = "1")]
    pub size: u64,
    /// Bytes the proxy holds: none without body capture, and no more than its limit.
    #[prost(uint64, tag = "2")]
    pub held: u64,
    #[prost(enumeration = "Outcome", tag = "3")]
    pub outcome: i32,
}

/// One request through the proxy and what became of it.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct Flow {
    /// Its identifier in this run of the proxy; they ascend.
    #[prost(uint64, tag = "1")]
    pub id: u64,
    /// Rises with every change to any flow: the later of two copies has the higher.
    #[prost(uint64, tag = "2")]
    pub revision: u64,
    /// When it started, in milliseconds since the Unix epoch.
    #[prost(uint64, tag = "3")]
    pub started_ms: u64,
    /// When its response ended, or it failed or was refused.
    #[prost(uint64, optional, tag = "4")]
    pub ended_ms: Option<u64>,
    /// Its `flow_id` in the proxy's log; a refused request has none.
    #[prost(uint64, optional, tag = "5")]
    pub log_flow_id: Option<u64>,
    /// The attachment it came from, `<instance>.<service>.<attachment>`.
    #[prost(string, optional, tag = "6")]
    pub attachment: Option<String>,
    /// The consumer project instance.
    #[prost(string, optional, tag = "7")]
    pub consumer: Option<String>,
    #[prost(string, tag = "8")]
    pub method: String,
    /// `http` or `https`; none for a refused request.
    #[prost(string, optional, tag = "9")]
    pub scheme: Option<String>,
    #[prost(string, optional, tag = "10")]
    pub host: Option<String>,
    #[prost(uint32, optional, tag = "11")]
    pub port: Option<u32>,
    /// The path and query; none for a refused request.
    #[prost(string, optional, tag = "12")]
    pub path: Option<String>,
    /// As sent upstream; none for a refused request.
    #[prost(message, repeated, tag = "13")]
    pub request_headers: Vec<Header>,
    #[prost(uint32, optional, tag = "14")]
    pub status: Option<u32>,
    #[prost(message, repeated, tag = "15")]
    pub response_headers: Vec<Header>,
    /// Milliseconds until the response's headers arrived.
    #[prost(uint64, optional, tag = "16")]
    pub elapsed_ms: Option<u64>,
    /// Why upstream gave no answer.
    #[prost(string, optional, tag = "17")]
    pub error: Option<String>,
    /// Why the proxy refused it.
    #[prost(string, optional, tag = "18")]
    pub denied: Option<String>,
    #[prost(message, required, tag = "19")]
    pub request: Body,
    #[prost(message, required, tag = "20")]
    pub response: Body,
}

impl Flow {
    /// What is known of the body in `direction`.
    #[must_use]
    pub const fn body(&self, direction: Direction) -> &Body {
        match direction {
            Direction::Request => &self.request,
            Direction::Response => &self.response,
        }
    }

    /// The headers in `direction`.
    #[must_use]
    pub fn headers(&self, direction: Direction) -> &[Header] {
        match direction {
            Direction::Request => &self.request_headers,
            Direction::Response => &self.response_headers,
        }
    }

    /// Milliseconds from its start to its end, once ended.
    #[must_use]
    pub fn total_ms(&self) -> Option<u64> {
        self.ended_ms
            .map(|ended| ended.saturating_sub(self.started_ms))
    }
}

/// The first request on a connection.
#[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
pub struct Hello {
    /// The client's [`crate::VERSION`].
    #[prost(uint32, tag = "1")]
    pub version: u32,
}

/// Every flow held, oldest first, as one or more [`FlowBatch`].
#[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
pub struct ListFlows {}

/// One flow, as a [`FlowBatch`] of it alone, or empty when it is not held.
#[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
pub struct GetFlow {
    #[prost(uint64, tag = "1")]
    pub id: u64,
}

/// What is held of one of a flow's bodies, as one or more [`BodyChunk`].
#[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
pub struct GetBody {
    #[prost(uint64, tag = "1")]
    pub id: u64,
    #[prost(enumeration = "Direction", tag = "2")]
    pub direction: i32,
}

/// Every change from now on, as [`Event`]s; answered [`Subscribed`].
#[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
pub struct Subscribe {}

/// A request, and the identifier its responses repeat.
#[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
pub struct ClientMessage {
    #[prost(uint64, tag = "1")]
    pub request_id: u64,
    #[prost(oneof = "client_message::Request", tags = "2, 3, 4, 5, 6")]
    pub request: Option<client_message::Request>,
}

/// [`ClientMessage`]'s requests.
pub mod client_message {
    /// What a client asks.
    #[derive(Clone, Copy, PartialEq, Eq, prost::Oneof)]
    pub enum Request {
        #[prost(message, tag = "2")]
        Hello(super::Hello),
        #[prost(message, tag = "3")]
        ListFlows(super::ListFlows),
        #[prost(message, tag = "4")]
        GetFlow(super::GetFlow),
        #[prost(message, tag = "5")]
        GetBody(super::GetBody),
        #[prost(message, tag = "6")]
        Subscribe(super::Subscribe),
    }
}

/// The answer to [`Hello`].
#[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
pub struct Welcome {
    /// The proxy's [`crate::VERSION`].
    #[prost(uint32, tag = "1")]
    pub version: u32,
    /// When this proxy started, in milliseconds since the Unix epoch: flows
    /// of another instance are another run's, numbered from one again.
    #[prost(uint64, tag = "2")]
    pub instance: u64,
    /// Whether the proxy holds bodies.
    #[prost(bool, tag = "3")]
    pub capture_bodies: bool,
    /// Most of one body it holds.
    #[prost(uint64, tag = "4")]
    pub body_max: u64,
}

/// Some of the flows asked for.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct FlowBatch {
    #[prost(message, repeated, tag = "1")]
    pub flows: Vec<Flow>,
    /// No more follow.
    #[prost(bool, tag = "2")]
    pub last: bool,
}

/// Some of the body asked for, in order.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct BodyChunk {
    #[prost(bytes = "vec", tag = "1")]
    pub data: Vec<u8>,
    /// No more follows.
    #[prost(bool, tag = "2")]
    pub last: bool,
}

/// The answer to [`Subscribe`]: events follow.
#[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
pub struct Subscribed {}

/// Why a request failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum FailureCode {
    Unknown = 0,
    /// The client's version is not the proxy's; the connection ends.
    Version = 1,
    /// A request before [`Hello`], or one the proxy does not know.
    BadRequest = 2,
    /// The flow is not held.
    NotFound = 3,
}

/// A request that failed.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct Failure {
    #[prost(enumeration = "FailureCode", tag = "1")]
    pub code: i32,
    #[prost(string, tag = "2")]
    pub message: String,
}

/// An answer to the request with the same identifier.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct Response {
    #[prost(uint64, tag = "1")]
    pub request_id: u64,
    #[prost(oneof = "response::Answer", tags = "2, 3, 4, 5, 6")]
    pub answer: Option<response::Answer>,
}

/// [`Response`]'s answers.
pub mod response {
    /// What the proxy answers.
    #[derive(Clone, PartialEq, Eq, prost::Oneof)]
    pub enum Answer {
        #[prost(message, tag = "2")]
        Welcome(super::Welcome),
        #[prost(message, tag = "3")]
        Flows(super::FlowBatch),
        #[prost(message, tag = "4")]
        Body(super::BodyChunk),
        #[prost(message, tag = "5")]
        Subscribed(super::Subscribed),
        #[prost(message, tag = "6")]
        Failure(super::Failure),
    }
}

/// More of a body passed.
#[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
pub struct Progress {
    #[prost(uint64, tag = "1")]
    pub id: u64,
    #[prost(enumeration = "Direction", tag = "2")]
    pub direction: i32,
    #[prost(uint64, tag = "3")]
    pub size: u64,
    #[prost(uint64, tag = "4")]
    pub held: u64,
}

/// The proxy let its oldest flows go: none before `first` is held.
#[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
pub struct Trimmed {
    #[prost(uint64, tag = "1")]
    pub first: u64,
}

/// The client fell too far behind and its subscription ended: events were
/// missed. Subscribe and list the flows again.
#[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
pub struct Lagged {}

/// A change, sent to subscribers.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct Event {
    #[prost(oneof = "event::Kind", tags = "1, 2, 3, 4")]
    pub kind: Option<event::Kind>,
}

/// [`Event`]'s kinds.
pub mod event {
    /// What changed.
    #[derive(Clone, PartialEq, Eq, prost::Oneof)]
    pub enum Kind {
        /// A flow started or changed: all of it but its bodies.
        #[prost(message, boxed, tag = "1")]
        Flow(Box<super::Flow>),
        #[prost(message, tag = "2")]
        Progress(super::Progress),
        #[prost(message, tag = "3")]
        Trimmed(super::Trimmed),
        #[prost(message, tag = "4")]
        Lagged(super::Lagged),
    }
}

/// Everything the proxy sends: an answer, or an event.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ServerMessage {
    #[prost(oneof = "server_message::Message", tags = "1, 2")]
    pub message: Option<server_message::Message>,
}

/// [`ServerMessage`]'s two kinds.
pub mod server_message {
    /// An answer or an event.
    #[derive(Clone, PartialEq, Eq, prost::Oneof)]
    pub enum Message {
        #[prost(message, tag = "1")]
        Response(super::Response),
        #[prost(message, tag = "2")]
        Event(super::Event),
    }
}

impl ServerMessage {
    /// An answer to request `request_id`.
    #[must_use]
    pub const fn response(request_id: u64, answer: response::Answer) -> Self {
        Self {
            message: Some(server_message::Message::Response(Response {
                request_id,
                answer: Some(answer),
            })),
        }
    }

    /// An event.
    #[must_use]
    pub const fn event(kind: event::Kind) -> Self {
        Self {
            message: Some(server_message::Message::Event(Event { kind: Some(kind) })),
        }
    }
}
