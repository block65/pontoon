//! What the server tells the page: the proxy's flows, as JSON.

use serde::{Deserialize, Serialize};

/// Which of a flow's two bodies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BodyKind {
    Request,
    Response,
}

impl BodyKind {
    /// Its name in addresses and labels.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Response => "response",
        }
    }

    /// The kind `name` names.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "request" => Some(Self::Request),
            "response" => Some(Self::Response),
            _ => None,
        }
    }
}

/// What the proxy knows of one body.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BodyInfo {
    /// Bytes that passed.
    pub size: u64,
    /// Bytes the proxy holds.
    pub held: u64,
    /// `complete`, `error` or `interrupted`; none while it passes.
    pub outcome: Option<String>,
}

/// One request through the proxy and what became of it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowView {
    pub id: u64,
    /// The later of two copies has the higher.
    pub revision: u64,
    pub started_ms: u64,
    pub ended_ms: Option<u64>,
    pub log_flow_id: Option<u64>,
    pub attachment: Option<String>,
    pub consumer: Option<String>,
    pub method: String,
    pub scheme: Option<String>,
    pub host: Option<String>,
    pub port: Option<u32>,
    pub path: Option<String>,
    pub request_headers: Vec<(String, String)>,
    pub status: Option<u32>,
    pub response_headers: Vec<(String, String)>,
    pub elapsed_ms: Option<u64>,
    pub error: Option<String>,
    pub denied: Option<String>,
    pub request: BodyInfo,
    pub response: BodyInfo,
}

impl FlowView {
    /// What is known of the `body_kind` body.
    #[must_use]
    pub const fn body(&self, body_kind: BodyKind) -> &BodyInfo {
        match body_kind {
            BodyKind::Request => &self.request,
            BodyKind::Response => &self.response,
        }
    }

    /// The `body_kind` headers.
    #[must_use]
    pub fn headers(&self, body_kind: BodyKind) -> &[(String, String)] {
        match body_kind {
            BodyKind::Request => &self.request_headers,
            BodyKind::Response => &self.response_headers,
        }
    }

    /// Where it went, as far as it is known.
    #[must_use]
    pub fn url(&self) -> String {
        let host = self.host.as_deref().unwrap_or("");
        let port = self
            .port
            .map_or_else(String::new, |port| format!(":{port}"));
        let path = self.path.as_deref().unwrap_or("");
        match &self.scheme {
            Some(scheme) => format!("{scheme}://{host}{port}{path}"),
            None => format!("{host}{port}{path}"),
        }
    }

    /// Milliseconds from its start to its end, once ended.
    #[must_use]
    pub fn total_ms(&self) -> Option<u64> {
        self.ended_ms
            .map(|ended| ended.saturating_sub(self.started_ms))
    }
}

/// Every flow the proxy holds, and what the proxy says of itself.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    /// When the proxy started: another value means another run, numbered from one again.
    pub instance: u64,
    pub capture_bodies: bool,
    pub flows: Vec<FlowView>,
}

/// A change the page is told of as it happens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Change {
    /// A flow started or changed.
    Flow { flow: Box<FlowView> },
    /// More of a body passed.
    Progress {
        id: u64,
        body_kind: BodyKind,
        size: u64,
        held: u64,
    },
    /// The proxy let its oldest flows go: none before `first` is held.
    Trimmed { first: u64 },
    /// Changes were missed, or the proxy is another run: load the flows again.
    Reset,
}

/// One body as the page shows it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BodyView {
    /// What was done to the bytes before showing them, and what could not be.
    pub note: Option<String>,
    /// The body as text, when it is text.
    pub text: Option<String>,
    /// The text indented, when it is JSON.
    pub pretty: Option<String>,
    /// The start of the body as a hex dump.
    pub hex: String,
}
