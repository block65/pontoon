use std::fmt::Write as _;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use anyhow::{Result, bail};
use hyper::body::{Body, Bytes, Frame, SizeHint};
use pontoon_proxy_proto::{BodyKind, Outcome};
use tracing::info;

use crate::Ident;
use crate::access_log::{self, BodyLog};
use crate::flows::Flows;

/// Where a body's bytes are reported as they pass.
pub struct Tap {
    pub ident: Arc<Ident>,
    pub flow_id: u64,
    pub body_kind: BodyKind,
    /// How much of the body to write to the log.
    pub limit: Limit,
    /// The flow store, and the flow's identifier in it.
    pub flows: Option<(Arc<Flows>, u64)>,
    /// The body in the access log, for an attachment that is logged.
    pub logged: Option<BodyLog>,
}

/// How much of each body, request and response, the proxy logs: `PROXY_CAPTURE_BODIES`
/// unset or empty is off, `-1` is all of it, any other number a byte count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Limit {
    Off,
    Bytes(u64),
    All,
}

impl Limit {
    pub fn parse(value: Option<&str>) -> Result<Self> {
        match value.map(str::trim) {
            None | Some("") => Ok(Self::Off),
            Some("-1") => Ok(Self::All),
            Some(value) => match value.parse() {
                Ok(bytes) => Ok(Self::Bytes(bytes)),
                Err(_) => {
                    bail!("PROXY_CAPTURE_BODIES must be a byte count, or -1 for all, not {value:?}")
                }
            },
        }
    }

    /// The limit as configured, `-1` for all; nothing when off.
    pub fn field(self) -> Option<i64> {
        match self {
            Self::Off => None,
            Self::Bytes(bytes) => Some(i64::try_from(bytes).unwrap_or(i64::MAX)),
            Self::All => Some(-1),
        }
    }
}

/// Observes bytes as HTTP consumes them, preserving streaming and backpressure.
pub struct CapturedBody<B> {
    body: B,
    tap: Tap,
    /// Bytes the body carried, logged or not.
    bytes: u64,
    /// Bytes logged, at most the limit.
    logged: u64,
    sequence: u64,
    finished: bool,
}

impl<B: Body> CapturedBody<B> {
    pub fn new(body: B, tap: Tap) -> Self {
        let mut captured = Self {
            body,
            tap,
            bytes: 0,
            logged: 0,
            sequence: 0,
            finished: false,
        };
        if captured.body.is_end_stream() {
            captured.finish(Outcome::Complete);
        }
        captured
    }
}

impl<B> CapturedBody<B> {
    fn finish(&mut self, outcome: Outcome) {
        if self.finished {
            return;
        }
        self.finished = true;
        if self.tap.limit != Limit::Off {
            info!(
                attachment = self.tap.ident.attachment.as_deref(),
                consumer = self.tap.ident.consumer.as_deref(),
                flow_id = self.tap.flow_id,
                direction = self.tap.body_kind.name(),
                chunks = self.sequence,
                bytes = self.bytes,
                truncated = self.bytes > self.logged,
                outcome = outcome.name(),
                "proxy body end"
            );
        }
        if let Some((flows, id)) = &self.tap.flows {
            flows.body_end(*id, self.tap.body_kind, outcome);
        }
        if let Some(body) = &mut self.tap.logged {
            access_log::blocking(|| body.end(self.bytes, outcome));
        }
    }

    fn chunk(&mut self, data: &Bytes) {
        if let Some((flows, id)) = &self.tap.flows {
            flows.body_chunk(*id, self.tap.body_kind, data);
        }
        self.log(data);
        if let Some(body) = &mut self.tap.logged {
            access_log::blocking(|| body.chunk(data));
        }
    }

    /// Log as much of `data` as the limit leaves room for.
    fn log(&mut self, data: &Bytes) {
        let length = data.len() as u64;
        self.bytes += length;
        let room = match self.tap.limit {
            Limit::Off => return,
            Limit::Bytes(limit) => limit.saturating_sub(self.logged).min(length),
            Limit::All => length,
        };
        if room == 0 {
            return;
        }
        // `room` is at most `data.len()`.
        let data = &data[..usize::try_from(room).unwrap_or(data.len())];
        self.logged += room;
        let mut body_hex = String::with_capacity(data.len() * 2);
        for byte in data {
            // Writing into a String cannot fail.
            let _ = write!(body_hex, "{byte:02x}");
        }
        info!(
            attachment = self.tap.ident.attachment.as_deref(),
            consumer = self.tap.ident.consumer.as_deref(),
            flow_id = self.tap.flow_id,
            direction = self.tap.body_kind.name(),
            sequence = self.sequence,
            body_hex,
            "proxy body chunk"
        );
        self.sequence += 1;
    }
}

impl<B: Body<Data = Bytes> + Unpin> Body for CapturedBody<B> {
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let frame = Pin::new(&mut self.body).poll_frame(context);
        match &frame {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    self.chunk(data);
                }
                if self.body.is_end_stream() {
                    self.finish(Outcome::Complete);
                }
            }
            Poll::Ready(None) => self.finish(Outcome::Complete),
            Poll::Ready(Some(Err(_))) => self.finish(Outcome::Error),
            Poll::Pending => {}
        }
        frame
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

impl<B> Drop for CapturedBody<B> {
    fn drop(&mut self) {
        self.finish(Outcome::Interrupted);
    }
}

#[cfg(test)]
mod tests {
    use super::Limit;

    #[test]
    fn limits_parse_from_the_environment_value() {
        assert_eq!(Limit::parse(None).ok(), Some(Limit::Off));
        assert_eq!(Limit::parse(Some("")).ok(), Some(Limit::Off));
        assert_eq!(Limit::parse(Some("-1")).ok(), Some(Limit::All));
        assert_eq!(Limit::parse(Some("0")).ok(), Some(Limit::Bytes(0)));
        assert_eq!(Limit::parse(Some("4096")).ok(), Some(Limit::Bytes(4096)));
        for invalid in ["yes", "-2", "1.5", "1k"] {
            assert!(Limit::parse(Some(invalid)).is_err(), "{invalid}");
        }
    }
}
