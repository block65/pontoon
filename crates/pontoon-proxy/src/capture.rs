use std::fmt::Write as _;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use hyper::body::{Body, Bytes, Frame, SizeHint};
use tracing::info;

use anyhow::{Result, bail};

use crate::Ident;

/// How much of each body, per direction, the proxy logs: `PROXY_CAPTURE_BODIES`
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
    ident: Arc<Ident>,
    flow_id: u64,
    direction: &'static str,
    limit: Limit,
    /// Bytes the body carried, logged or not.
    bytes: u64,
    /// Bytes logged, at most the limit.
    logged: u64,
    sequence: u64,
    finished: bool,
}

impl<B: Body> CapturedBody<B> {
    pub fn new(
        body: B,
        ident: Arc<Ident>,
        flow_id: u64,
        direction: &'static str,
        limit: Limit,
    ) -> Self {
        let finished = body.is_end_stream();
        if limit != Limit::Off && finished {
            info!(
                attachment = ident.attachment.as_deref(),
                consumer = ident.consumer.as_deref(),
                flow_id,
                direction,
                chunks = 0,
                bytes = 0,
                truncated = false,
                outcome = "complete",
                "proxy body end"
            );
        }
        Self {
            body,
            ident,
            flow_id,
            direction,
            limit,
            bytes: 0,
            logged: 0,
            sequence: 0,
            finished,
        }
    }
}

impl<B> CapturedBody<B> {
    fn finish(&mut self, outcome: &'static str) {
        if self.limit != Limit::Off && !self.finished {
            info!(
                attachment = self.ident.attachment.as_deref(),
                consumer = self.ident.consumer.as_deref(),
                flow_id = self.flow_id,
                direction = self.direction,
                chunks = self.sequence,
                bytes = self.bytes,
                truncated = self.bytes > self.logged,
                outcome,
                "proxy body end"
            );
        }
        self.finished = true;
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
                    self.log(data);
                }
                if self.body.is_end_stream() {
                    self.finish("complete");
                }
            }
            Poll::Ready(None) => self.finish("complete"),
            Poll::Ready(Some(Err(_))) => self.finish("error"),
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

impl<B> CapturedBody<B> {
    /// Log as much of `data` as the limit leaves room for.
    fn log(&mut self, data: &Bytes) {
        let length = data.len() as u64;
        self.bytes += length;
        let room = match self.limit {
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
            attachment = self.ident.attachment.as_deref(),
            consumer = self.ident.consumer.as_deref(),
            flow_id = self.flow_id,
            direction = self.direction,
            sequence = self.sequence,
            body_hex,
            "proxy body chunk"
        );
        self.sequence += 1;
    }
}

impl<B> Drop for CapturedBody<B> {
    fn drop(&mut self) {
        self.finish("interrupted");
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
