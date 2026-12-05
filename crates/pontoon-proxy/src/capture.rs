use std::fmt::Write as _;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use hyper::body::{Body, Bytes, Frame, SizeHint};
use tracing::info;

use crate::Ident;
use pontoon_proxy_proto::{Direction, Outcome};

use crate::flows::Flows;

/// Where a body's bytes are reported as they pass.
pub struct Tap {
    pub ident: Arc<Ident>,
    pub flow_id: u64,
    pub direction: Direction,
    /// Write the bytes to the log.
    pub log: bool,
    /// The flow store, and the flow's identifier in it.
    pub flows: Option<(Arc<Flows>, u64)>,
}

/// Observes bytes as HTTP consumes them, preserving streaming and backpressure.
pub struct CapturedBody<B> {
    body: B,
    tap: Tap,
    sequence: u64,
    finished: bool,
}

impl<B: Body> CapturedBody<B> {
    pub fn new(body: B, tap: Tap) -> Self {
        let mut captured = Self {
            body,
            tap,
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
        if self.tap.log {
            info!(
                attachment = self.tap.ident.attachment.as_deref(),
                consumer = self.tap.ident.consumer.as_deref(),
                flow_id = self.tap.flow_id,
                direction = self.tap.direction.name(),
                chunks = self.sequence,
                outcome = outcome.name(),
                "proxy body end"
            );
        }
        if let Some((flows, id)) = &self.tap.flows {
            flows.body_end(*id, self.tap.direction, outcome);
        }
    }

    fn chunk(&mut self, data: &[u8]) {
        if self.tap.log {
            let mut body_hex = String::with_capacity(data.len() * 2);
            for byte in data {
                // Writing into a String cannot fail.
                let _ = write!(body_hex, "{byte:02x}");
            }
            info!(
                attachment = self.tap.ident.attachment.as_deref(),
                consumer = self.tap.ident.consumer.as_deref(),
                flow_id = self.tap.flow_id,
                direction = self.tap.direction.name(),
                sequence = self.sequence,
                body_hex,
                "proxy body chunk"
            );
        }
        if let Some((flows, id)) = &self.tap.flows {
            flows.body_chunk(*id, self.tap.direction, data);
        }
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
