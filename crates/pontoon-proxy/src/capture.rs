use std::fmt::Write as _;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use hyper::body::{Body, Bytes, Frame, SizeHint};
use tracing::info;

use crate::Ident;

/// Observes bytes as HTTP consumes them, preserving streaming and backpressure.
pub struct CapturedBody<B> {
    body: B,
    ident: Arc<Ident>,
    flow_id: u64,
    direction: &'static str,
    enabled: bool,
    sequence: u64,
    finished: bool,
}

impl<B: Body> CapturedBody<B> {
    pub fn new(
        body: B,
        ident: Arc<Ident>,
        flow_id: u64,
        direction: &'static str,
        enabled: bool,
    ) -> Self {
        let finished = body.is_end_stream();
        if enabled && finished {
            info!(
                attachment = ident.attachment.as_deref(),
                consumer = ident.consumer.as_deref(),
                flow_id,
                direction,
                chunks = 0,
                outcome = "complete",
                "proxy body end"
            );
        }
        Self {
            body,
            ident,
            flow_id,
            direction,
            enabled,
            sequence: 0,
            finished,
        }
    }
}

impl<B> CapturedBody<B> {
    fn finish(&mut self, outcome: &'static str) {
        if self.enabled && !self.finished {
            info!(
                attachment = self.ident.attachment.as_deref(),
                consumer = self.ident.consumer.as_deref(),
                flow_id = self.flow_id,
                direction = self.direction,
                chunks = self.sequence,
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
                if self.enabled
                    && let Some(data) = frame.data_ref()
                {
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

impl<B> Drop for CapturedBody<B> {
    fn drop(&mut self) {
        self.finish("interrupted");
    }
}
