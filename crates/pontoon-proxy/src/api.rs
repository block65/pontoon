//! The flow protocol's server: a socket on the proxy VM's loopback on which
//! clients list the flows held in [`Flows`], fetch their bodies, and follow
//! them as they change (see the `pontoon-proxy-proto` crate). It only reads.
//! pontoon publishes its port on the host (`ports:`); consumers cannot reach
//! it, on the export network or through the proxy, which refuses to connect
//! to it (see `Guarded` in main.rs).

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use hyper::body::Bytes;
use pontoon_proxy_proto::{
    BodyChunk, ClientMessage, Direction, Failure, FailureCode, FlowBatch, Lagged, ServerMessage,
    Subscribed, VERSION, client_message::Request, decode, encode, event, response::Answer,
};
use prost::Message as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tracing::warn;

use crate::flows::Flows;

/// Most of a body sent in one frame.
const BODY_CHUNK: usize = 256 * 1024;
/// Most bytes of flows sent in one frame, unless one flow is longer.
const BATCH_BYTES: usize = 256 * 1024;
/// How long a client has to take a frame before its connection is dropped.
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// One frame from the client; `None` when it closed the connection between frames.
async fn read_request(stream: &mut OwnedReadHalf) -> Result<Option<ClientMessage>> {
    let mut prefix = [0_u8; 4];
    match stream.read_exact(&mut prefix).await {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error).context("cannot read a frame"),
    }
    let mut payload = vec![0_u8; decode(prefix)?];
    stream
        .read_exact(&mut payload)
        .await
        .context("the connection ended inside a frame")?;
    Ok(Some(ClientMessage::decode(payload.as_slice())?))
}

/// One client's connection, greeted or not.
struct Session {
    flows: Arc<Flows>,
    stream: OwnedWriteHalf,
    greeted: bool,
    /// The client's subscription, once it asked for one.
    events: Option<mpsc::Receiver<Bytes>>,
}

impl Session {
    async fn write(&mut self, frame: &[u8]) -> Result<()> {
        tokio::time::timeout(WRITE_TIMEOUT, self.stream.write_all(frame))
            .await
            .context("the client stopped reading")?
            .context("cannot write a frame")
    }

    async fn answer(&mut self, request_id: u64, answer: Answer) -> Result<()> {
        let frame = encode(&ServerMessage::response(request_id, answer))?;
        self.write(&frame).await
    }

    async fn fail(&mut self, request_id: u64, code: FailureCode, message: &str) -> Result<()> {
        let failure = Failure {
            code: code as i32,
            message: message.to_owned(),
        };
        self.answer(request_id, Answer::Failure(failure)).await
    }

    async fn flows(
        &mut self,
        request_id: u64,
        flows: Vec<pontoon_proxy_proto::Flow>,
    ) -> Result<()> {
        let mut batch = Vec::new();
        let mut bytes = 0;
        for flow in flows {
            let length = flow.encoded_len();
            // Sent before a flow that would take it past the size, so no
            // batch is larger than that unless one flow is.
            if !batch.is_empty() && bytes + length > BATCH_BYTES {
                let flows = std::mem::take(&mut batch);
                bytes = 0;
                self.answer(request_id, Answer::Flows(FlowBatch { flows, last: false }))
                    .await?;
            }
            bytes += length;
            batch.push(flow);
        }
        let last = FlowBatch {
            flows: batch,
            last: true,
        };
        self.answer(request_id, Answer::Flows(last)).await
    }

    async fn body(&mut self, request_id: u64, body: &Bytes) -> Result<()> {
        let mut chunks = body.chunks(BODY_CHUNK).peekable();
        if chunks.peek().is_none() {
            let empty = BodyChunk {
                data: Vec::new(),
                last: true,
            };
            return self.answer(request_id, Answer::Body(empty)).await;
        }
        while let Some(chunk) = chunks.next() {
            let chunk = BodyChunk {
                data: chunk.to_vec(),
                last: chunks.peek().is_none(),
            };
            self.answer(request_id, Answer::Body(chunk)).await?;
        }
        Ok(())
    }

    /// Answer one request; `false` when the connection is to end.
    async fn handle(&mut self, message: ClientMessage) -> Result<bool> {
        let id = message.request_id;
        let Some(request) = message.request else {
            self.fail(
                id,
                FailureCode::BadRequest,
                "a request this proxy does not know",
            )
            .await?;
            return Ok(true);
        };
        if let Request::Hello(hello) = request {
            if hello.version != VERSION {
                let message = format!("this proxy speaks version {VERSION}");
                self.fail(id, FailureCode::Version, &message).await?;
                return Ok(false);
            }
            self.greeted = true;
            let welcome = self.flows.welcome();
            self.answer(id, Answer::Welcome(welcome)).await?;
            return Ok(true);
        }
        if !self.greeted {
            self.fail(id, FailureCode::BadRequest, "Hello comes first")
                .await?;
            return Ok(false);
        }
        match request {
            Request::Hello(_) => {}
            Request::ListFlows(_) => {
                let flows = self.flows.list();
                self.flows(id, flows).await?;
            }
            Request::GetFlow(get) => {
                let flows = self.flows.get(get.id).into_iter().collect();
                self.flows(id, flows).await?;
            }
            Request::GetBody(get) => {
                let body = Direction::try_from(get.direction)
                    .ok()
                    .and_then(|direction| self.flows.body(get.id, direction));
                match body {
                    Some(body) => self.body(id, &body).await?,
                    None => {
                        self.fail(id, FailureCode::NotFound, "the flow is not held")
                            .await?;
                    }
                }
            }
            Request::Subscribe(_) => {
                // Subscribed before the answer, so nothing after it is missed.
                if self.events.is_none() {
                    self.events = Some(self.flows.subscribe());
                }
                self.answer(id, Answer::Subscribed(Subscribed {})).await?;
            }
        }
        Ok(true)
    }

    /// The subscription's next frame; never, without a subscription.
    async fn event(events: &mut Option<mpsc::Receiver<Bytes>>) -> Option<Bytes> {
        match events {
            Some(events) => events.recv().await,
            None => std::future::pending().await,
        }
    }
}

async fn serve_client(stream: TcpStream, flows: Arc<Flows>) -> Result<()> {
    // Answers are small frames a client waits for.
    let _ = stream.set_nodelay(true);
    let (mut reader, writer) = stream.into_split();
    // Read apart from the loop below: a frame half read cannot be abandoned.
    let (sender, mut requests) = mpsc::channel(1);
    let reading = tokio::spawn(async move {
        loop {
            let request = read_request(&mut reader).await;
            let last = !matches!(request, Ok(Some(_)));
            if sender.send(request).await.is_err() || last {
                break;
            }
        }
    });
    let mut session = Session {
        flows,
        stream: writer,
        greeted: false,
        events: None,
    };
    let result = async {
        loop {
            tokio::select! {
                request = requests.recv() => {
                    let Some(request) = request.transpose()?.flatten() else {
                        return Ok(());
                    };
                    if !session.handle(request).await? {
                        return Ok(());
                    }
                }
                frame = Session::event(&mut session.events) => {
                    if let Some(frame) = frame {
                        session.write(&frame).await?;
                    } else {
                        // The store dropped a subscriber this far behind.
                        session.events = None;
                        let lagged = ServerMessage::event(event::Kind::Lagged(Lagged {}));
                        session.write(&encode(&lagged)?).await?;
                    }
                }
            }
        }
    }
    .await;
    reading.abort();
    result
}

/// Serve the flow protocol on `listener` until the proxy exits.
pub async fn serve(listener: TcpListener, flows: Arc<Flows>) {
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(error) => {
                warn!(%error, "flow protocol accept failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let flows = Arc::clone(&flows);
        tokio::spawn(async move {
            if let Err(error) = serve_client(stream, flows).await {
                warn!(error = %format!("{error:#}"), "flow protocol client failed");
            }
        });
    }
}

/// Refuse a budget too small to hold a few whole flows.
///
/// # Errors
/// `megabytes` is below the minimum.
pub fn budget(megabytes: usize) -> Result<usize> {
    let bytes = megabytes.saturating_mul(1024 * 1024);
    if bytes < crate::flows::BUDGET_MIN {
        bail!(
            "PROXY_FLOWS_MEMORY_MB must be at least {}",
            crate::flows::BUDGET_MIN / (1024 * 1024)
        );
    }
    Ok(bytes)
}
