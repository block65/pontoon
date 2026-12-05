//! A blocking client: requests answered in turn, events kept for when they are asked for.

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};

use crate::VERSION;
use crate::framing::{FrameError, read_frame, write_frame};
use crate::messages::{
    ClientMessage, Direction, Event, Failure, FailureCode, Flow, GetBody, GetFlow, Hello,
    ListFlows, ServerMessage, Subscribe, Welcome, client_message::Request, response::Answer,
    server_message::Message,
};

/// Why a client's call failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The proxy could not be reached.
    #[error("cannot connect to the proxy: {0}")]
    Connect(std::io::Error),
    /// A frame could not be read or written.
    #[error(transparent)]
    Frame(#[from] FrameError),
    /// The proxy closed the connection.
    #[error("the proxy closed the connection")]
    Closed,
    /// The proxy speaks another version of the protocol.
    #[error(
        "the proxy speaks another version of the flow protocol than this client's {VERSION}: {0}"
    )]
    Version(String),
    /// The proxy refused the request.
    #[error("the proxy refused the request: {0}")]
    Refused(String),
    /// An answer of the wrong kind.
    #[error("the proxy sent an answer this client does not expect")]
    Unexpected,
}

/// A connection to a proxy, greeted.
pub struct Client<S = TcpStream> {
    stream: S,
    next_request: u64,
    welcome: Welcome,
    /// Events that arrived while an answer was awaited.
    events: VecDeque<Event>,
}

impl Client<TcpStream> {
    /// Connect to the proxy at `address` and greet it.
    ///
    /// # Errors
    /// It cannot be reached, or speaks another version.
    pub fn connect(address: impl ToSocketAddrs) -> Result<Self, Error> {
        let stream = TcpStream::connect(address).map_err(Error::Connect)?;
        // Requests are small frames, each answered before the next.
        let _ = stream.set_nodelay(true);
        Self::greet(stream)
    }
}

impl<S: Read + Write> Client<S> {
    /// Greet the proxy on `stream`, any connection to it.
    ///
    /// # Errors
    /// The stream fails, or the proxy speaks another version.
    pub fn greet(stream: S) -> Result<Self, Error> {
        let mut client = Self {
            stream,
            next_request: 1,
            welcome: Welcome::default(),
            events: VecDeque::new(),
        };
        let id = client.send(Request::Hello(Hello { version: VERSION }))?;
        match client.answer(id)? {
            Answer::Welcome(welcome) => client.welcome = welcome,
            _ => return Err(Error::Unexpected),
        }
        Ok(client)
    }

    /// What the proxy said of itself.
    #[must_use]
    pub const fn welcome(&self) -> &Welcome {
        &self.welcome
    }

    fn send(&mut self, request: Request) -> Result<u64, Error> {
        let request_id = self.next_request;
        self.next_request += 1;
        write_frame(
            &mut self.stream,
            &ClientMessage {
                request_id,
                request: Some(request),
            },
        )?;
        Ok(request_id)
    }

    fn read(&mut self) -> Result<Message, Error> {
        read_frame::<ServerMessage>(&mut self.stream)?
            .ok_or(Error::Closed)?
            .message
            .ok_or(Error::Unexpected)
    }

    /// The next answer to request `id`, keeping the events that come before it.
    fn answer(&mut self, id: u64) -> Result<Answer, Error> {
        loop {
            match self.read()? {
                Message::Event(event) => self.events.push_back(event),
                Message::Response(response) if response.request_id == id => {
                    return match response.answer.ok_or(Error::Unexpected)? {
                        Answer::Failure(Failure { code, message })
                            if code == FailureCode::Version as i32 =>
                        {
                            Err(Error::Version(message))
                        }
                        Answer::Failure(failure) => Err(Error::Refused(failure.message)),
                        answer => Ok(answer),
                    };
                }
                // An answer to a request this client gave up on.
                Message::Response(_) => {}
            }
        }
    }

    fn flow_batches(&mut self, id: u64) -> Result<Vec<Flow>, Error> {
        let mut flows = Vec::new();
        loop {
            let Answer::Flows(batch) = self.answer(id)? else {
                return Err(Error::Unexpected);
            };
            flows.extend(batch.flows);
            if batch.last {
                return Ok(flows);
            }
        }
    }

    /// Every flow the proxy holds, oldest first, without bodies.
    ///
    /// # Errors
    /// The connection fails.
    pub fn flows(&mut self) -> Result<Vec<Flow>, Error> {
        let id = self.send(Request::ListFlows(ListFlows {}))?;
        self.flow_batches(id)
    }

    /// Flow `flow`; `None` when the proxy no longer holds it.
    ///
    /// # Errors
    /// The connection fails.
    pub fn flow(&mut self, flow: u64) -> Result<Option<Flow>, Error> {
        let id = self.send(Request::GetFlow(GetFlow { id: flow }))?;
        Ok(self.flow_batches(id)?.pop())
    }

    /// What the proxy holds of flow `flow`'s body in `direction`.
    ///
    /// # Errors
    /// The connection fails, or the flow is not held.
    pub fn body(&mut self, flow: u64, direction: Direction) -> Result<Vec<u8>, Error> {
        let id = self.send(Request::GetBody(GetBody {
            id: flow,
            direction: direction as i32,
        }))?;
        let mut body = Vec::new();
        loop {
            let Answer::Body(chunk) = self.answer(id)? else {
                return Err(Error::Unexpected);
            };
            body.extend(chunk.data);
            if chunk.last {
                return Ok(body);
            }
        }
    }

    /// Ask for every change from now on; [`Self::event`] returns them.
    ///
    /// # Errors
    /// The connection fails.
    pub fn subscribe(&mut self) -> Result<(), Error> {
        let id = self.send(Request::Subscribe(Subscribe {}))?;
        match self.answer(id)? {
            Answer::Subscribed(_) => Ok(()),
            _ => Err(Error::Unexpected),
        }
    }

    /// The next event, waiting for it.
    ///
    /// # Errors
    /// The connection fails or ends.
    pub fn event(&mut self) -> Result<Event, Error> {
        loop {
            if let Some(event) = self.events.pop_front() {
                return Ok(event);
            }
            if let Message::Event(event) = self.read()? {
                return Ok(event);
            }
        }
    }
}
