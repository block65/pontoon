//! The pontoon proxy's flow protocol: what the proxy tells a client about the
//! requests passing through it. The proxy serves it on a socket; `pontoon
//! flows`, the MCP tools and the web UI are clients of it, and so is anything
//! else that speaks it.
//!
//! A connection carries frames, each a big-endian `u32` length and that many
//! bytes of one protobuf message: [`ClientMessage`] to the proxy,
//! [`ServerMessage`] from it. The client's first request is [`Hello`] with
//! [`VERSION`]; the proxy answers [`Welcome`], or [`Failure`] when it speaks
//! another version. Every request carries an identifier its responses repeat.
//! A request with a long answer gets several responses, the last one marked.
//! After [`Subscribe`], the proxy also sends an [`Event`] for every change,
//! between responses.

mod client;
mod framing;
mod messages;

pub use client::{Client, Error};
pub use framing::{FRAME_MAX, FrameError, decode, encode, read_frame, write_frame};
pub use messages::{
    Body, BodyChunk, ClientMessage, Direction, Event, Failure, FailureCode, Flow, FlowBatch,
    GetBody, GetFlow, Header, Hello, Lagged, ListFlows, Outcome, Progress, Response, ServerMessage,
    Subscribe, Subscribed, Trimmed, Welcome, client_message, event, response, server_message,
};

/// The protocol's version. A proxy and a client of different versions do not talk.
pub const VERSION: u32 = 1;
