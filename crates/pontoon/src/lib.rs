//! pontoon: compose topologies of QEMU microVMs, as docker compose does containers.

pub mod agent_client;
// The wire format, from the guest agent's own source so the two cannot drift.
#[path = "../../../pontoon/agent/src/proto.rs"]
pub mod agent_proto;
pub mod cli;
pub mod compose;
pub mod config;
pub mod cp;
pub mod depends;
pub mod dotenv;
pub mod environ;
pub mod environment;
pub mod exec;
pub mod guest;
pub mod healthcheck;
pub mod interpolate;
pub mod network;
pub mod paths;
pub mod project;
pub mod qemu;
pub mod random;
pub mod share;
pub mod shell;
pub mod term;
pub mod validate;
pub mod yaml;
