//! pontoon: compose topologies of QEMU microVMs, as docker compose does containers.

pub mod agent_client;
// The wire format, from the guest agent's own source so the two cannot drift.
#[path = "../../pontoon-agent/src/proto.rs"]
pub mod agent_proto;
pub mod assets;
pub mod attach;
pub mod boot;
pub mod booted;
pub mod capture;
pub mod cli;
pub mod commands;
pub mod compose;
pub mod config;
pub mod console;
pub mod consolelog;
pub mod cp;
pub mod depends;
pub mod diskroot;
pub mod doctor;
pub mod dotenv;
pub mod egress;
pub mod environ;
pub mod environment;
pub mod exec;
pub mod export;
pub mod flows;
pub mod global;
pub mod guest;
pub mod healthcheck;
pub mod hostnet;
pub mod imagelock;
pub mod initrd;
pub mod interpolate;
pub mod kernel;
pub mod launch;
pub mod layers;
pub mod lifecycle;
pub mod logfile;
pub mod logs;
pub mod mcp;
pub mod mcp_tools;
pub mod netlink;
pub mod network;
pub mod newc;
pub mod paths;
pub mod project;
pub mod ps;
pub mod publish;
pub mod qemu;
pub mod random;
pub mod readiness;
pub mod runtime;
pub mod scratch;
pub mod secret;
pub mod share;
pub mod shell;
pub mod socknet;
pub mod spawn;
pub mod switch;
pub mod term;
pub mod terminal;
pub mod validate;
// vsock streams and their relay, from the guest agent's own source as for agent_proto.
pub mod vmstate;
#[path = "../../pontoon-agent/src/vsock.rs"]
pub mod vsock;
pub mod yaml;

/// The package version, followed by the git commit it was built from when built from a checkout:
/// `0.2.0 (abc123def456)`, `0.2.0 (abc123def456-dirty)`, or `0.2.0`.
pub const VERSION: &str = env!("PONTOON_VERSION");
