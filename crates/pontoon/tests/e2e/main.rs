//! Real-VM tests of the example topologies: each builds and brings up one
//! `examples/` directory with the pontoon CLI, checks it through the CLI, the
//! guests and their packet captures, and takes it down. They need KVM, QEMU
//! and Docker, and run only with `PONTOON_E2E=1` (`just integration`).

mod harness;
mod load_server;
mod pcap;

mod agent_sandbox;
mod app_db;
mod cache_cluster;
mod debian;
mod egress;
mod egress_load;
mod github_runner;
mod nat_office;
mod quickstart;
mod shared_egress;
mod single;
mod two_sites;
