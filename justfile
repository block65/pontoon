set shell := ["bash", "-euo", "pipefail", "-c"]

# One static binary, so it runs on hosts with no libc to match.
musl_target := arch() + "-unknown-linux-musl"
bin := justfile_directory() / "target" / musl_target / "release" / "pontoon"
agent := "--manifest-path crates/pontoon-agent/Cargo.toml"
proxy := "--manifest-path crates/pontoon-proxy/Cargo.toml"

# Show help
default:
    @just --list

# Build the static release binary
build:
    cargo build -q --release --locked --target {{musl_target}}
    @ls -l {{bin}}

# Run every crate's tests
test:
    cargo test -q --locked
    cargo test -q --locked {{agent}}
    cargo test -q --locked {{proxy}}

# Check formatting and lints in every crate
lint:
    cargo fmt --check
    cargo fmt --check {{agent}}
    cargo fmt --check {{proxy}}
    cargo clippy -q --locked --all-targets -- -D warnings
    cargo clippy -q --locked --all-targets {{agent}} -- -D warnings
    cargo clippy -q --locked --all-targets {{proxy}} -- -D warnings

# Format every crate
fmt:
    cargo fmt
    cargo fmt {{agent}}
    cargo fmt {{proxy}}

# Run the real-VM tests of the example topologies, all or the named ones (needs KVM, QEMU and docker)
integration *names: build
    #!/usr/bin/env bash
    set -euo pipefail
    filters=()
    for n in {{names}}; do filters+=("${n//-/_}::"); done
    PONTOON_E2E=1 PONTOON_BIN={{bin}} cargo test -q --locked --test e2e -- --nocapture "${filters[@]}"

# Rewrite the golden files from what pontoon produces now, after an intended change
goldens:
    PONTOON_UPDATE_GOLDENS=1 cargo test -q --locked --test golden
    git status --short crates/pontoon/tests/golden

# Compatibility alias for the former example test command
examples *names: (integration names)
