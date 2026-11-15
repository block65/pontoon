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

# Run example checks against real VMs, all or the named ones (needs KVM, docker, and each example's `network up` as root)
examples *names: build
    #!/usr/bin/env bash
    set -euo pipefail
    paths=()
    for n in {{names}}; do paths+=("examples/$n"); done
    PONTOON_BIN={{bin}} uv run pytest -v "${paths[@]:-examples}"

# Rewrite the golden files from what pontoon produces now, after an intended change
goldens:
    PONTOON_UPDATE_GOLDENS=1 cargo test -q --locked --test golden
    git status --short crates/pontoon/tests/golden
