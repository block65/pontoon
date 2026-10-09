set shell := ["bash", "-euo", "pipefail", "-c"]

# The Rust port is one static binary, so it runs on hosts with no libc to match.
musl_target := arch() + "-unknown-linux-musl"
rs_bin := justfile_directory() / "target" / musl_target / "release" / "pontoon"

# Show help
default:
    @just --list

# Run tests
test:
    uv run pytest -v

# Run example checks against real VMs, all or the named ones (needs KVM, docker, and each example's `network up` as root)
examples *names:
    #!/usr/bin/env bash
    set -euo pipefail
    paths=()
    for n in {{names}}; do paths+=("examples/$n"); done
    uv run pytest -v "${paths[@]:-examples}"

# Build the Rust port's static release binary
build-rs:
    cargo build -q --release --locked --target {{musl_target}}
    @ls -l {{rs_bin}}

# Run the Rust port's tests
test-rs:
    cargo test -q --locked

# Run example checks with the Rust port taking the subcommands in `rs` (a comma list, or all), Python the rest
examples-rs rs="config" *names: build-rs
    PONTOON_BIN={{rs_bin}} PONTOON_RS={{rs}} just examples {{names}}

# Re-record the Rust port's golden files from the Python implementation
goldens:
    uv run python crates/pontoon/tests/golden/generate.py

# Sync dev environment
install:
    uv sync --extra dev

# Install pontoon as a global tool
install-tool:
    uv tool install --editable .

# Lint and format check
lint:
    uvx ruff check .
    uvx ruff format --check .

# Apply formatter
fmt:
    uvx ruff format .
    uvx ruff check --fix .
