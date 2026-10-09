set shell := ["bash", "-euo", "pipefail", "-c"]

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
