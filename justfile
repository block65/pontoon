set shell := ["bash", "-euo", "pipefail", "-c"]

# Show help
default:
    @just --list

# Run tests
test:
    uv run pytest -v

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
