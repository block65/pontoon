set shell := ["bash", "-euo", "pipefail", "-c"]

# Show help
default:
    @just --list

# Run tests
test:
    pytest -v

# Install in editable mode
install:
    pip install -e '.[dev]' --break-system-packages
