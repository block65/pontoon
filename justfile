set shell := ["bash", "-euo", "pipefail", "-c"]

COMPOSE := "examples/example/pontoon.yml"

# Show help
default:
    @just --list

# Build per-VM initrds from layer definitions
build:
    pontoon --compose {{ COMPOSE }} build

# Build kernel image (one-time, cached)
build-kernel:
    #!/usr/bin/env bash
    set -euo pipefail
    mkdir -p profiles/example/vm/build
    if [[ -f "profiles/example/vm/build/vmlinuz" ]]; then
        echo "using cached kernel"
        exit 0
    fi
    docker build \
        -f vm/kernel/Dockerfile \
        --output type=local,dest=profiles/example/vm/build \
        vm/kernel/

# One-time host network setup (requires root)
setup-net:
    sudo pontoon --compose {{ COMPOSE }} setup-net

# Remove host bridges and TAPs (requires root)
teardown-net:
    sudo pontoon --compose {{ COMPOSE }} teardown-net

# Start the range
up:
    pontoon --compose {{ COMPOSE }} up

# Stop and clean up
down:
    pontoon --compose {{ COMPOSE }} down

# Show VM status
status:
    pontoon --compose {{ COMPOSE }} status

# Tail VM console log
logs vm='attacker':
    pontoon --compose {{ COMPOSE }} logs {{ vm }}

# Follow VM log in real time
tail vm='attacker':
    tail -f /tmp/pontoon/{{ vm }}.log

# Connect to VM serial console (interactive)
shell vm='attacker':
    pontoon --compose {{ COMPOSE }} console {{ vm }}

# Open live tmux dashboard
watch:
    pontoon --compose {{ COMPOSE }} watch

# Start MCP stdio server
mcp:
    pontoon --compose {{ COMPOSE }} mcp

# Run tests
test:
    pytest -v

# Install in editable mode
install:
    pip install -e '.[dev]'

# List initrd contents for a VM
check-initrd vm='attacker':
    zcat "profiles/example/vm/build/initrd-{{ vm }}.gz" | cpio -tv --quiet 2>/dev/null | sort
