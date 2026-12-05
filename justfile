set shell := ["bash", "-euo", "pipefail", "-c"]

# One static binary, so it runs on hosts with no libc to match.
musl_target := arch() + "-unknown-linux-musl"
bin := justfile_directory() / "target" / musl_target / "release" / "pontoon"
agent := "--manifest-path crates/pontoon-agent/Cargo.toml"
proxy := "--manifest-path crates/pontoon-proxy/Cargo.toml"
proto := "--manifest-path crates/pontoon-proxy/proto/Cargo.toml"
ui := "--manifest-path crates/pontoon-proxy-ui/Cargo.toml"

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
    cargo test -q {{proto}}
    cargo test -q --locked {{ui}} --features ssr

# Check formatting and lints in every crate
lint:
    cargo fmt --check
    cargo fmt --check {{agent}}
    cargo fmt --check {{proxy}}
    cargo fmt --check {{proto}}
    cargo fmt --check {{ui}}
    cargo clippy -q --locked --all-targets -- -D warnings
    cargo clippy -q --locked --all-targets {{agent}} -- -D warnings
    cargo clippy -q --locked --all-targets {{proxy}} -- -D warnings
    cargo clippy -q --all-targets {{proto}} -- -D warnings
    cargo clippy -q --locked --all-targets {{ui}} --features ssr -- -D warnings
    cargo clippy -q --locked --lib {{ui}} --features hydrate --target wasm32-unknown-unknown -- -D warnings

# Format every crate
fmt:
    cargo fmt
    cargo fmt {{agent}}
    cargo fmt {{proxy}}
    cargo fmt {{proto}}
    cargo fmt {{ui}}

# Serve the proxy's web UI on the host (needs cargo-leptos and the wasm32-unknown-unknown target)
proxy-ui:
    cd crates/pontoon-proxy-ui && cargo leptos serve --release

# Run the real-VM tests of the example topologies, all or the named ones (needs KVM, QEMU and docker)
integration *names: build
    #!/usr/bin/env bash
    set -euo pipefail
    filters=()
    for n in {{names}}; do filters+=("${n//-/_}::"); done
    PONTOON_E2E=1 PONTOON_BIN={{bin}} cargo test -q --locked --test e2e -- --nocapture "${filters[@]}"

# Run the load tests of the built-in egress gateway (L1 to L8), all or the named ones, e.g. `just e2e-load l5` (needs KVM, QEMU and docker; passt for L8)
e2e-load *names: build
    #!/usr/bin/env bash
    set -euo pipefail
    filters=()
    for n in {{names}}; do filters+=("egress_load::${n}_"); done
    [ ${#filters[@]} -gt 0 ] || filters=("egress_load::")
    PONTOON_E2E=1 PONTOON_BIN={{bin}} cargo test -q --locked --test e2e -- --ignored --nocapture --test-threads 1 "${filters[@]}"

# Pack the load tests for a host with neither cargo nor docker: the static binaries, the example with its built images, and the kernel
e2e-load-kit: build
    #!/usr/bin/env bash
    set -euo pipefail
    kit={{justfile_directory()}}/target/egress-load-kit
    rm -rf "$kit" "$kit.tar.gz"
    mkdir -p "$kit/bin" "$kit/examples" "$kit/target/examples"
    tests=$(cargo test -q --locked --no-run --test e2e --target {{musl_target}} --message-format=json \
        | sed -n 's/.*"executable":"\([^"]*\/e2e-[^"]*\)".*/\1/p' | tail -1)
    cp {{bin}} "$kit/bin/pontoon"
    cp "$tests" "$kit/bin/e2e"
    (cd examples/egress-load && {{bin}} build)
    kernel=$(cd examples/egress-load && {{bin}} config | sed -n 's/.*"kernel": *"\([^"]*\)".*/\1/p' | head -1)
    [ -f "$kernel" ] || (cd examples/egress-load && {{bin}} build-kernel)
    # The kernel keeps its place in the cache, which the run names as XDG_CACHE_HOME.
    key=$(basename "$(dirname "$kernel")")
    mkdir -p "$kit/cache/pontoon/kernel/$key"
    cp "$kernel" "$kit/cache/pontoon/kernel/$key/"
    cp -r examples/egress-load "$kit/examples/"
    cp -r target/examples/egress-load "$kit/target/examples/"
    rm -rf "$kit/target/examples/egress-load/check-logs"
    cp crates/pontoon/tests/e2e/egress-load-kit.sh "$kit/run.sh"
    tar -C "$(dirname "$kit")" -czf "$kit.tar.gz" "$(basename "$kit")"
    ls -l "$kit.tar.gz"
    sha256sum "$kit.tar.gz"

# Rewrite the golden files from what pontoon produces now, after an intended change
goldens:
    PONTOON_UPDATE_GOLDENS=1 cargo test -q --locked --test golden
    git status --short crates/pontoon/tests/golden

# Compatibility alias for the former example test command
examples *names: (integration names)
