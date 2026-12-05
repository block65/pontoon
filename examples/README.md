# Runnable VM examples

These directories contain `pontoon.yml` topologies and their guest layers.
Each maintained `pontoon.yml` declares the project JSON Schema through a YAML
language-server comment, so an editor checks it as pontoon does. The
configuration design is in
[docs/design/configuration](../docs/design/configuration/README.md), and its
[JSON Schemas](../schemas/README.md) cover every field pontoon reads.

| Example | Purpose |
|---|---|
| `single` | One VM and basic lifecycle checks |
| `quickstart` | Two-VM topology |
| `app-db` | Application and database |
| `cache-cluster` | Cache cluster |
| `nat-office` | A VM routing an office network out through another (NAT in the guest) |
| `egress` | One VM on an `egress: true` network: public IPv4 and host-resolved DNS through the switch's gateway, the host denied |
| `egress-load` | Three VMs behind one egress gateway, with the guest scripts of the gateway's load tests (`just e2e-load`) |
| `debian` | One VM on `debian:trixie-slim`: the stdlib init on Debian's own userland, no busybox, egress, a seeded volume and a guest reset ending QEMU |
| `github-runner` | The stdlib `github-runner` layer with a stand-in `run.sh`: an ephemeral runner whose exit ends its VM, on a scratch disk |
| `two-sites` | Networks joined through routers |
| `shared-egress` | Global `config.yml`: Claude Code consumers sharing one intercepting proxy, each with its own isolated attachment, sentinel and credential |
| `agent-sandbox` | Existing nginx/firewall isolation fixture with a simulated internet VM |

`agent-sandbox` predates global configuration and pontoon's own HTTP proxy,
and uses neither. Its README documents its topology and checks.

## Integration tests

The [integration suite](../crates/pontoon/tests/e2e/README.md) tests Pontoon using these
topologies. It is the `e2e` cargo test target in `crates/pontoon/tests/e2e/`.
Run `just integration` for all topologies or `just integration two-sites` for one.

## Superseded prototype

The previous Claude prototype and its generated artifacts are archived under
the repository’s ignored `.local/superseded-composition/` directory. Its saved
configurations retain historical paths and require adjustment before reuse.

## Build output

Each topology sets `build.directory` to `target/examples/<name>/` at the
repository root. They boot the kernel every project that names none shares, in `~/.cache/pontoon/kernel/`.
