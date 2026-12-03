# Shared egress

Claude Code runs in a VM with read-only input data and a writable reports
directory, and reaches the network only through an intercepting proxy it
shares with every other consumer on the host. The
consumer VM never holds the credential: it sends a sentinel the proxy
replaces with the token its profile binds. Everything is defined in the
host's global configuration; the analysed directories hold no pontoon files.

[config.yml](config.yml) defines two projects:

- `shared-egress` exports `http`, an `http-proxy` served by its `proxy`
  service. It runs as one instance, `shared-egress`, for no directory.
- `claude-analysis` attaches its `default` VM to that export. A directory
  pattern maps every directory under
  `~/analyses/` to its own instance, `analysis-<dir>`, with that
  directory's `data` and `reports` as its inputs.

The export defines one credential, `claude-token`, bound to the
`Authorization` header of requests to `api.anthropic.com:443`. The `personal`
profile grants the export and binds that credential to a keychain secret.
Store the item once:

```sh
secret-tool store --label='pontoon claude token' \
  application pontoon account default credential claude-subscription
```

## What pontoon provides

Each consumer VM gets its own port on the export's segment, an isolated
network between it and the proxy alone. The switch pontoon runs for the
segment passes a consumer only its own MAC and address, and only ARP for the
proxy and TCP to the proxy's port; consumers cannot reach each other, the
proxy's other ports, or anything over IPv6. The proxy VM's `wan` network is
the only route out; its egress gateway reaches the internet and denies the
host's own addresses and private ranges.

The attachment's outputs fill the consumer's environment at each launch:
`url` is the proxy, `ca_bundle_path` is the proxy CA's certificate in the
VM's share, and `sentinel` is a value generated for this launch and this
binding. The proxy guards the token, not where the VM goes: it forwards
every request as sent, over TLS it verifies upstream, and replaces the
sentinel with the token only on a request from the attachment it was
generated for, to `api.anthropic.com:443`, in the `Authorization` header. A
request without the sentinel, such as Claude Code's connectivity check, goes
upstream unchanged. The sentinel headed anywhere else, or anywhere else in a
request's headers or URL, would carry the token where it is not bound: that
request is refused and logged. Bodies are not scanned. What the proxy can
reach is the `wan` network's concern; that includes the proxy VM itself, by
its own address or `127.0.0.1`. The proxy resolves names through
`PROXY_NAMESERVER` in the proxy service's environment, else through `wan`'s
`.254`, which pontoon names as its `net.dns` and which forwards them to the
host's own resolver.

The proxy binary is not configured anywhere: the stdlib `http-proxy` layer
names it, and `pontoon build` builds it from the source pontoon carries. The
proxy creates its CA on first start in
`$XDG_STATE_HOME/pontoon/shared-egress/exports/http/ca/`, mounted into the
proxy VM alone; consumers get the certificate only. `pontoon -p
shared-egress down --purge` discards it, and the next start makes a new one.

The token is read from the keychain on each attachment, staged in locked
memory, and moved into the proxy VM's RAM. It is never written to a consumer,
the registry of attachments, a log, or `pontoon config` output.

## Build and run

Copy `config.yml` to `~/.config/pontoon/config.yml` (or merge it), change
the directory pattern to where the analyses are, and copy `layers/` beside
it. Then, once:

```sh
pontoon -p shared-egress build-kernel
pontoon -p shared-egress build
cd ~/analyses/q3 && pontoon build
```

Each analysis directory holds `data/` and `reports/`. From one:

```sh
cd ~/analyses/q3
pontoon up
pontoon exec default sh -lc 'cd "$PONTOON_PROJECT_DIR/reports" && claude -p "List the files under ../data without reading their contents"'
```

`pontoon up` starts `shared-egress` if it is not running, attaches the VM,
and launches it. A second analysis directory reuses the running proxy with
its own attachment. `pontoon console` opens the VM's console.

`pontoon down` in an analysis directory stops its VM and revokes its
attachment; the proxy keeps serving the others. Stopping the shared project
while consumers are attached is refused:

```sh
pontoon -p shared-egress down           # refused while consumers are attached
pontoon -p shared-egress down --force   # cuts them off
```

A consumer's next `pontoon up` starts the shared project again and gives it
back the attachment. A restarted proxy is given every live attachment back
before `pontoon restart` reports it ready; until then it refuses every
request.

## Inspect HTTP bodies

`PROXY_CAPTURE_BODIES` on the proxy service enables body capture, for every
consumer of the shared proxy at once. Its value is the number of bytes logged
from the start of each request and each response body, `-1` for every byte;
unset or empty disables capture, and any other value stops the proxy from
starting. Bytes past the limit are still forwarded, only not logged. With
capture on, their bodies land in the shared
project's log, kept after `down` unless `--purge`. Each JSON
event names the attachment it belongs to, `<instance>.<service>.<attachment>`,
and the consumer instance, and carries a `flow_id` and a `direction`
(`request` or `response`). `proxy body chunk` contains a zero-based
`sequence` and `body_hex`. `proxy body end` reports `complete`, `error`, or
`interrupted`, the body's total `bytes`, and `truncated` when the limit kept
some of them out of the log; a missing completion event must not be treated
as a complete body. `proxy denied` records each refusal with its reason.

Save the proxy log in a private file:

```sh
umask 077
pontoon -p shared-egress logs proxy --lines 100000 > proxy.log
```

Decode request body 1 of the `analysis-q3` instance:

```sh
jq -Rr 'fromjson? | .fields
  | select(.consumer == "analysis-q3" and .flow_id == 1 and .direction == "request")
  | .body_hex // empty' proxy.log | tr -d '\n' | xxd -r -p
```

Flow IDs are the proxy's and restart with it. This example disables Claude
request compression. Captures hold the data sent to the provider; store them
with the same care as the original export. Authorization headers, other
headers, trailers and query strings are not recorded.

## Testing

The `shared_egress` module of the [integration suite](../../crates/pontoon/tests/e2e/README.md)
runs this topology's shared project and two consumers against a local HTTPS
upstream instead of `api.anthropic.com`.
