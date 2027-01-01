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

## Read requests as they happen

The proxy tells its clients about the requests passing through it over its
own protocol: a socket on which a client lists the requests, fetches their
bodies, and is sent every change. `PROXY_FLOWS_LISTEN` on the proxy service
serves it on a port of the proxy VM's loopback, and `ports` publishes that
port on the host's loopback:

```yaml
    services:
      proxy:
        memory: 128m
        ports: ["3130"]
        environment:
          PROXY_FLOWS_LISTEN: "127.0.0.1:3130"
          PROXY_CAPTURE_BODIES: "-1"
```

A flow is one request and what became of it: its consumer, method, URL,
status, sizes, timings and headers, and, while `PROXY_CAPTURE_BODIES` is
set, its whole bodies, whatever the limit it sets for the log. A refused request is a flow with its reason and
without its headers. Three clients read them.

`pontoon flows` prints them:

```sh
pontoon -p shared-egress flows                 # every flow held, oldest first
pontoon -p shared-egress flows --follow        # those, then each as it ends
pontoon -p shared-egress flows 12              # flow 12 with its headers
pontoon -p shared-egress flows 12 response     # its response body, as sent
pontoon -p shared-egress flows --json          # as JSON; with --follow, a line each
```

`pontoon -p shared-egress mcp` serves them to an MCP client as `proxy_flows`
(the most recent, optionally one consumer's) and `proxy_flow` (one, with its
headers and optionally a body).

The web UI is a server on the host that reads the protocol and serves a page:

```sh
just proxy-ui            # http://127.0.0.1:3129/, reading 127.0.0.1:3130
```

Each row of the page is a flow. A row is added when the request starts and
changes as the response arrives, without a reload. Selecting a row shows the
request's and the response's headers and bodies. A body is shown as text or
JSON when it is either, decoded from gzip, deflate or Brotli, and as a hex
dump otherwise. A response still streaming, such as a model's server-sent
events, grows in place. The filter matches consumer, method, URL and status.
The address of the page names the selected flow, so it can be reloaded or
kept as a link. `just proxy-ui` needs `cargo-leptos` and the
`wasm32-unknown-unknown` target; `PONTOON_PROXY_FLOWS` and `LEPTOS_SITE_ADDR`
name other addresses.

The proxy holds the flows in memory and writes none of them to disk: at most
`PROXY_FLOWS_MEMORY_MB` mebibytes (16 by default, 8 at least) of headers and
bodies, and the first 2 MiB of each body. The oldest flows are dropped first,
and a restart of the proxy starts empty. The proxy VM's `memory` must have
room for that amount. The clients hold nothing.

A header in which the proxy replaced a sentinel is shown as
`(credential <binding>, held by the proxy)`: a flow holds neither the
credential nor the sentinel sent in its place. Every other header, the query
string and the bodies are as sent, so the flows expose whatever credentials
the consumers send themselves and whatever an upstream returns.

Neither the protocol nor the page has a login. `ports` publishes the protocol
on `127.0.0.1` by default, where every user of the host can connect to it; a
`host_ip` of `0.0.0.0` would publish it to the network. Consumers cannot
reach it: it listens on the proxy VM's loopback, which the export's segment
does not reach, and the proxy refuses to connect to it on a consumer's
behalf. It only reads. The page is served only to a browser that names it by
IP address or as `localhost`.

The protocol is frames of a big-endian `u32` length and one protobuf message,
defined with a blocking client in `crates/pontoon-proxy/proto`. A client
sends `Hello` with the protocol's version first; the proxy refuses another
version. After `Subscribe`, the proxy sends an event for every change.

## Keep an access log

The flows above are held in memory and the log rotates. For a history that
outlives the proxy, set `access_log` on the export, for every consumer, or on a
profile's grant in `config.yml`, for the consumers that profile selects:

```yaml
profiles:
  personal:
    attachments:
      shared-egress.http:
        access_log: {bodies: true, max_age_days: 365, max_size: 200g}
```

The proxy then writes each of those consumers' requests to
`$XDG_STATE_HOME/pontoon/shared-egress/logs/access-http/`, the one folder of
the host its VM sees, in one file per attachment and UTC day:

```bash
cd ~/.local/state/pontoon/shared-egress/logs/access-http
jq -c 'select(.event == "request") | [.flow, .method, .host, .path]' \
  analysis-q3.default.outbound.2026-12-30.jsonl
jq -r 'select(.event == "body" and .body == "request") | .file' \
  analysis-q3.default.outbound.2026-12-30.jsonl
```

Each body logged is a file of its bytes as they passed, in
`analysis-q3.default.outbound.2026-12-30.bodies/`; the `file` of its `body`
event is its path from the log folder. A logged consumer's request is refused with 503 when it cannot be logged, and
such a consumer cannot set `intercept` once its bodies are logged. See
[Access log](../../README.md#access-log) for the policy's keys and retention.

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
headers, trailers and query strings are not recorded in the log; the
[flows](#read-requests-as-they-happen) hold headers and query strings in
memory.

## Testing

The `shared_egress` module of the [integration suite](../../crates/pontoon/tests/e2e/README.md)
runs this topology's shared project and two consumers against a local HTTPS
upstream instead of `api.anthropic.com`.
