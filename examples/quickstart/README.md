# Quickstart

A two-VM topology: a `router` and a `web` server behind it. Also a test
fixture: [quickstart.rs](../../crates/pontoon/tests/e2e/quickstart.rs) checks it end to end.

```
          lan                                          wan
web 10.10.0.80 ── sockets ── 10.10.0.1 router 10.10.1.1 (no other VM on wan)
 default via 10.10.0.1         eth0      eth1 MASQUERADE
```

Both VMs have 64 MB. Pontoon gives router its two addresses and nothing more;
the forwarding and NAT are router's own, from its `router` layer. That layer's
start script, run through `svc.pre`, turns on `net.ipv4.ip_forward` and adds
`iptables -t nat -A POSTROUTING -o "$WAN_IFACE" -j MASQUERADE`, with
`WAN_IFACE: eth1` from router's `environment`. web's `gateway` gives it the
default route, so anything off the LAN leaves through router with router's WAN
address. Nothing else is on wan, so that traffic goes nowhere until wan has
`egress: true` and router's wan attachment takes the subnet's `.254` as its
`gateway` (see the README's Internet egress). The host has no address on
either network and cannot reach web over IP; `pontoon exec` reaches both VMs.

The examples boot the kernel pontoon shares between every project that names none, in `~/.cache/pontoon/kernel/`.

## Run

```sh
cd examples/quickstart
pontoon build-kernel       # one-time, into ~/.cache/pontoon/kernel/, shared
pontoon build              # build per-VM initrds
pontoon up                 # web launches once router is up (depends_on)
pontoon ps
pontoon exec router "wget -qO- http://10.10.0.80/"
```

`pontoon up` blocks until web's healthcheck on `http://127.0.0.1/` passes.

## Integration tests

This topology is used by [the integration suite](../../crates/pontoon/tests/e2e/README.md).
Run `just integration quickstart` from the repository root.

## Tear down

```sh
pontoon down
```
