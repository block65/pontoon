# Nat-office

A client on an office LAN that the host has no address on, a router that
forwards and masquerades, and a server on the WAN. Also a test fixture:
[nat_office.rs](../../crates/pontoon/tests/e2e/nat_office.rs) checks it end to end.

```
                 lan                                     wan
client 10.20.3.10 ── sockets ── 10.20.3.1 router 10.20.4.1 ── sockets ── inet 10.20.4.10 (httpd :80)
 default via 10.20.3.1           eth0      eth1 MASQUERADE
```

All three VMs have 64 MB. Pontoon gives router its two addresses and nothing
more; the forwarding and NAT are router's own, from its `router` layer. That
layer's start script, run through `svc.pre` before router's healthcheck can
pass, turns on `net.ipv4.ip_forward` and adds
`iptables -t nat -A POSTROUTING -o "$WAN_IFACE" -j MASQUERADE`, with
`WAN_IFACE: eth1` from router's `environment`. client's `gateway` gives it the
default route. inet has no gateway and no route to the LAN, so
its replies reach client only because router rewrote the request's source.
router captures both its networks and inet its one (`capture: true`).

The examples boot the kernel pontoon shares between every project that names none, in `~/.cache/pontoon/kernel/`.

## Run

```sh
cd examples/nat-office
pontoon build-kernel                    # one-time, into ~/.cache/pontoon/kernel/, shared
pontoon build
pontoon up
pontoon exec client "wget -qO- http://10.20.4.10/"
pontoon exec router "iptables -t nat -L POSTROUTING -v -n"   # the rule's counters
tcpdump -r ~/.local/state/pontoon/nat-office/inet/wan.pcap -n tcp port 80   # sources are 10.20.4.1, never 10.20.3.10
```

## Integration tests

This topology is used by [the integration suite](../../crates/pontoon/tests/e2e/README.md).
Run `just integration nat-office` from the repository root.

## What client can reach

| From client | Reachable | How |
|---|---|---|
| router 10.20.3.1 | yes | same LAN |
| inet 10.20.4.10 | yes | via router, source rewritten to 10.20.4.1 |
| the host, at any address | no | the host has no address on either network, and router has no route beyond the WAN |
| anything over IPv6 beyond the LAN | no | router does not forward IPv6 |

The host cannot reach client, or any VM here, over IP: it has no address or
route on either network.

This changes if the WAN is made a host network (`host: true`): the host then
holds 10.20.4.254 on it, and every VM on the WAN, router included, reaches
every service the host binds to 0.0.0.0 there. Root in such a VM could also
add a route via 10.20.4.254 to the host's other addresses. client is one step
from that: root on router. `internal: true` on a host network keeps the host's
address off it.

## Tear down

```sh
pontoon down
```
