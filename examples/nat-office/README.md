# Nat-office

A client on an office LAN that the host has no address on, a router that
forwards and masquerades, and a server on the WAN. Also a test fixture:
`test_nat_office.py` checks it end to end.

```
                 lan (internal: no host address)       wan
client 10.20.3.10 ── bridge ── 10.20.3.1 router 10.20.4.1 ── bridge ─┬─ inet 10.20.4.10 (httpd :80)
 default via 10.20.3.1          eth0      eth1 MASQUERADE            └─ host 10.20.4.254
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

The examples share the kernel built in `../single/vm/build/`.

## Run

```sh
cd examples/nat-office
pontoon build-kernel                    # one-time, into ../single/vm/build/, shared
pontoon build
sudo pontoon network up    # both bridges and the four TAPs; no host address on lan
pontoon up
pontoon exec client "wget -qO- http://10.20.4.10/"
pontoon exec router "iptables -t nat -L POSTROUTING -v -n"   # the rule's counters
tcpdump -r ~/.local/state/pontoon/nat-office/inet/wan.pcap -n tcp port 80   # sources are 10.20.4.1, never 10.20.3.10
```

## Check

From the repository root, with the network up as in Run:

```sh
just examples nat-office
```

The check runs the example as project `nat-office` with vsock CIDs from 120. It
asserts:

- each VM is healthy and holds exactly its addresses;
- client's routes are its LAN and a default via router, and router and inet
  have no default route; inet has no route to the LAN;
- router has `ip_forward` 1, IPv6 forwarding 0, and the MASQUERADE rule on
  eth1;
- router's kernel has `/proc/net/nf_conntrack`, and iptables and ip6tables
  load the conntrack, state, limit, recent, multiport, comment and addrtype
  matches and the LOG and REJECT targets a stateful firewall such as ufw uses;
- client fetches a token written into inet that boot, through router, while
  the rule's packet counter rises; router's LAN pcap holds the request from
  client's address and MAC, router's WAN and inet's pcaps hold it from
  router's WAN address and MAC, and client's address appears in no IPv4 frame
  on the WAN;
- with forwarding off in router, client reaches neither inet nor the host;
  turned back on, it reaches inet again;
- the LAN bridge and its TAPs hold no host address, IPv4 or IPv6, and have
  IPv6 off; the host's route to client leaves by neither of the example's
  bridges;
- each VM keeps at least 15 MB available after the checks' traffic.

## What client can reach

| From client | Reachable | How |
|---|---|---|
| router 10.20.3.1 | yes | same LAN |
| inet 10.20.4.10 | yes | via router, source rewritten to 10.20.4.1 |
| host 10.20.4.254 (WAN bridge) | yes | via router only; the host sees 10.20.4.1 |
| any other host address (uplink, docker, other bridges) | no | router has no route; checked against every host IPv4 address |
| the host on the LAN | no | the host has no address there, IPv4 or IPv6 |
| anything over IPv6 beyond the LAN | no | router does not forward IPv6 |

The host cannot reach client: it has no address or route on the LAN.

Not contained, by design of a host-addressed network: every VM on the WAN,
router included, reaches every service the host binds to 0.0.0.0 at
10.20.4.254. Root in such a VM could also add a route via 10.20.4.254 to the
host's other addresses, and to whatever the host forwards to when its own
`ip_forward` is on; that follows from the host accepting traffic for any of its
addresses on any interface, and the check does not try it. client is one step
from that: root on router. Mark the WAN `internal: true` as well when the host
must stay out of reach.

## Tear down

```sh
pontoon down
sudo pontoon network down
```
