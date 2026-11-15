# Two-sites

Two LAN sites joined by a point-to-point link, routed between them with static
routes and no NAT, and an upstream network that only site A's router reaches
and masquerades onto. site B's router filters statefully: it lets one
connection in from site A, app-a to db-b's postgres, passes its replies, and
drops and counts everything else, including any connection site B starts
towards site A. Also a test fixture:
[two_sites.rs](../../crates/pontoon/tests/e2e/two_sites.rs) checks it end to end.

```
          up 10.20.5.0/24
 inet .10 ──── sockets ─── .1 eth2
                                router-a eth1 .1 ── p2p 10.20.8.0/30 ── .2 eth0 router-b
 app-a .10 ─── sockets ─── .1 eth0      (link: socketpair)                        eth1 .1 ── switch ─┬─ db-b .10 (postgres :5432)
          site-a 10.20.6.0/24                                               site-b 10.20.7.0/24     └─ svc-b .20 (httpd :80)

 router-a: MASQUERADE out eth2 only        router-b: ACCEPT established; NEW 10.20.6.10 → 10.20.7.10:5432; DROP the rest, both ways
```

| VM | Networks (eth0, eth1, ...) | Memory | Routes |
|---|---|---|---|
| inet | up 10.20.5.10 | 64m | connected only |
| router-a | site-a 10.20.6.1, p2p 10.20.8.1, up 10.20.5.1 | 64m | 10.20.7.0/24 via 10.20.8.2 |
| app-a | site-a 10.20.6.10 | 64m | default via 10.20.6.1 |
| router-b | p2p 10.20.8.2, site-b 10.20.7.1 | 64m | 10.20.6.0/24 via 10.20.8.1 |
| db-b | site-b 10.20.7.10 | 128m | default via 10.20.7.1 |
| svc-b | site-b 10.20.7.20 | 64m | default via 10.20.7.1 |

Pontoon gives each VM its addresses, its default route from `gateway` and the
routers' static routes from `net.route`, and joins the two routers with a link
network. Everything else is in the routers' own layers, run through `svc.pre`
before their healthchecks can pass:

- `router-a` turns on forwarding and masquerades whatever leaves `UP_IFACE`
  (eth2). Traffic to site B leaves on p2p and keeps its source.
- `router-b` turns on forwarding, has no NAT, and filters statefully with
  conntrack: packets of a connection it already let through pass, a new
  connection in on `SITE_A_IFACE` (eth0) passes only if an `SRC>DST:PORT`
  entry in `ALLOW_TCP` names it, and two DROPs, one for each direction, take
  the rest. Site B cannot start a connection into site A: its first packet is
  not a reply and meets the DROP out of eth0. Both counters show in
  `iptables -L FORWARD -v`.

The host has no address on any of the networks. The sites are
`internal: true`, which matters only with `host: true`, where it keeps the
host's address off their bridges. p2p is a link network, a socketpair
pontoon makes when it launches the two routers, one end handed to each QEMU,
with no socket file. inet has no route to
either site, so its replies reach app-a only because router-a rewrote the
source. Postgres takes `POSTGRES_*` from db-b's environment and app-a's libpq
takes `PG*` from its own, both from `.env` beside `pontoon.yml`.

The examples boot the kernel pontoon shares between every project that names none, in `~/.cache/pontoon/kernel/`.

## Run

```sh
cd examples/two-sites
pontoon build-kernel                    # one-time, into ~/.cache/pontoon/kernel/, shared
pontoon build
pontoon up
pontoon exec app-a "psql -tAc 'select inet_client_addr()'"     # 10.20.6.10: no NAT between the sites
pontoon exec app-a "wget -T 2 -qO- http://10.20.7.20/"          # dropped at router-b
pontoon exec router-b "iptables -L FORWARD -v -n"               # the DROP's counter rises
pontoon exec db-b "wget -T 2 -qO- http://10.20.6.10/"           # site B starts nothing into site A
pontoon exec app-a "wget -qO- http://10.20.5.10/"               # via router-a's NAT
tcpdump -r ~/.local/state/pontoon/two-sites/inet/up.pcap -n tcp port 80          # sources are 10.20.5.1, never 10.20.6.10
tcpdump -r ~/.local/state/pontoon/two-sites/router-b/p2p.pcap -n tcp port 5432   # sources are 10.20.6.10
```

## Integration tests

This topology is used by [the integration suite](../../crates/pontoon/tests/e2e/README.md).
Run `just integration two-sites` from the repository root.

## Tear down

```sh
pontoon down
```
