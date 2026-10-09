# Two-sites

Two LAN sites joined by a point-to-point link, routed between them with static
routes and no NAT, and an upstream network that only site A's router reaches
and masquerades onto. site B's router filters statefully: it lets one
connection in from site A, app-a to db-b's postgres, passes its replies, and
drops and counts everything else, including any connection site B starts
towards site A. Also a test fixture:
`test_two_sites.py` checks it end to end.

```
          up 10.20.5.0/24 (host .254)
 inet .10 ──── bridge ──── .1 eth2
                                router-a eth1 .1 ── p2p 10.20.8.0/30 ── .2 eth0 router-b
 app-a .10 ─── bridge ──── .1 eth0      (link: Unix socket, no bridge)           eth1 .1 ── bridge ─┬─ db-b .10 (postgres :5432)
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

The sites are `internal: true`: the host holds no address on either bridge. The
host holds 10.20.5.254 on `up`. p2p is a link network, a Unix socket
between the two routers' QEMUs with no bridge, at `links/p2p.sock` in the
project's runtime directory; router-a is the first of the two in `services`, so
its QEMU listens and router-b's connects. inet has no route to
either site, so its replies reach app-a only because router-a rewrote the
source. Postgres takes `POSTGRES_*` from db-b's environment and app-a's libpq
takes `PG*` from its own, both from `.env` beside `pontoon.yml`.

The examples share the kernel built in `../single/vm/build/`.

## Run

```sh
cd examples/two-sites
pontoon build-kernel                    # one-time, into ../single/vm/build/, shared
pontoon build
sudo pontoon -p two-sites network up    # three bridges and their TAPs; no host address on the sites
pontoon up
pontoon exec app-a "psql -tAc 'select inet_client_addr()'"     # 10.20.6.10: no NAT between the sites
pontoon exec app-a "wget -T 2 -qO- http://10.20.7.20/"          # dropped at router-b
pontoon exec router-b "iptables -L FORWARD -v -n"               # the DROP's counter rises
pontoon exec db-b "wget -T 2 -qO- http://10.20.6.10/"           # site B starts nothing into site A
pontoon exec app-a "wget -qO- http://10.20.5.10/"               # via router-a's NAT
tcpdump -r ~/.local/state/pontoon/two-sites/inet/up.pcap -n tcp port 80          # sources are 10.20.5.1, never 10.20.6.10
tcpdump -r ~/.local/state/pontoon/two-sites/router-b/p2p.pcap -n tcp port 5432   # sources are 10.20.6.10
```

## Check

From the repository root, with the network up as in Run:

```sh
just examples two-sites
```

The check runs the example as project `two-sites` with vsock CIDs from 130. It
asserts:

- each VM was launched by this `up`, is healthy and holds exactly its addresses;
- every VM's IPv4 routes are exactly the connected, default and `net.route`
  routes `pontoon.yml` declares, and inet has no route to either site;
- both routers forward IPv4 and not IPv6; router-a's only NAT rule is the
  MASQUERADE out eth2, router-b has no NAT and exactly its established, allow
  and two drop rules;
- app-a reads a row written into db-b that boot, postgres's
  `inet_client_addr()` names app-a's own address, router-b's allow counter
  rises and router-a's MASQUERADE counter does not, and the p2p and db-b
  captures hold the connection from app-a's address;
- no frame on the link carries router-a's site-a or up address;
- app-a's request to svc-b:80 fails while db-b, on svc-b's own LAN, fetches
  it; router-b's DROP counter rises, its p2p capture holds the request and its
  site-b capture does not; a ping from app-a to db-b is dropped and counted too;
- the replies to app-a's query pass router-b by its RELATED,ESTABLISHED rule
  without meeting the DROP towards site A, while a connection db-b starts to
  app-a is dropped and counted by it and never leaves on p2p;
- app-a fetches a token from inet, router-a's MASQUERADE counter rises, the up
  captures hold the request from router-a's up address and MAC, and app-a's
  address appears in no IPv4 frame on up;
- router-a's QEMU, the link listener, launched before router-b's; the link is
  `links/p2p.sock` in the project's runtime directory, a socket of this user's
  with mode 0600 in 0700 directories; router-a's QEMU alone listens on it,
  with no connection waiting, and holds the one connection, whose other end is
  router-b's QEMU; neither router's QEMU listens on TCP, and no QEMU of the
  project listens on a non-loopback address;
- the site bridges and their TAPs hold no host address and have IPv6 off;
- `pontoon doctor` passes at the configured memory and each VM keeps at least
  15 MB available after the checks' traffic.

## Tear down

```sh
pontoon down
sudo pontoon -p two-sites network down
```
