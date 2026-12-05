# Egress

One VM whose network reaches the internet, NATed, through the network's
`.254`: the network's switch, which carries each connection on through an
ordinary socket of the user pontoon runs as. No host privilege, bridge,
iptables rule or other program is involved.

```
uplink 10.20.12.0/24 (egress: true)
egress-client .10 ── switch, as .254 ── host sockets ── internet
 default via .254         DNS on .254 → the host's resolver
 nameserver .254          private, host and LAN destinations: denied
```

The switch decides what each new connection may reach: public IPv4
destinations, and DNS at `.254`. So the client reaches public addresses and
resolves names as the host does (VPN split DNS included), but not the host's
loopback, its own addresses or its LAN: a connection to one of those is
answered as prohibited and fails at once. See the README's Internet egress.

The client's image names `.254` as its resolver in its own
`/etc/resolv.conf` (from `layers/client/etc/`): pontoon configures no DNS in
the guest. The e2e test for this example needs the host to reach the
internet.

## Run

```sh
cd examples/egress
pontoon build-kernel                 # one-time, into ~/.cache/pontoon/kernel/, shared
pontoon build
pontoon up
pontoon exec egress-client "curl -sSI https://example.com/ | head -1"    # through .254
pontoon exec egress-client "curl -sS --max-time 3 http://192.168.1.1/"   # fails at once: denied
pontoon ps                           # the uplink's switch pid, and "gateway: built in"
```
