# Egress

One VM whose network reaches the internet, NATed, through the network's
`.254`: passt, run by the network's switch, which maps each connection onto
an ordinary socket of the user pontoon runs as. No host privilege, bridge
or iptables rule is involved.

```
uplink 10.20.12.0/24 (egress: true)
egress-client .10 ── switch ── .254 passt ── host sockets ── internet
 default via .254              DNS on .254 → the host's resolver
 nameserver .254               private, host and LAN destinations: dropped
```

The switch sends passt only frames addressed to it, of which IPv4 for public
destinations and DNS to `.254`. So the client reaches public addresses and
resolves names as the host does (VPN split DNS included), but not the host's
loopback, its own addresses or its LAN. See the README's Internet egress.

The client's image names `.254` as its resolver in its own
`/etc/resolv.conf` (from `layers/client/etc/`): pontoon configures no DNS in
the guest. The e2e test for this example needs the host to reach the
internet.

## Run

```sh
cd examples/egress
pontoon build-kernel                 # one-time, into ../../target/examples/kernel/, shared
pontoon build
pontoon up
pontoon exec egress-client "curl -sSI https://example.com/ | head -1"    # through passt
pontoon exec egress-client "curl -sS --max-time 3 http://192.168.1.1/"   # times out: denied
pontoon ps                           # the uplink's switch pid and its gateway (passt) pid
```
