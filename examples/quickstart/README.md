# Quickstart

A two-VM topology: a `router` and a `web` server behind it. Also a test
fixture: `test_quickstart.py` checks it end to end.

```
          lan                                          wan
web 10.10.0.80 ── bridge ─┬─ 10.10.0.1 router 10.10.1.1 ── bridge ── host 10.10.1.254
 default via 10.10.0.1    └─ host 10.10.0.254  eth0      eth1 MASQUERADE
```

Both VMs have 64 MB. Pontoon gives router its two addresses and nothing more;
the forwarding and NAT are router's own, from its `router` layer. That layer's
start script, run through `svc.pre`, turns on `net.ipv4.ip_forward` and adds
`iptables -t nat -A POSTROUTING -o "$WAN_IFACE" -j MASQUERADE`, with
`WAN_IFACE: eth1` from router's `environment`. web's `gateway` gives it the
default route, so anything off the LAN leaves through router with router's WAN
address. The host holds an address on both bridges, so it reaches web directly
on the LAN.

The examples share the kernel built in `../single/vm/build/`.

## Run

```sh
cd examples/quickstart
pontoon build-kernel       # one-time, into ../single/vm/build/, shared
pontoon build              # build per-VM initrds
sudo pontoon network up    # both bridges and the three TAPs
pontoon up                 # web launches once router is up (depends_on)
pontoon ps
curl http://10.10.0.80/
```

`pontoon up` blocks until web's healthcheck on `http://127.0.0.1/` passes.

## Check

From the repository root, with the network up as in Run:

```sh
just examples quickstart
```

The check runs the example as project `quickstart`. It asserts:

- both VMs run and web is healthy;
- `pontoon up` reported router ready before it launched web's tier;
- each VM holds exactly its addresses;
- web's default route is via router;
- router has `ip_forward` 1 and the MASQUERADE rule on eth1;
- HTTP from the host reaches web, with a token written into web that boot;
- web's connection to the host's WAN address raises the rule's packet counter
  and shows in router's conntrack table rewritten to router's WAN address;
  when the host firewall lets it through, the host sees it from router's
  address, never web's;
- `pontoon doctor` passes both VMs at 64 MB.

## Tear down

```sh
pontoon down
sudo pontoon network down
```
