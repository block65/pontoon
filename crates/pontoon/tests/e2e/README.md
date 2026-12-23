# Real-VM integration tests

The `e2e` test target drives the pontoon CLI against each topology in
`examples/`: it builds the example, brings it up, checks it through `pontoon`
commands, the guests and their packet captures, and takes it down. One module
per example; `harness.rs` holds the lifecycle and `pcap.rs` reads captures.
The load tests of the egress gateway are apart: see [egress-load](#egress-load).

```sh
just integration              # every example
just integration two-sites    # one or more by name
```

The tests need KVM, `/dev/vhost-vsock`, QEMU and Docker, and run only with
`PONTOON_E2E=1`, which `just integration` sets; under `just test`, or on a host
without them, each prints why it skipped and passes. `just integration` tests
the static release binary through `PONTOON_BIN`; without it the tests use the
crate's own build. No example needs `sudo`: none has a `host: true` network.

Each example runs as the project `pe2e-<directory>` (`pe2e-two-sites`), a name
no host's own project of that example has, with its own `XDG_RUNTIME_DIR`,
`XDG_STATE_HOME` and empty `XDG_CONFIG_HOME` under `/tmp` and a random
`PONTOON_CID_BASE`, so it touches no other pontoon project. The
examples run one at a time. A failing check does not stop the rest; the test
fails at the end with every failure. VM console and QEMU logs, and the
switches' logs, are copied to `target/examples/<example>/check-logs/`.

Every example also checks that `pontoon ps` reports each network's wiring as
the topology implies (a link, direct sockets, or a running switch) and that each
VM interface is a socket in its runtime directory, or on an egress network in
the network's ports directory.

## single

The VM runs and is healthy; `doctor` passes it at 64 MB; `eth0` holds exactly
`10.20.1.10/24`; `pontoon exec` round-trips as root and as `pontoon`, keeps
quoting, and reports the exit status; the console shell is `pontoon`'s, in its
home; the published port `127.0.0.1:47180` reaches the guest's web server, and
`ps` lists it; 20 MB streams through the agent without
its peak RSS passing 2 MB or it being replaced; `restart` reboots it healthy;
the 256 MB scratch disk at `/scratch` is ext4, and the `pontoon` user writes
96 MB to it, past the VM's RAM; `ps` reports a killed QEMU `exited` and
`start` brings it back; `pontoon mcp`
lists and runs `vm_exec`, `vm_cp` and `range_status`, by name and by address,
and refuses an unknown VM and a source outside the project directory; the
`home` volume at `/home/pontoon` is a 0700 directory of the host user's in the
state directory, seeded with the image's `.ashrc`, keeps a file the guest
writes, and its edit to `.ashrc`, across `restart` and `down`/`up` without
being seeded again, and after `down --purge` is gone and seeded afresh.

## debian

The VM runs and is healthy; PID 1 is `/usr/bin/dash`, and the image has no
`busybox`, `ip` or `poweroff`; bash's process substitution works and `/dev/shm`
is a tmpfs; `eth0` holds `10.20.13.10` with its default
route via `.254`, both set by `pontoon-agent net`; the `start` script ran
with the service environment; `pontoon exec` runs as root and as `pontoon`;
names resolve through `.254` and public HTTPS goes out through it; the
console shell is `pontoon`'s, in its home, with ttyS0 as its controlling
terminal; the `home` volume was seeded with
the image's dotfile; the root is a tmpfs whose `df` size is under the VM's
256 MB, and a write past it fails with ENOSPC, leaving the VM healthy; the
2 GB scratch disk at `/home/pontoon/work` is ext4
mounted with `discard`, owned by `pontoon`, takes 400 MB past the VM's RAM,
which its host file then holds and gives back once deleted, and is empty
after `restart` and after `down`, which deletes it, and `up`; a guest's sysrq reset ends QEMU, `ps` reports it
`exited`, and `start` brings it back healthy. Needs the host to reach the
internet.

## egress

One VM on an `egress: true` network: the VM runs; `ps` shows the uplink's
switch and its gateway; names resolve through `.254`, and public HTTPS goes
out through it; the host's loopback is not behind `.254`, the host's own
address on its default route is denied, and `.254` answers DNS and nothing
else (port 22 is closed); brought up again with `PONTOON_EGRESS_REDIRECT`
set, the VM downloads 32 MB byte-exact from a server on the host's loopback,
which the hook connects a public address to. Needs the host to reach the
internet.

## egress-load

The load tests of the built-in gateway, in `egress_load.rs`. They are ignored
in `just integration` and run with `just e2e-load` (all, about 35 minutes)
or `just e2e-load l5 l8` (the named ones). Three VMs behind one gateway reach
a server the test runs on the host's loopback (`load_server.rs`: HTTP and a
DNS responder on one port) through `PONTOON_EGRESS_REDIRECT`, so none needs
the internet. Each test prints its figures on lines that start `egress-load`.

| Test | Load | Passes when |
|---|---|---|
| `l1` | 6 parallel 64 MB downloads to a VM reading at 2 MB/s; a lookup each second from it and from a second VM | every lookup answered within 1 s; every download byte-exact; the switch's overflow, stall and refusal counts zero; the resend check |
| `l2` | the same with 30 downloads | as `l1`; no download idle for more than 5 s with its window open, none idle to the end of the capture |
| `l3` | `l1`, while a third VM's QEMU is stopped for 30 s in the middle of its 6 downloads (64 MiB each, sent at 1 MB/s, so its windows are open and data is on its way to it) | the two running VMs meet `l1` (but for the stall count); the stopped VM's downloads finish byte-exact, none of its flows is reset, and the switch counted what it dropped for it: at least one frame and at most 100, the stream gate letting 44 queue |
| `l4` | 30 parallel 4 MiB downloads with no length (HTTP/1.0), 2 MB/s in all | each has the full body and ends with FIN, none reset; the resend check |
| `l5` | 1000 connections from one VM held 20 s and closed, three times against one switch; then once with an unread 1 MiB answer behind each | all 1000 open each time; the switch's RSS under 96 MiB while open; 90 % of the growth returned after the first close; after the third close no more than 2 MiB above the first; its descriptors back to the starting count; with data held, RSS within the gateway's memory account of the start |
| `l6` | one VM sends UDP datagrams as fast as it can while another downloads 1 GiB | the download keeps half its rate without the flood; the resend check |
| `l7` | 6 downloads of 512 KiB to a VM reading at 32 KiB/s in all; lookups as `l1` | byte-exact; lookups within 1 s; the resend check |
| `l8` | one unthrottled 1 GiB download, three times | none: its figures, and those with 32 KiB and 256 KiB buffers (`PONTOON_EGRESS_BUFFER`), are printed for comparison between runs and hosts |

The resend check reads the slow reader's capture (`pcap.rs`, `sent_by`). Per
flow it follows the highest sequence the gateway has sent, the guest's
acknowledgements and SACK blocks, and the furthest edge its windows reached.
A data segment at or below the highest sequence is a resend, and the test
fails unless every one carried data the guest was given, inside a window it
advertised, and did not keep:

- none whose data the capture had not held before (the first copy was lost
  between the gateway and the VM);
- at most 1 in 100 that the guest said it held, all of it: acknowledged or
  selectively acknowledged when it came, or answered with a duplicate SACK;
- the data at one acknowledgement resent at most 8 times while that
  acknowledgement stands, so a sender must back off from a guest that drops
  what it is sent;
- nothing sent past every window the guest had advertised;
- none at all for a guest that counted no drop (`TCPRcvQDrop`, with its
  out-of-order, zero-window and backlog drops).

Resent bytes are printed as a share of the bytes sent, with the guest's
`TCPMemoryPressures`, `PruneCalled` and `RcvPruned`. A one-octet segment sent
again is a window probe and counted apart. The slow reader has GRO on, as a
guest does: it then counts a dropped GRO packet once however many segments it
held, so resends are not held to a number for each drop. `PONTOON_E2E_LOAD_GRO=0`
turns GRO off, and the check then also allows at most 3 resent segments for
each drop, and `l7` none at all.

`PONTOON_E2E_LOAD_NET` (default `10.20.14`) gives the VMs another /24 and
`PONTOON_E2E_LOAD_PORT` the server a fixed port. `PONTOON_E2E_LOAD_KEEP=DIR`
copies the captures read to `DIR`. `PONTOON_E2E_LOAD_MB` shortens the 64 MB
downloads while a test is being worked on.

`just e2e-load-kit` packs the tests for a host with neither cargo nor docker
(`target/egress-load-kit.tar.gz`: static binaries, the example with its built
images, the kernel, and `run.sh`, which takes the same test names).

## github-runner

The stdlib `github-runner` layer with its `run.sh` replaced by a stand-in.
Without `GH_RUNNER_JIT` the VM stays up and says so on its console; its
resolver is the uplink's `.254`; the runner's own `Runner.Listener --version`
runs as `pontoon`, on its glibc dependencies, and `pontoon` owns the runner;
after `down`, `up` with `GH_RUNNER_JIT` set starts the stand-in, which exits
0 only when run as `pontoon` in its home and the runner's directory with the
config as its argument and not in its environment, with `RUNNER_TOOL_CACHE`
at `/opt/hostedtoolcache`, writable, holding a complete Temurin 21 whose
`java` runs, and the VM's reset then ends QEMU and its console log records the exit. Needs the host to reach the
internet.

## quickstart

- both VMs run and web is healthy;
- `pontoon up` reported router ready before it launched web's tier;
- each VM holds exactly its addresses;
- web's default route is via router;
- router has `ip_forward` 1 and the MASQUERADE rule on eth1;
- router fetches web's page and a token written into web that boot;
- web's connection to the WAN's `.254` raises the rule's packet counter and
  shows in router's conntrack table rewritten to router's WAN address; if the
  host answers, it saw router's address, never web's;
- `pontoon doctor` passes both VMs at 64 MB.

## app-db

Both VMs are healthy; the guests' MACs are distinct and as pontoon assigns
them; web reads back a row written on db; web started only after db was
healthy, from pontoon's `up` output, web's QEMU start time against postgres's
ready timestamp, and web's single boot-time login; db's capture holds web's
frames to db:5432, MAC to MAC; each VM keeps at least 15 MB available with
postgres serving; the password reaches both guests and `pontoon exec` but no
host process's command line, and the file that carried it is gone from the
host after boot; and a new `DB_PASSWORD` takes effect on `up` after `stop`,
and on `restart`, without a build, while `up` on the running VMs only reports
the change.

## nat-office

- each VM is healthy and holds exactly its addresses;
- client's routes are its LAN and a default via router, and router and inet
  have no default route; inet has no route to the LAN;
- router has `ip_forward` 1, IPv6 forwarding 0, and the MASQUERADE rule on
  eth1;
- router's kernel has `/proc/net/nf_conntrack`, and iptables and ip6tables
  load the conntrack, state, limit, recent, multiport, comment and addrtype
  matches and the LOG and REJECT targets a stateful firewall such as ufw uses;
- client fetches a token written into inet that boot, through router, while
  the rule's packet counter rises; router's LAN capture holds the request from
  client's address and MAC, router's WAN and inet's captures hold it from
  router's WAN address and MAC, and client's address appears in no IPv4 frame
  on the WAN;
- client reaches no host address; if the host answers at the WAN's `.254` it
  saw router's address;
- with forwarding off in router, client reaches neither inet nor the host;
  turned back on, it reaches inet again;
- each VM keeps at least 15 MB available after the checks' traffic.

## two-sites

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
- the replies to app-a's query pass router-b by its RELATED,ESTABLISHED rule,
  while a connection db-b starts to app-a is dropped and counted and never
  leaves on p2p;
- app-a fetches a token from inet, router-a's MASQUERADE counter rises, the up
  captures hold the request from router-a's up address and MAC, and app-a's
  address appears in no IPv4 frame on up;
- the link is one connected pair of unnamed Unix sockets, each end held by
  one router's QEMU at the descriptor its command line names; neither router's
  QEMU listens on a Unix socket outside its own runtime directory or on TCP,
  and no QEMU of the project listens on a non-loopback address;
- `pontoon doctor` passes at the configured memory and each VM keeps at least
  15 MB available after the checks' traffic.

## cache-cluster

- every VM is running and every cache healthy;
- every VM has its own MAC and address, the MACs as pontoon assigns them, and
  the client resolves each cache's address to that cache's MAC;
- cache-1 is the primary with both replicas online, each replica follows it
  with its link up, and each refuses a write;
- a random token the client writes on cache-1 is acknowledged by both replicas
  and read back from each replica's own memory;
- the replicas started only after cache-1 was healthy, from pontoon's `up`
  output, each replica's QEMU start time against redis's ready timestamp on
  cache-1, and each replica's log, which holds one connection attempt to the
  primary, and that one successful;
- cache-1's capture holds the client's write arriving and the token leaving
  cache-1:6379 for each replica, MAC to MAC, and never coming back;
- `pontoon doctor` passes at the configured memory, and once the client has
  written more than the cache holds, cache-1 has evicted and every VM keeps at
  least 15 MB available.

## agent-sandbox

- each VM is healthy;
- agent resolves through gateway, routes by default through it, has the
  sandbox CA in its bundle and the CA variables in its environment;
- agent fetches a token written into inet that boot from
  `https://allowed.test/`, verifying the certificate against the sandbox CA
  alone; gateway's DNAT counter rises and its log holds the decrypted request
  with inet as upstream; agent's capture holds the connection to inet's address
  with `allowed.test` in its ClientHello and the token nowhere in the clear;
- a `Host: denied.test` request over an `allowed.test` connection gets 421;
- `denied.test` fails to resolve, and gateway logs the NXDOMAIN;
- HTTPS to inet's bare address, or to it as `denied.test`, fails the
  handshake at gateway;
- plain HTTP to inet's address, which gateway itself reaches, times out from
  agent while the FORWARD DROP counter rises, and a DNS query to any other
  server goes unanswered;
- doctor passes at each VM's memory, and each keeps at least 15 MB available
  after the checks' traffic.

## shared-egress

Unlike the others, this module writes its own `config.yml` into the run's
`XDG_CONFIG_HOME`: the example's shared project (as `pe2e-shared-egress`, its
consumers `pe2e-agent-one` and `pe2e-widget-personal`) and credential, with an `upstream` VM serving
HTTPS as `api.example.test` (a CA it makes at boot) in place of `wan`, and the
consumer definition mapped by a directory pattern (profile `alpha`) and by a
written-out directory (profile `beta`), each profile binding a random token.

- the first consumer's `up` starts the shared project and attaches at
  `10.254.0.2`; the second's reuses the same proxy VM and attaches at
  `10.254.0.3`;
- each consumer's sentinel reaches upstream as its own profile's token, never
  as itself, and neither token is in either consumer's environment;
- one consumer's request with the other's sentinel, or any other value, reaches
  upstream as sent and never as either token; one without a credential reaches
  upstream without one; its own sentinel in another header, or headed to
  another host, gets 403; another host without a sentinel is forwarded, and
  gets 502 because the shared project has no route out;
- a consumer reaches neither the other consumer (listening), directly or by a
  request the proxy forwards to it (the proxy logs the request, the other
  consumer receives nothing), nor the proxy's
  other ports or address by ping, nor the upstream; taking the other's address
  or MAC gets no answer, while its own works again after; nothing answers it
  over IPv6;
- the proxy log names both attachments' flows, a denial, and a captured body
  by consumer, and holds no token or sentinel;
- `pontoon flows` on the shared project lists both consumers' flows with the
  credential's header shown as its binding and a refusal, holds no token and
  no consumer's own sentinel, and writes a flow's captured body; a consumer
  reaches the flow protocol neither through the proxy nor directly;
- `down` of the shared project is refused, naming both consumers;
- `down` of one consumer revokes its attachment from the registry and the
  proxy, which keeps running and serving the other;
- `restart` of the proxy restores the remaining attachment;
- `down --force` cuts the consumer off, and its next `up` starts the shared
  project and registers it again.
