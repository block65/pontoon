# Agent-sandbox

A VM to run a coding agent in, whose only way out is a gateway that answers
DNS for an allowlist of names, drops everything else at its firewall, and
decrypts the agent's TLS to log each request before passing it on. A third VM
stands in for the internet. Also a test fixture: `test_agent_sandbox.py`
checks it end to end.

```
       sandbox 10.20.10.0/24 (internal)               wan 10.20.11.0/24 (internal)
agent .10 ── bridge ── .1 eth0  gateway  eth1 .1 ── bridge ── .10 inet
 default via .1           dnsmasq :53 (allowlist)            allowed.test, denied.test
 nameserver .1            nginx :443 (decrypts, re-encrypts)  (HTTPS :443, HTTP :80)
 trusts the sandbox CA    tcp/443 from eth0: DNAT to itself
 capture: sandbox.pcap    the rest from eth0: DROP
```

| VM | Networks | Memory | Runs |
|---|---|---|---|
| agent | sandbox 10.20.10.10 | 58m | nothing; curl to try it |
| gateway | sandbox 10.20.10.1, wan 10.20.11.1 | 56m | iptables rules, dnsmasq, nginx |
| inet | wan 10.20.11.10 | 52m | nginx with two sites |

agent runs only curl here, so it is sized for that. A VM that runs a real
coding agent needs its runtime, tools and working tree in RAM: give it
around 2g.

Pontoon gives each VM its addresses and agent its default route, and captures
agent's link. The policy is the images' own, from the example's layers:

- `agent` (svc.pre) writes `nameserver $NAMESERVER` to `/etc/resolv.conf` and
  runs `update-ca-certificates`, adding the sandbox CA to Alpine's bundle.
  agent's `environment` sets `SSL_CERT_FILE` and `REQUESTS_CA_BUNDLE` to that
  bundle and `NODE_EXTRA_CA_CERTS` to the CA itself, for runtimes that keep
  their own trust store.
- `egress` (svc.pre on gateway, so in force before anything starts) DNATs
  every TCP 443 connection arriving on `AGENT_IFACE` to gateway's own address,
  whatever address the agent dialled; accepts DNS and that HTTPS to gateway;
  and drops everything else from the agent, to gateway or through it.
- `gateway` (svc.start) runs dnsmasq, which answers `allowed.test` with inet's
  address, NXDOMAIN for every other name, and logs each query; and nginx,
  which holds a certificate for each allowed name signed by the sandbox CA,
  logs each decrypted request, and fetches it again over TLS from the name's
  address, verifying inet against the public CA. A connection without SNI (to
  a bare address) or with a name gateway holds no certificate for fails the
  handshake. The upstream is the name from the handshake, resolved by gateway,
  so neither the address the agent dialled nor a `Host` header that names
  something else picks where the request goes; the latter gets 421.
- `inet` serves `allowed.test` and `denied.test` over HTTPS with certificates
  from the public CA, and both over plain HTTP on port 80.

Both networks are `internal`: the host holds no address on either, so nothing
in the example reaches the host or the real internet.
To put gateway on the real internet, replace `wan` with a network that has
`egress: true` (see the README's Internet egress), give gateway's attachment
the host's `.254` as its `gateway`, and point dnsmasq at a public resolver
instead of inet.

The examples share the kernel built in `../single/vm/build/`.

## Why nginx

nginx terminates the TLS, logs the plaintext request and opens a new TLS
connection upstream, in about 6 MB of RSS per process and a 1 MB binary. It
cannot mint a certificate for a name it has not seen, so each allowed name
needs one made ahead of time; for an allowlist that is the same list dnsmasq
already holds, and a name with no certificate cannot be reached. sslsplit,
which mints them on the fly, is not packaged in Alpine 3.21. mitmproxy is, but
adds about 95 MB of files, which the guest holds in RAM, and runs at about
62 MB RSS.

## Certificates

The certificates are committed with the example and are for testing only:
`layers/agent/.../sandbox-ca.crt` is the CA agent trusts, `layers/gateway/etc/sandbox/`
holds gateway's certificate and key for `allowed.test` from it and the public
CA it verifies inet against, and `layers/inet/etc/inet/` inet's certificates
and keys from the public CA. Neither CA's key is kept, so nothing here can
sign another certificate. An allowed name needs a gateway certificate; these
make a new set in a scratch directory (bash):

```sh
cd "$(mktemp -d)"
ca() { openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 36500 \
  -subj "/CN=$2" -keyout "$1.key" -out "$1.crt" \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign; }
leaf() { openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$2" -keyout "$1.key" -out "$1.csr"
  openssl x509 -req -in "$1.csr" -CA "$3.crt" -CAkey "$3.key" -days 36500 -out "$1.crt" \
    -extfile <(printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n' "$2"); }
ca sandbox-ca "agent-sandbox gateway CA (test only)"
ca public-ca "agent-sandbox public CA (test only)"
leaf gw-allowed allowed.test sandbox-ca
leaf inet-allowed allowed.test public-ca
leaf inet-denied denied.test public-ca
```

then copy each `.crt` and `.key` to the path above it replaces.

## Run

```sh
cd examples/agent-sandbox
pontoon build-kernel                    # one-time, into ../single/vm/build/, shared
pontoon build
sudo pontoon network up    # both bridges and the four TAPs; no host address on either
pontoon up
pontoon exec agent "curl -sS https://allowed.test/"           # served by inet, through gateway
pontoon exec agent "curl -sS https://denied.test/"            # Could not resolve host
pontoon exec agent "curl -sS --max-time 3 http://10.20.11.10/" # times out: dropped at gateway
```

## Look at what the agent did

gateway's dnsmasq and nginx log to its console, which pontoon keeps in
`~/.local/state/pontoon/agent-sandbox/gateway/console.log`:

```sh
pontoon logs gateway | grep -E '^https |dnsmasq.*(query|config)'
```

```
dnsmasq[61]: query[A] allowed.test from 10.20.10.10
dnsmasq[61]: config allowed.test is 10.20.11.10
https 10.20.10.10 sni=allowed.test "GET / HTTP/1.1" 200 35 upstream=10.20.11.10:443
dnsmasq[61]: query[A] denied.test from 10.20.10.10
dnsmasq[61]: config denied.test is NXDOMAIN
```

The same exchange as the agent sent it is in agent's capture: the DNS queries
and each ClientHello's SNI in the clear, the requests encrypted:

```sh
tcpdump -r ~/.local/state/pontoon/agent-sandbox/agent/sandbox.pcap -n
tshark -r ~/.local/state/pontoon/agent-sandbox/agent/sandbox.pcap -Y tls.handshake.extensions_server_name \
  -T fields -e ip.dst -e tls.handshake.extensions_server_name
```

The firewall's counters show what it dropped:

```sh
pontoon exec gateway "iptables -L -v -n; iptables -t nat -L PREROUTING -v -n"
```

Both logs and the capture stay after `pontoon down`; a later `pontoon up`
starts them afresh.

## Check

From the repository root, with the network up as in Run:

```sh
just examples agent-sandbox
```

The check runs the example as project `agent-sandbox`. It asserts:

- each VM is healthy;
- agent resolves through gateway, routes by default through it, has the
  sandbox CA in its bundle and the CA variables in its environment;
- agent fetches a token written into inet that boot from
  `https://allowed.test/`, verifying the certificate against the sandbox CA
  alone; gateway's DNAT counter rises and its log holds the decrypted request
  with inet as upstream; agent's pcap holds the connection to inet's address
  with `allowed.test` in its ClientHello and the token nowhere in the clear;
- a `Host: denied.test` request over an `allowed.test` connection gets 421;
- `denied.test` fails to resolve, and gateway logs the NXDOMAIN;
- HTTPS to inet's bare address, or to it as `denied.test`, fails the
  handshake at gateway;
- plain HTTP to inet's address, which gateway itself reaches, times out from
  agent while the FORWARD DROP counter rises, and a DNS query to any other
  server goes unanswered;
- agent's capture exists and holds its traffic;
- doctor passes at each VM's memory, and each keeps at least 15 MB available
  after the checks' traffic.

## What agent can reach

| From agent | Reachable | How |
|---|---|---|
| gateway 10.20.10.1, udp/tcp 53 | yes | dnsmasq; allowlisted names only |
| any address, tcp 443 | gateway's nginx | DNAT; served only for a name gateway holds a certificate for |
| inet, or any other address, on any other port | no | dropped in FORWARD |
| gateway on any other port | no | dropped in INPUT |
| the host | no | both networks are internal |
| anything over IPv6 beyond the sandbox link | no | gateway does not forward IPv6 |

Root on agent can change its own resolver and trust store, but not what
gateway lets through. Root on gateway is outside the sandbox.

## Tear down

```sh
pontoon down
sudo pontoon network down
```
