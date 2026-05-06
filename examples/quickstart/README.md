# Quickstart

A two-VM topology: a `router` (NAT gateway) and a `web` server behind it.

```
┌──────────┐         ┌────────────┐
│  router  │── lan ──│    web     │
│ 10.10.0.1│         │ 10.10.0.80 │
└────┬─────┘         └────────────┘
     │ wan (masquerade)
     ▼
   host
```

## Run

```sh
cd examples/quickstart
pontoon build-kernel       # one-time
pontoon build              # build per-VM initrds
sudo pontoon network up    # create host bridges
pontoon up                 # start VMs (web waits for router via depends_on)
pontoon ps
```

The `web` service has a healthcheck on `http://127.0.0.1/`; `pontoon up` will
block on it before reporting ready.

## Tear down

```sh
pontoon down
sudo pontoon network down
```
