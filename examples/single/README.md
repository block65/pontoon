# Single

One 64 MB web VM on one bridge, reached from the host. The first rung of the
example ladder, and a test fixture: `test_single.py` checks it end to end.

```
host 10.20.1.254 ── bridge (single) ── single-web 10.20.1.10 (httpd :80)
```

## Run

```sh
cd examples/single
pontoon build-kernel       # one-time
pontoon build
sudo pontoon network up    # create the bridge and the VM's TAP
pontoon up                 # blocks until the healthcheck passes
curl http://10.20.1.10/
```

## Check

From the repository root, with the network up as in Run:

```sh
just examples single
```

The check runs the example as project `single`, as a manual run from its
directory does, with vsock CIDs from 100, so it touches no other pontoon
project and runs beside a range on the default CIDs. It builds the example,
brings it up, asserts the VM is healthy, that `eth0` holds exactly
`10.20.1.10/24`, that HTTP from the host reaches it, that `pontoon exec`
round-trips and reports the command's exit status, and that `pontoon restart`
returns it healthy, then runs `pontoon down`. VM console logs from the run are
kept in `vm/build/check-logs/`.

## Tear down

```sh
pontoon down
sudo pontoon network down
```
