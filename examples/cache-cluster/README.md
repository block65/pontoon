# Cache-cluster

A redis primary, two replicas and a client on one bridge, the replicas
started only once the primary is healthy. Also a test fixture:
`test_cache_cluster.py` checks it end to end.

```
host 10.20.9.254 ── bridge (cache) ─┬─ cache-1 10.20.9.11 (redis primary :6379, 64 MB)
                                    ├─ cache-2 10.20.9.12 (replica of cache-1, 64 MB)
                                    ├─ cache-3 10.20.9.13 (replica of cache-1, 64 MB)
                                    └─ client  10.20.9.20 (redis-cli, 64 MB)
```

The three caches are one service three times: the same `cache` layer, memory
and start, shared through a YAML anchor in an `x-` block as a compose file
would share it. What differs is the address and, on the replicas,
`REDIS_REPLICAOF: 10.20.9.11 6379` in `environment:`, which the layer passes
to `redis-server --replicaof`. The layer keeps nothing on the guest's RAM
root (no RDB or AOF; replicas load the primary's stream straight into memory)
and caps the keys at 4 MB with LRU eviction, which fits each cache in 64 MB.

cache-1's healthcheck pings redis on its own bridge address, not loopback, so
it passes only once a replica could connect. cache-2 and cache-3 `depends_on`
it with `condition: service_healthy`, and are healthy once their link to the
primary is up, which takes up to 5 s, redis's diskless sync delay. client
starts last.

The examples share the kernel built in `../single/vm/build/`.

## Run

```sh
cd examples/cache-cluster
pontoon build-kernel                    # one-time, into ../single/vm/build/, shared
pontoon build
sudo pontoon network up    # create the bridge and the four TAPs
pontoon up                 # cache-1, then cache-2 and cache-3, then client
pontoon exec client "redis-cli -h 10.20.9.11 set greeting hello"
pontoon exec cache-3 "redis-cli get greeting"                    # hello, replicated
pontoon exec cache-1 "redis-cli info replication"                # both replicas online
tcpdump -r ~/.local/state/pontoon/cache-cluster/cache-1/cache.pcap -n tcp port 6379   # cache-1's traffic; no root
```

## Check

From the repository root, with the network up as in Run:

```sh
just examples cache-cluster
```

The check runs the example as project `cache-cluster`. It asserts:

- every VM is running and every cache healthy;
- every VM has its own MAC, TAP and address, the MACs as pontoon assigns them,
  each TAP on the example's bridge, and the client resolves each cache's
  address to that cache's MAC;
- cache-1 is the primary with both replicas online, each replica follows it
  with its link up, and each refuses a write;
- a random token the client writes on cache-1 is acknowledged by both replicas
  and read back from each replica's own memory;
- the replicas started only after cache-1 was healthy, from pontoon's `up`
  output, each replica's QEMU start time against redis's ready timestamp on
  cache-1, and each replica's log, which holds one connection attempt to the
  primary, and that one successful;
- the pcap QEMU writes for cache-1's NIC (`capture: true`, read without root)
  holds the client's write arriving and the token leaving cache-1:6379 for
  each replica, MAC to MAC, and never coming back from a replica;
- `pontoon doctor` passes at the configured memory, and once the client has
  written more than the cache holds, cache-1 has evicted and every VM keeps at
  least 15 MB available.

## Tear down

```sh
pontoon down
sudo pontoon network down
```
