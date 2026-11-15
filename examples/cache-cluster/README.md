# Cache-cluster

A redis primary, two replicas and a client on one network, the replicas
started only once the primary is healthy. Also a test fixture:
[cache_cluster.rs](../../crates/pontoon/tests/e2e/cache_cluster.rs) checks it end to end.

```
switch (cache) ─┬─ cache-1 10.20.9.11 (redis primary :6379, 64 MB)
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

cache-1's healthcheck pings redis on its own network address, not loopback, so
it passes only once a replica could connect. cache-2 and cache-3 `depends_on`
it with `condition: service_healthy`, and are healthy once their link to the
primary is up, which takes up to 5 s, redis's diskless sync delay. client
starts last.

The examples boot the kernel pontoon shares between every project that names none, in `~/.cache/pontoon/kernel/`.

## Run

```sh
cd examples/cache-cluster
pontoon build-kernel                    # one-time, into ~/.cache/pontoon/kernel/, shared
pontoon build
pontoon up                 # cache-1, then cache-2 and cache-3, then client
pontoon exec client "redis-cli -h 10.20.9.11 set greeting hello"
pontoon exec cache-3 "redis-cli get greeting"                    # hello, replicated
pontoon exec cache-1 "redis-cli info replication"                # both replicas online
tcpdump -r ~/.local/state/pontoon/cache-cluster/cache-1/cache.pcap -n tcp port 6379   # cache-1's traffic; no root
```

## Integration tests

This topology is used by [the integration suite](../../crates/pontoon/tests/e2e/README.md).
Run `just integration cache-cluster` from the repository root.

## Tear down

```sh
pontoon down
```
