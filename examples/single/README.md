# Single

One 64 MB web VM on one network. Also a test fixture:
[single.rs](../../crates/pontoon/tests/e2e/single.rs) checks it end to end.

```
single 10.20.1.0/24 ── single-web 10.20.1.10 (httpd :80)
```

The host has no address on the network. It reaches single-web's web server at
http://127.0.0.1:47180/, which `ports` publishes over vsock, and `pontoon exec`,
`pontoon shell` and `pontoon console` over their own channels. The console and
each shell land as `pontoon` in its home.

A 256 MB scratch disk at `/scratch`, empty at every boot, holds data past the
VM's 64 MB of RAM.

`/home/pontoon` is the `home` volume, kept in
`~/.local/state/pontoon/single/volumes/home` across `restart` and `down`, and
seeded on first use with the image's `/home/pontoon/.ashrc`. `pontoon down
--purge` removes it.

## Run

```sh
cd examples/single
pontoon build-kernel       # one-time
pontoon build
pontoon up                 # blocks until the healthcheck passes
pontoon exec single-web "wget -qO- http://10.20.1.10/"
curl http://127.0.0.1:47180/
```

## Integration tests

This topology is used by [the integration suite](../../crates/pontoon/tests/e2e/README.md).
Run `just integration single` from the repository root.

## Tear down

```sh
pontoon down
```
