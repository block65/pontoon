# Debian

One VM built on `debian:trixie-slim`, for software only glibc runs. The
stdlib init runs on Debian's own userland: dash as `/bin/sh`, coreutils and
util-linux, with `pontoon-agent net` configuring the network over rtnetlink.
The image carries no busybox, `ip` or `poweroff`.

```
uplink 10.20.13.0/24 (egress: true)
debian-app .10 ── switch ── .254 passt ── host sockets ── internet
 default via .254              DNS on .254 → the host's resolver
```

The `app` layer installs `curl` and `ca-certificates` by Debian's names,
names `.254` as its resolver, and writes a dotfile into the pontoon user's
home, which the empty `home` volume is seeded with. Its `start` script, which
the init sources under dash, writes the service environment's `GREETING` to
`/run/app-started`, which the healthcheck waits for. The console lands as
`pontoon` in its home.

`/home/pontoon/work` is a 2 GB scratch disk: a sparse file in the VM's state
directory, formatted by pontoon at each boot and deleted at `down`, so the
VM's working data need not fit in its 256 MB of RAM. Host space is taken as
the guest writes and handed back as it deletes.

A guest ends its own VM by resetting: pontoon runs QEMU with `-no-reboot`.

## Run

```sh
cd examples/debian
pontoon build-kernel                 # one-time, into ~/.cache/pontoon/kernel/, shared
pontoon build
pontoon up
pontoon exec debian-app "curl -sSI https://example.com/ | head -1"
pontoon exec -u root debian-app 'sync; echo b > /proc/sysrq-trigger'   # QEMU exits
pontoon ps                           # debian-app exited
```
