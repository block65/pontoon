# Pontoon TODO

## Bugs

### `vm_logs` should expose service logs, not just kernel boot log

`mcp__pontoon__vm_logs` reads the host-side QEMU serial log, which contains
only kernel boot messages. Service logs written inside the VM (e.g. files
under `/var/log` or `/tmp`) are invisible. Either:

- Add a `vm_read_file` tool for reading an arbitrary path inside the VM (via
  `vm_exec cat <path>`), or
- Have service start scripts tee output to the 9p share directory so it's
  accessible from the host without a `vm_exec`.

### Hosts where `RLIMIT_MEMLOCK` cannot be raised

Large topologies exhaust the per-user locked-memory ceiling because every QEMU
process allocates an io_uring for its AioContext. That fd monitor is
unconditional in QEMU builds compiled with `CONFIG_LINUX_IO_URING` and there is
no CLI knob to disable it, so on a locked-down host the limit is a hard cap on
VM count. Options worth investigating:

- Documenting a QEMU build without `CONFIG_LINUX_IO_URING` as the escape hatch
  for locked-down router deployments, including how to detect such a build.

### A VM renamed in the topology leaves an orphan QEMU that `down` ignores and `up` trips over

Observed 2026-11-04 on the wallhack range: wallhack-ng commit 3affea9 renamed
`uat-player` to `uat-agent-vm` while the old VM was running. After that,
`pontoon ps` no longer listed the old QEMU (name `pontoon.wallhack-range.uat-player`,
pidfile under the project rundir), `pontoon down` left it running (it had been
up 7 days), and the rundir removal on `down` discarded its pidfile. The next
`pontoon up` then refused with "vsock CIDs already in use by another QEMU on
this host: uat-agent-vm: cid 34 held by pid 1720572", because the renamed VM
inherits the same positional CID. Recovery was `kill -TERM <pid>` by hand.

`ps` and `down` should sweep QEMU processes whose `-name guest=pontoon.<project>.`
prefix matches the project but whose VM name is not in the topology, list them
as orphans, and stop them on `down`. Failing that, the CID error should say the
holder is this project's own VM under a former name.

### The shared-egress integration test stops a host's own `shared-egress` proxy

Observed 2026-11-15: `just integration shared-egress` on a host running its own
shared project named `shared-egress` terminated that project's proxy QEMU. The
test runs under its own `XDG_RUNTIME_DIR`, but its project has the same name,
and pontoon finds QEMUs by `-name guest=pontoon.<project>.<vm>`: the test's
`up` reported the host's proxy as "a QEMU for proxy (pid=…) runs without its
pidfile in /tmp/pe2e…/run/pontoon/shared-egress", and the test's `down` then
sent it SIGTERM (the host project's `qemu.log` names the test's pontoon as the
sender). Later runs, with the host's proxy already stopped, passed.

The orphan sweep should claim only QEMUs whose runtime directory is the
invoking project's, and the test should run its shared project under a name no
host uses.
