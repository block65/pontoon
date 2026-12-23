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
