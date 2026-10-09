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

### `vm_bulk_exec` naming one VM twice

`vm_bulk_exec` runs one thread per listed VM without removing duplicates, so a
VM named twice runs the command twice, one after the other on the agent lock.
When the first run takes longer than the 5 s lock wait, the second fails as
"agent busy" with the session's own pid as the holder.
