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

### `stop` and `rm` do not know a renamed VM's old name

`down OLD-NAME` stops a VM whose service was renamed or removed while it ran;
`stop` and `rm` refuse the name as unknown.

### A comma in the state directory's path breaks volume mounts

A volume's directory goes unescaped into QEMU's `-fsdev ...,path=`, where a
comma ends the value. Mounted paths and the runtime directory are checked for
one; the state directory (`XDG_STATE_HOME`) is not.

### A switch can take a second to notice a new attachment

A `SIGHUP` that arrives just before the switch's loop enters `poll` is acted on
only when that wait ends, up to a second later.

## Not yet tested

- The end-to-end suite since the review fixes of 2026-12-23
  (`5a7d5a3..cab6658`), whose launch and attachment tests use a stand-in QEMU.
  wallhack-ng's 30-VM range did boot and run on them.
- Replacing the firewall chains (`iptables -E` on a chain in use) under
  `iptables-legacy`; only `iptables-nft` was tried.
- Seeding a volume on real 9p and disk mounts, and under `dash`.
