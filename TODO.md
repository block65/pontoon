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

- Detecting and reporting capacity so the ceiling is visible before launch
  (done: the `doctor: memlock` section reports the limit and the VM count it
  admits).
- Documenting a QEMU build without `CONFIG_LINUX_IO_URING` as the escape hatch
  for locked-down router deployments, including how to detect such a build.

### MCP hangs instead of erroring when another process holds a VM's console

Field report (27-VM range, three concurrent `pontoon mcp` processes): one
session's MCP wedged so that every tool call hung to the client's idle timeout.
Two compounding causes:

- Each VM's MCP shell is a QEMU chardev socket (`server=on,wait=off`) that
  serves one client at a time; pontoon caches its connection per VM for the
  life of the process (`_mcp_sockets` in serial.py), so whichever pontoon
  process first execs into a VM owns that VM's channel until it exits. A
  stopped/orphaned process never releases it.
- `_mcp_connect` does a blocking `connect()` with no timeout, and `serve_mcp`
  is single-threaded — one call stuck in `connect()` blocks the stdin loop, so
  every subsequent call from that session hangs too, including `helo`.

A second unbounded loop in the same path: `_drain` (and the fire-and-forget
drain) reads until the socket is quiet for 0.1 s with no byte or time cap, so
a VM that streams output continuously on its MCP virtconsole (e.g. a
backgrounded job writing to hvc0) spins the drain forever — same all-calls-hang
symptom, but with the helper runnable and accruing CPU rather than blocked.

Done (f19b11c): connect timeout with a distinct "console busy" error; `_drain`
bounded by wall time and bytes; EOF break in `_drain` and
`serial_read_duration` (a closed peer previously hot-looped on zero-length
reads).

Done (exec path): the post-timeout drain in `serial_send_recv` goes through
the capped `_drain`; a timeout ends with a liveness probe and says whether
the command was still running, the guest kept writing, or the console went
unresponsive; pontoon processes serialize on a per-VM flock
(`<vm>-mcp.sock.lock`, held while the connection is cached), so a second
process queues for up to the connect timeout and is then refused by holder
pid instead of connecting into the chardev's listen backlog and waiting out
the exec timeout; a new connection that gets no reply at all (a holder
outside the lock) fails as "console unresponsive" before any command is
sent; `pontoon exec` defaults to the same 30s as `vm_exec`; phases are
logged at debug level under `PONTOON_DEBUG=1`.

Still open: consoles are held for the helper's lifetime, so a VM's exec
channel remains single-owner across sessions — disconnecting idle cached
consoles after each tool call would let sessions interleave (and release
the lock with them). Until then, a CLI exec against a VM an MCP helper has
touched fails as "console busy" rather than hanging.

Done (sentinel wait): `serial_send_recv` and `serial_check` search each
chunk plus a short carry for the sentinel instead of re-decoding the whole
buffer, and exec output is capped at `EXEC_OUTPUT_HEAD_BYTES` +
`EXEC_OUTPUT_TAIL_BYTES` (16 + 48 KiB); past that the middle is dropped and
the result says `[pontoon: N bytes of output truncated]`. Previously a
command streaming for the full timeout grew host memory without bound at
quadratic CPU cost (1.3 MB in 1 s locally).

Done (console stream): `serial_read_duration` (MCP `vm_console_stream`) keeps
output in the same capped buffer, `CONSOLE_READ_HEAD_BYTES` +
`CONSOLE_READ_TAIL_BYTES` (4 + 60 KiB, weighted to the newest output), with
the same truncation marker. Previously a noisy guest grew host memory for the
whole requested duration (5.9 MB traced in 1 s locally). Still open:
`duration_s` itself is uncapped, so a caller can hold the single-threaded
helper for as long as it asks.

Done (log tail): MCP `vm_logs` and `pontoon logs <vm>` read at most
`LOG_TAIL_MAX_BYTES` (64 KiB) from the end of the VM log instead of loading
the whole file, which holds everything the guest ever printed on its console
(20 MB traced for a 10.8 MB log). Asking for more lines than fit says so in a
leading marker line.

Done (boot token): `pontoon up`/`status` and `wait_ready` look for the boot
token by scanning the VM log in `LOG_SCAN_CHUNK_BYTES` (64 KiB) chunks with a
carry of token length - 1 bytes, instead of reading the whole log (73 MB
traced for a 24 MB log) or, in `wait_ready`, everything new since the last
poll in one read. The whole log is still scanned, not a tail, since the token
comes early and later output can push it any distance from the end; time
grows with log size, memory does not. The carry also fixes `wait_ready`
missing a token split across two reads, which left a booted VM reported as
failing to boot.

Still open: `vm_bulk_exec` listing the same VM twice runs two threads on one
VM. If both open a connection at once, the second contends with its own
process for the console lock and fails as "console busy" after the connect
timeout; if not, they share one socket unsynchronized (as before the lock).

Non-goal, for the record: evicting OTHER processes' cached consoles when a VM
is restarted or replaced. The restarting process already drops its own cache
(`mcp_disconnect` in the stop/restart paths), but one process cannot reach
into another's fd table — a field incident confirmed an entry-VM replacement
stranded dead-peer console fds in every other helper that had touched it. The
EOF break in `_drain` plus `_mcp_connect`'s MSG_PEEK probe (which evicts a
dead cached socket on next use) is the intended self-heal for that case.
