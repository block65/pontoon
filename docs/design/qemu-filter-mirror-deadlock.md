# QEMU `filter-mirror` deadlock, and why captures use `filter-dump`

pontoon used to capture a NIC with QEMU's `filter-mirror`, which sent every
frame down a Unix socket chardev to `pontoon __capture`. Under sustained
receive traffic this deadlocks QEMU's main thread for good. pontoon now
captures with `filter-dump` into a named pipe instead
([`crates/pontoon/src/capture.rs`](../../crates/pontoon/src/capture.rs)).

## What was seen

On the wallhack range (2026-10-28, QEMU 11.1.2), `iperf3 -R` into the
`researcher` VM hung that VM within about 2 s at around 280 Mbit/s. That VM
has a TAP NIC and `capture: {snaplen: 128}`. Every hang looked the same:

- the QEMU process sat at 0% CPU, its main thread and vCPU 0 in
  `futex_do_wait`, vCPU 1 in `kvm_vcpu_block`;
- the HMP monitor, the serial console and the guest agent all stopped
  answering;
- both directions of the capture socket showed empty queues (`ss -xpm`), and
  the capture process sat in `poll`.

With the capture removed from that NIC, 3 of 3 runs were clean; with it, the
first run hung. The hang also reproduced away from the range, on a two-VM
`dgram` network with `iperf3 -R -P 4`: 5 of 5 sessions hung, after 2 to 9
runs each.

## Mechanism

Line numbers are at tag `v11.1.2` (`4fc49f46dc`). The same code is still on
`master` as of `c81ee5d570` (2026-10-28).

1. `net/filter-mirror.c:106`, `filter_send()`: the mirror runs the write in a
   coroutine (`filter_send_co`) and then spins
   `while (!data.done) aio_poll(qemu_get_aio_context(), true);` (line 130).
   That is a nested poll of the main `AioContext`, with the BQL held.
2. `chardev/char.c:144`, `qemu_chr_write_buffer()`: the write takes
   `s->chr_write_lock`, a plain non-recursive `QemuMutex`, at line 152. On
   `EAGAIN` with `write_all` set, inside a coroutine, it calls
   `qemu_co_sleep_ns(QEMU_CLOCK_REALTIME, 100000)` (lines 156–159) **while
   still holding that lock**.
3. Every chardev QEMU opens is non-blocking, so `EAGAIN` happens as soon as
   the reader is one socket buffer (about 212 KB) behind. With TAP and GRO
   that is three 64 KB frames.
4. While coroutine A sleeps, the nested `aio_poll` runs main-context bottom
   halves, including `virtio_net_tx_bh` (a guest TX kick, such as the ACKs of
   an `iperf3 -R`). That frame passes the same mirror and enters coroutine B,
   and B's `qemu_mutex_lock(&chr_write_lock)` blocks the main thread on the
   lock that A, on the same thread, holds. A's timer can never fire, because
   the only thread that could run it is the blocked one. The vCPUs then wait
   on the BQL, and the monitor goes with the main loop. The reader drains the
   socket afterwards, which is why both queues read empty.

The main thread's stack, from gdb attached as the QEMU process's subreaper,
oldest frame last:

```
qemu_mutex_lock_impl           util/qemu-thread-posix.c:109
qemu_chr_write_buffer          chardev/char.c:152
qemu_chr_write                 chardev/char.c:219
qemu_chr_fe_write_all          chardev/char-fe.c:52
_filter_send                   net/filter-mirror.c:63
filter_send_co                 net/filter-mirror.c:100        <- coroutine B
  ... filter_send              net/filter-mirror.c (enter B)
  filter_mirror_receive_iov
  qemu_sendv_packet_async      net/net.c:670
  virtio_net_flush_tx / virtio_net_tx_bh   hw/net/virtio-net.c:2989
  aio_bh_call / aio_bh_poll
  aio_poll                     util/aio-posix.c:746            <- nested poll
  filter_send                  net/filter-mirror.c:130         <- coroutine A sleeping
  filter_mirror_receive_iov    net/filter-mirror.c:209
  qemu_send_packet_async_with_flags
  net_dgram_send               net/dgram.c:138
  aio_dispatch_ready_handlers / main_loop_wait / main
mutex owner tid == blocked main thread tid (3 sessions)
```

`vnet_hdr_support`, the direction of traffic and the snaplen make no
difference. The mirror writes the whole frame before any snaplen applies, and
any non-blocking chardev (socket, pipe, fd, file on a FIFO) behaves the same.
So pontoon cannot configure around it while it uses `filter-mirror`.

## Where it came from upstream

- [`2158fa1be7`](https://gitlab.com/qemu-project/qemu/-/commit/2158fa1be7c1e76e2c25c32d75bb38e90cce0267)
  (Lukas Straub, 2020-05-22), "chardev/char.c: Use qemu_co_sleep_ns if in
  coroutine". This made the `EAGAIN` retry yield inside a coroutine, but left
  it inside the `chr_write_lock` critical section.
- [`6113829680`](https://gitlab.com/qemu-project/qemu/-/commit/611382968069f54914e3cfff30f2a3b92c6219cd)
  (Rao Lei, authored 2022-01-14, committed 2022-02-14), "net/filter: Optimize
  filter_send to coroutine". This moved `filter_send()` into a coroutine plus
  a nested `aio_poll`, so that the main thread "has opportunity to run other
  tasks" while the write sleeps. Combined with the commit above, those other
  tasks can re-enter the same chardev's lock.
- A related deadlock in COLO's sender was fixed earlier by
  [`9c55fe9408`](https://qemu.googlesource.com/qemu/+/9c55fe94081dd15148428d32e60fd75ec2eb37ec)
  ("net/colo-compare.c: Fix deadlock in compare_chr_send"). That fix does not
  cover `filter-mirror`.

No upstream bug report for this exact lock was found as of 2026-10-28.
Whether to file one is still open.

## The fix in pontoon

Each captured NIC gets
`-object filter-dump,id=captureN,netdev=netN,file=<rundir>/capN.pipe,maxlen=<snaplen>`.

- The launch makes the FIFO and opens its read end non-blocking before QEMU
  starts, so QEMU's `open()` does not block.
- `net/dump.c` writes with a plain blocking `writev`: no chardev, no
  coroutine, no lock. It strips the vnet header itself and applies `maxlen`,
  so a reader that falls behind holds QEMU up until it catches up, and never
  deadlocks it.
- `filter-dump` stamps frames with the guest's virtual clock, which falls
  behind the wall clock across host suspends. So `pontoon __capture`
  overwrites each record's stamp with wall-clock time as it arrives.

How the fix was verified:

- On the isolated reproducer: 14 consecutive `iperf3 -R -P 4` runs at about
  1 Gbit/s, 6 of them with the capture reader repeatedly SIGSTOPped, and no
  hang.
- On the range, with researcher's TAP capture back on: 6 of 6 runs at about
  1.04 Gbit/s, and a valid pcap with wall-clock stamps.
- The QEMU monitor is now also exposed at `<rundir>/monitor.sock`, so a hung
  VM can still be asked `info status`.
