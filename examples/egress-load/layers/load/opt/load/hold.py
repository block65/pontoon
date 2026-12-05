"""Open N TCP connections to HOST:PORT, hold them HOLD seconds, close them.

Connects without blocking and waits up to 60 s for all of them. With a
REQUEST path each connection then asks for it and never reads the answer,
with the smallest receive buffer the kernel gives, so the answer stays in
the gateway. Prints
  opened=K failed=F connect_s=T
holds, closes every socket, and prints closed=K.
usage: hold.py HOST PORT N HOLD [REQUEST]
"""
import errno
import resource
import selectors
import socket
import sys
import time


def main():
    host, port, n, hold = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), float(sys.argv[4])
    request = sys.argv[5] if len(sys.argv) > 5 else None
    resource.setrlimit(resource.RLIMIT_NOFILE, (n + 64, n + 64))
    sel = selectors.DefaultSelector()
    socks, pending, failed = [], 0, 0
    t0 = time.time()
    for _ in range(n):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if request:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1)
        s.setblocking(False)
        rc = s.connect_ex((host, port))
        if rc in (0, errno.EINPROGRESS):
            sel.register(s, selectors.EVENT_WRITE)
            pending += 1
            socks.append(s)
        else:
            failed += 1
            s.close()
    opened = []
    deadline = time.time() + 60
    while pending and time.time() < deadline:
        for key, _ in sel.select(timeout=1):
            s = key.fileobj
            sel.unregister(s)
            pending -= 1
            if s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0:
                opened.append(s)
            else:
                failed += 1
    failed += pending
    if request:
        for s in opened:
            try:
                s.send(f"GET {request} HTTP/1.0\r\n\r\n".encode())
            except OSError:
                pass
    print(f"opened={len(opened)} failed={failed} connect_s={time.time() - t0:.2f}", flush=True)
    time.sleep(hold)
    for s in socks:
        try:
            s.close()
        except OSError:
            pass
    print(f"closed={len(socks)}", flush=True)


if __name__ == "__main__":
    main()
