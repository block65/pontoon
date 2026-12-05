"""One DNS lookup (UDP, type A) each second on a fixed schedule, until STOP exists.

Each query has its own id and waits up to 5 s for the answer with that id.
One line per lookup, "SEQ MS" or "SEQ lost", then
  lookups=N answered=M over_1s=K max_ms=X
usage: probe.py HOST PORT STOP MAX_SECONDS
"""
import os
import socket
import struct
import sys
import time


def query(ident, name):
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
    return struct.pack(">HHHHHH", ident, 0x0100, 1, 0, 0, 0) + labels + b"\0" + struct.pack(">HH", 1, 1)


def main():
    host, port, stop, limit = sys.argv[1], int(sys.argv[2]), sys.argv[3], float(sys.argv[4])
    start = time.monotonic()
    seq = answered = slow = 0
    worst = 0.0
    while not os.path.exists(stop) and time.monotonic() - start < limit:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        ident = (seq * 7919 + 1) & 0xFFFF
        sent = time.monotonic()
        sock.sendto(query(ident, f"n{seq % 5}.load.test"), (host, port))
        took = None
        while took is None:
            left = sent + 5 - time.monotonic()
            if left <= 0:
                break
            sock.settimeout(left)
            try:
                data = sock.recv(512)
            except OSError:
                break
            # An answer: this id, QR set, no error, one A record.
            if len(data) >= 12 and struct.unpack(">HHHH", data[:8]) == (ident, 0x8580, 1, 1):
                took = (time.monotonic() - sent) * 1000
        sock.close()
        if took is None:
            print(f"{seq} lost", flush=True)
        else:
            answered += 1
            slow += took > 1000
            worst = max(worst, took)
            print(f"{seq} {took:.1f}", flush=True)
        seq += 1
        time.sleep(max(0.0, start + seq - time.monotonic()))
    print(f"lookups={seq} answered={answered} over_1s={slow} max_ms={worst:.1f}", flush=True)


if __name__ == "__main__":
    main()
