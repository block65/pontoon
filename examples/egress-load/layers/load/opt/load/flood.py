"""Send UDP datagrams to HOST:PORT as fast as the socket takes them, until STOP exists.

Prints sent=N seconds=S.
usage: flood.py HOST PORT STOP MAX_SECONDS
"""
import os
import socket
import sys
import time


def main():
    host, port, stop, limit = sys.argv[1], int(sys.argv[2]), sys.argv[3], float(sys.argv[4])
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.connect((host, port))
    payload = bytes(1200)
    start = time.monotonic()
    sent = 0
    while time.monotonic() - start < limit:
        for _ in range(1000):
            try:
                sock.send(payload)
                sent += 1
            except OSError:
                pass
        if os.path.exists(stop):
            break
    print(f"sent={sent} seconds={time.monotonic() - start:.1f}", flush=True)


if __name__ == "__main__":
    main()
