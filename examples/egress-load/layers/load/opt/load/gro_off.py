"""Turn generic receive offload off on an interface, as `ethtool -K IFACE gro off` does.

usage: gro_off.py IFACE
"""
import array
import fcntl
import socket
import struct
import sys

SIOCETHTOOL = 0x8946
ETHTOOL_GGRO, ETHTOOL_SGRO = 0x2B, 0x2C


def ethtool(sock, iface, command, value):
    request = array.array("B", struct.pack("II", command, value))
    fcntl.ioctl(sock, SIOCETHTOOL, struct.pack("16sP", iface.encode(), request.buffer_info()[0]))
    return struct.unpack("II", request.tobytes())[1]


def main():
    iface = sys.argv[1]
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    ethtool(sock, iface, ETHTOOL_SGRO, 0)
    if ethtool(sock, iface, ETHTOOL_GGRO, 0) != 0:
        sys.exit(f"{iface} still has GRO on")


if __name__ == "__main__":
    main()
