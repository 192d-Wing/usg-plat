#!/usr/bin/env python3
# Minimal IPv6 probe tool for steer-case.sh (no scapy). Packets carry a tag.
#   pkt6.py send <src> <dst> <tag> [icmpv6 type]         via the routing table
#   pkt6.py tunsend <tun> <src> <dst> <tag> [type]       written into the TUN
#   pkt6.py tunread <tun> <seconds>                      print tags from the TUN
#   pkt6.py sniff <dev> <seconds>                        print tags received on dev
import fcntl
import ipaddress
import os
import select
import socket
import struct
import sys
import time

TUNSETIFF = 0x400454CA
IFF_TUN, IFF_NO_PI, IFF_MULTI_QUEUE = 0x0001, 0x1000, 0x0100
MAGIC = b"steer-case:"


def packet(src, dst, tag, icmp=None):
    data = MAGIC + tag.encode() + b";"
    # Forwarding checks no L4 checksum, so it stays 0.
    if icmp is None:
        proto, l4 = 17, struct.pack("!HHHH", 40000, 53, 8 + len(data), 0)
    else:
        proto, l4 = 58, struct.pack("!BBHI", int(icmp), 0, 0, 0)
    head = struct.pack("!IHBB", 6 << 28, len(l4) + len(data), proto, 64)
    return head + ipaddress.IPv6Address(src).packed + ipaddress.IPv6Address(dst).packed + l4 + data


def tun(name):
    fd = os.open("/dev/net/tun", os.O_RDWR)
    fcntl.ioctl(fd, TUNSETIFF, struct.pack("16sH", name.encode(), IFF_TUN | IFF_NO_PI | IFF_MULTI_QUEUE))
    return fd


def read_tags(fd, seconds):
    end = time.time() + seconds
    while (left := end - time.time()) > 0:
        if select.select([fd], [], [], left)[0]:
            p = os.read(fd, 65535)
            if MAGIC in p:
                print(p.split(MAGIC, 1)[1].split(b";", 1)[0].decode("ascii", "replace"), flush=True)


mode, args = sys.argv[1], sys.argv[2:]
if mode == "send":
    # IPPROTO_RAW: the IPv6 header is included, so any source can be sent.
    s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_RAW)
    s.sendto(packet(*args), (args[1], 0))
elif mode == "tunsend":
    os.write(tun(args[0]), packet(*args[1:]))
elif mode == "tunread":
    read_tags(tun(args[0]), float(args[1]))
elif mode == "sniff":
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x86DD))
    s.bind((args[0], 0))
    read_tags(s.fileno(), float(args[1]))
else:
    sys.exit("unknown mode " + mode)
