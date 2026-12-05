#!/usr/bin/env python3
"""Temporarily drop LAN egress during the v1.0.2 DHCP snapshot."""

import argparse
import os
import socket
import struct


RTM_NEWQDISC = 36
RTM_DELQDISC = 37
RTM_NEWTFILTER = 44
NLM_REQUEST_ACK = 0x005
NLM_CREATE_EXCLUSIVE = 0x600
TC_H_CLSACT = 0xFFFFFFF1
TC_H_EGRESS = 0xFFFFFFF3
TCA_KIND = 1
TCA_OPTIONS = 2


def attr(kind, data):
    size = 4 + len(data)
    return struct.pack("=HH", size, kind) + data + b"\0" * (-size % 4)


def change(command, index, handle, parent, info, attributes):
    payload = struct.pack("=BBHiIII", socket.AF_UNSPEC, 0, 0, index, handle, parent, info)
    payload += attributes
    flags = NLM_REQUEST_ACK
    if command != RTM_DELQDISC:
        flags |= NLM_CREATE_EXCLUSIVE
    header = struct.pack("=IHHII", 16 + len(payload), command, flags, 1, 0)
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE) as sock:
        sock.sendto(header + payload, (0, 0))
        response = sock.recv(4096)
    _, kind, _, seq, _ = struct.unpack_from("=IHHII", response)
    if kind != 2 or seq != 1:  # NLMSG_ERROR also carries successful ACKs.
        raise RuntimeError("Unexpected rtnetlink reply")
    error = -struct.unpack_from("=i", response, 16)[0]
    if error:
        raise OSError(error, os.strerror(error))


def gate(index, apply):
    command = RTM_NEWQDISC if apply else RTM_DELQDISC
    change(command, index, 0xFFFF0000, TC_H_CLSACT, 0, attr(TCA_KIND, b"clsact\0"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("add", "del"))
    parser.add_argument("interface")
    args = parser.parse_args()
    index = socket.if_nametoindex(args.interface)
    if args.command == "del":
        gate(index, False)
        return

    # Create exclusively so abnormally configured interfaces keep their qdisc.
    gate(index, True)
    try:
        drop = struct.pack("=IIiii", 0, 0, 2, 0, 0)  # tc_gact with TC_ACT_SHOT
        action = attr(TCA_KIND, b"gact\0") + attr(TCA_OPTIONS, attr(2, drop))
        actions = attr(2, attr(1, action))  # TCA_MATCHALL_ACT
        software_only = attr(3, struct.pack("=I", 1))  # TCA_CLS_FLAGS_SKIP_HW
        options = attr(TCA_OPTIONS, actions + software_only)
        protocol = (1 << 16) | socket.htons(0x0003)  # priority 1, ETH_P_ALL
        change(RTM_NEWTFILTER, index, 0, TC_H_EGRESS, protocol, attr(TCA_KIND, b"matchall\0") + options)
    except Exception:
        gate(index, False)
        raise


if __name__ == "__main__":
    main()
