#!/usr/bin/env python3
"""Export LAN DHCP state from the known v1.0.2 release without stopping it."""
import argparse
import ctypes as C
import hashlib
import ipaddress
import os
from pathlib import Path
import struct
import time
import zlib

# Verified against the deployed non-PIE x86-64 artifact and its DWARF.
RELEASE_HASH = "e3dc2478d0071da0614124128c28bd4c8350387919194b595e751de91ef6494b"
LAN = ipaddress.IPv4Address("192.168.86.1").packed
DHCP = 0x10EB260
HEADER = 4096
LEASE_RECORD = 320
LEASE_BANK = 256 * LEASE_RECORD


class Iovec(C.Structure):
    _fields_ = [("base", C.c_void_p), ("length", C.c_size_t)]


readv = C.CDLL(None, use_errno=True).process_vm_readv
readv.argtypes = [C.c_int, C.POINTER(Iovec), C.c_ulong, C.POINTER(Iovec), C.c_ulong, C.c_ulong]
readv.restype = C.c_ssize_t


def process_read(pid, address, size):
    if not size:
        return b""
    if not 0x10000 <= address < (1 << 56) or address + size >= (1 << 56) or size > (1 << 20):
        raise ValueError("table span falls outside the supported ABI")
    output = C.create_string_buffer(size)
    local = Iovec(C.addressof(output), size)
    remote = Iovec(address, size)
    n = readv(pid, C.byref(local), 1, C.byref(remote), 1, 0)
    if n < 0:
        error = C.get_errno()
        raise OSError(error, os.strerror(error))
    if n != size:
        raise ValueError("short process read")
    return output.raw


def columns(data, capacity, lengths, widths):
    offset = 0
    for width in widths:
        yield tuple(data[offset + i * width:offset + (i + 1) * width] for i in range(lengths))
        offset += width * capacity


def timestamp(raw):
    return int.from_bytes(raw[:12], "little", signed=True)


def snapshot(pid):
    read = lambda address, size: process_read(pid, address, size)
    dhcp = read(DHCP, 152)
    # MultiArrayList stores field arrays in alignment order. Equal-alignment
    # columns retain declaration order in this release.
    address, length, capacity = struct.unpack_from("<QQQ", dhcp, 72)
    if not 0 <= length <= capacity <= 253:
        raise ValueError("inconsistent lease table size")
    widths = (16, 257, 6, 4, 1)
    leases = tuple(columns(read(address, capacity * sum(widths)), capacity, length, widths))

    addr, length, capacity = struct.unpack_from("<QQQ", dhcp, 120)
    if not 0 <= length <= min(capacity, 253) or capacity > 1024:
        raise ValueError("inconsistent quarantine table size")
    exclusions = read(addr, length * 48)
    tags = []
    for index in range(length):
        addr, size = struct.unpack_from("<QQ", exclusions, index * 48 + 24)
        if addr and size <= 255 and size % 4 == 0:
            tags.append(read(addr, size))
        else:
            tags.append(None)
    return leases, exclusions, tuple(tags)


def stable_snapshot(pid):
    last_error = "table changed during the read"
    for _ in range(20):
        try:
            first = snapshot(pid)
            second = snapshot(pid)
        except ValueError as error:
            last_error = str(error)
            continue
        if first == second:
            return first
    raise ValueError(f"could not obtain two matching snapshots ({last_error})")


def check_mac(mac):
    if len(mac) != 6 or not any(mac) or mac[0] & 1:
        raise ValueError("expected a unicast MAC address")
    return mac


def check_lan_ip(ip):
    if ip[:3] != LAN[:3] or not 2 <= ip[3] <= 254:
        raise ValueError("lease does not belong to the deployed LAN")


def encode(raw, lan_mac, boot_ns, real_ns):
    leases, exclusions, tags = raw
    epoch_ms = lambda ns: (real_ns + ns - boot_ns) // 1_000_000
    state_file = bytearray(HEADER + 2 * LEASE_BANK)
    state_file[:18] = b"DHCPAB01" + LAN + lan_mac
    # Imported records start at generation 1, in bank B.
    bank_b = HEADER + LEASE_BANK
    bindings = 0
    known_owners = 0
    identities = set()
    used = set()

    def lease_record(ip, kind, deadline, mac=bytes(6), data=b"", quarantine=0):
        check_lan_ip(ip)
        if ip in used:
            raise ValueError("overlapping DHCP records")
        used.add(ip)
        offset = bank_b + ip[3] * LEASE_RECORD
        record = bytearray(LEASE_RECORD)
        struct.pack_into("<Qq4s6sHBB", record, 0, 1, epoch_ms(deadline), ip, mac, quarantine, kind, len(data))
        record[30:30 + len(data)] = data
        struct.pack_into("<I", record, LEASE_RECORD - 4, zlib.crc32(record[:-4]))
        state_file[offset:offset + LEASE_RECORD] = record

    for deadline, client, mac, ip, state in zip(*leases):
        if state == b"\x00":
            continue
        if state != b"\x01" or client[0] > 1:
            raise ValueError("invalid DHCP state or client tag")
        expires = timestamp(deadline)
        if expires > boot_ns + 86_401 * 10**9:
            raise ValueError("implausible LAN lease deadline")
        check_mac(mac)
        data = client[2:2 + client[1]] if client[0] == 0 else b""
        if client[0] == 1 and client[1:7] != mac:
            raise ValueError("MAC client identity does not match binding")
        known_owners += 1
        if expires <= boot_ns:
            lease_record(ip, 0, expires, mac)
            continue
        identity = (client[0], data if client[0] == 0 else mac)
        if identity in identities:
            raise ValueError("duplicate client identity")
        identities.add(identity)
        lease_record(ip, 2 if client[0] == 0 else 1, timestamp(deadline), mac, data)
        bindings += 1

    for index, vlan in enumerate(tags):
        row = exclusions[index * 48:][:48]
        seconds = struct.unpack_from("<q", row, 16)[0]
        deadline = timestamp(row)
        if not 600 <= seconds <= 3600 or deadline > boot_ns + 3601 * 10**9:
            raise ValueError("implausible quarantine record")
        lease_record(row[40:44], 3 if vlan is None else 4, deadline, data=vlan or b"", quarantine=seconds)

    return state_file, (bindings, len(tags), known_owners)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pid", required=True, type=int)
    parser.add_argument("--lan-mac", required=True, type=lambda value: check_mac(bytes.fromhex(value.replace(":", ""))))
    parser.add_argument("--output-dir", type=Path, help="new directory for seed files, omit for a read-only check")
    args = parser.parse_args()
    try:
        if args.pid <= 0:
            raise ValueError("expected a positive router PID")
        with Path(f"/proc/{args.pid}/exe").open("rb") as exe:
            if hashlib.file_digest(exe, "sha256").hexdigest() != RELEASE_HASH:
                raise ValueError("unsupported router binary, expected the deployed v1.0.2 release")
        raw = stable_snapshot(args.pid)
        boot_ns = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        state, counts = encode(raw, args.lan_mac, boot_ns, time.time_ns())
        if args.output_dir:
            args.output_dir.mkdir(mode=0o700)
            fd = os.open(args.output_dir / "dhcp-leases.v1", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(fd, "wb") as file:
                file.write(state)
                file.flush()
                os.fsync(file.fileno())
            directory = os.open(args.output_dir, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        print("LAN bindings=%d, quarantines=%d, known LAN owners=%d" % counts)
    except (OSError, ValueError) as error:
        parser.exit(1, f"state import: {error}\n")


if __name__ == "__main__":
    main()
