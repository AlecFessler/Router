"""Exercise the real DNS service from the isolated LAN in v1_smoke.sh."""
import socket
import struct
import time
from pathlib import Path

gateway = ("192.168.86.1", 53)
public = socket.inet_aton("198.51.100.1")


def query(name, qtype=1, ident=0x1234, edns=False):
    labels = b"".join(bytes([len(s)]) + s.encode() for s in name.split("."))
    message = struct.pack("!6H", ident, 0x0100, 1, 0, 0, edns)
    message += labels + b"\0" + struct.pack("!HH", qtype, 1)
    if edns:
        message += struct.pack("!BHHIH", 0, 41, 1232, 0x8000, 0)
    return message


def udp(message):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(5)
        sock.sendto(message, gateway)
        reply, peer = sock.recvfrom(65535)
        assert peer == gateway and reply[:2] == message[:2]
        return reply


def frame(message):
    return struct.pack("!H", len(message)) + message


def recv_frame(reader):
    size, = struct.unpack("!H", reader.read(2))
    reply = reader.read(size)
    assert len(reply) == size
    return reply


def publish(contents):
    tmp = Path("dns-blocklist.next")
    tmp.write_text(contents)
    tmp.replace("dns-blocklist.txt")


# Before a list has been installed, the same endpoint answers upstream.
assert udp(query("blocked.v1.test")).endswith(public)
publish("# Number of entries: 1\nblocked.v1.test\n")
deadline = time.monotonic() + 15
while not udp(query("blocked.v1.test")).endswith(bytes(4)):
    assert time.monotonic() < deadline, "list did not reload"
    time.sleep(0.25)

assert udp(query("IMG.BLOCKED.v1.test")).endswith(bytes(4))
assert udp(query("notblocked.v1.test")).endswith(public)
nodata = udp(query("img.blocked.v1.test", 65))
assert struct.unpack_from("!HHH", nodata, 2) == (0x8180, 1, 0)
edns = udp(query("img.blocked.v1.test", 28, edns=True))
assert edns[6:12] == bytes.fromhex("000100000001")
assert edns[-27:-11] == bytes(16) and edns[-11:] == bytes.fromhex("00002904d0000080000000")

with socket.create_connection(gateway, timeout=5) as tcp, tcp.makefile("rb") as reader:
    blocked = frame(query("img.blocked.v1.test", 28))
    allowed = frame(query("v1.test", ident=0x1235))
    tcp.sendall(blocked[:1])
    time.sleep(0.02)
    tcp.sendall(blocked[1:] + allowed)
    reply = recv_frame(reader)
    assert reply[:2] == bytes.fromhex("1234") and reply.endswith(bytes(16))
    reply = recv_frame(reader)
    assert reply[:2] == bytes.fromhex("1235") and reply.endswith(public)

# A broken replacement must leave the previous filter active.
publish("# Number of entries: 2\nunrelated.test\n")
deadline = time.monotonic() + 15
while "IncompleteList" not in Path("dns.log").read_text():
    assert time.monotonic() < deadline, "invalid refresh was not checked"
    time.sleep(0.25)
assert udp(query("img.blocked.v1.test")).endswith(bytes(4))
