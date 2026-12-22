"""Does the server's exit let a friend's program reach you? (T231)

A remote desktop or a call needs the other side to reach YOU. When you are on a DNet Engine server, "you" are the server's
address, and whether a stranger's packet is let through to your connection is up to the server and its cloud's firewall:

  OPEN     a packet from somewhere you never spoke to reached your connection: a friend on a mobile network whose carrier is
           strict about who may answer a program (very common) can still reach you.
  CLOSED   only the address you already spoke to can answer: such a friend cannot reach you, and Parsec says -6023.

How it tests, with nothing leaving your computer but a few small packets, and one of them to the server itself:
  1. Through the connection (DNet Engine connected, any method) a socket asks a public STUN server what address it comes from:
     that is the server's address and the port your connection uses.
  2. A second socket sends one small packet to exactly that address and port, from outside the connection (the server's own address
     is always reached directly), so to the server it is a stranger.
  3. If the first socket receives it, the exit is open.

    python Check-OpenExit.py

Connect DNet Engine first. Disconnect when done. Python 3 only; no packages.
"""
import os
import socket
import struct
import sys

STUN = ("stun.l.google.com", 19302)
MAGIC = 0x2112A442


def mapped_address(sock):
    """Ask the STUN server what address this socket appears from."""
    txid = os.urandom(12)
    sock.sendto(struct.pack(">HHI", 0x0001, 0, MAGIC) + txid, STUN)
    data, _ = sock.recvfrom(2048)
    pos = 20
    while pos + 4 <= len(data):
        kind, length = struct.unpack(">HH", data[pos : pos + 4])
        body = data[pos + 4 : pos + 4 + length]
        if kind == 0x0020 and length >= 8 and body[1] == 1:  # XOR-MAPPED-ADDRESS, IPv4
            port = struct.unpack(">H", body[2:4])[0] ^ (MAGIC >> 16)
            ip = bytes(a ^ b for a, b in zip(body[4:8], struct.pack(">I", MAGIC)))
            return socket.inet_ntoa(ip), port
        pos += 4 + length + (-length % 4)
    raise RuntimeError("the STUN server's answer had no address")


def main():
    a = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    a.settimeout(4)
    try:
        ip, port = mapped_address(a)
    except OSError as error:
        print(f"Could not ask the STUN server ({error}). Is DNet Engine connected?")
        return 2
    print(f"Through your connection you appear as {ip}:{port}.")

    b = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    probe = b"dnet-open-exit-" + os.urandom(6).hex().encode()
    b.sendto(probe, (ip, port))
    a.settimeout(4)
    try:
        data, source = a.recvfrom(2048)
    except socket.timeout:
        print(
            "CLOSED: a packet from a stranger did not reach your connection.\n"
            "A friend on a network that is strict about who may answer (many mobile carriers) cannot reach you; Parsec would say -6023.\n"
            "The server may not accept it (see 'open_exit' in docs/parsec-and-restricted-networks.md), or the cloud's own firewall\n"
            "is not allowing UDP ports 32768 to 60999 in from anywhere."
        )
        return 1
    if data == probe:
        print(f"OPEN: a packet from {source[0]}, an address you never spoke to, reached your connection.")
        return 0
    print("Something answered, but not the test packet; run it again.")
    return 3


if __name__ == "__main__":
    sys.exit(main())
