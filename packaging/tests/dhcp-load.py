#!/usr/bin/env python3
"""Many new devices at once on one interface: each asks, chooses and gets an address, and asks again if
no answer comes. Fails if an address is given twice, or if it takes longer than allowed.

Usage: dhcp-load.py <interface> <devices> <seconds> [<first number>]
With TELL=1 in the environment, it says at once who has got which address. With SPREAD, the devices come
one after another within so many seconds.
"""
import os
import random
import select
import socket
import struct
import sys
import time

interface, count, longest = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
first = int(sys.argv[4]) if len(sys.argv) > 4 else 0
DISCOVER, OFFER, REQUEST, ACK, NAK = 1, 2, 3, 5, 6
wire = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
wire.bind((interface, 0))
wire.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)


def checksum(data):
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total > 0xFFFF:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def send(mac, transaction, kind, options=b""):
    message = struct.pack("!4BIHH16s16s192s", 1, 1, 6, 0, transaction, 0, 0, b"", mac, b"")
    message += bytes([99, 130, 83, 99, 53, 1, kind]) + options + b"\xff"
    udp = struct.pack("!4H", 68, 67, 8 + len(message), 0) + message
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0, b"\0" * 4, b"\xff" * 4)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    wire.send(b"\xff" * 6 + mac + b"\x08\x00" + ip + udp)


def receive():
    packet = wire.recv(2048)
    # Only from the port of a server to the port of a device.
    if len(packet) < 282 or packet[23] != 17 or packet[34:38] != b"\0\x43\0\x44":
        return None
    message = packet[42:]
    options, at = {}, 240
    while at < len(message) and message[at] != 255:
        if message[at] == 0:
            at += 1
            continue
        options[message[at]] = message[at + 2 : at + 2 + message[at + 1]]
        at += 2 + message[at + 1]
    return message[28:34], struct.unpack("!I", message[4:8])[0], message[16:20], options


class Device:
    def __init__(self, number):
        self.mac = bytes([2, 7]) + struct.pack("!I", number)
        self.transaction = random.getrandbits(32)
        self.address = self.choice = None
        self.again = 0.0

    def ask(self, now):
        # As real devices do it: again after a while, from the start.
        self.again = now + 1.5
        self.choice = None
        send(self.mac, self.transaction, DISCOVER)


devices = {device.mac: device for device in map(Device, range(first, first + count))}
start = time.monotonic()
for place, device in enumerate(devices.values()):
    device.again = start + float(os.environ.get("SPREAD", 0)) * place / count
waiting = count
while waiting and time.monotonic() - start < longest:
    now = time.monotonic()
    for device in devices.values():
        if device.address is None and device.again <= now:
            device.ask(now)
    while select.select([wire], [], [], 0.02)[0]:
        found = receive()
        if not found or found[0] not in devices:
            continue
        mac, transaction, address, options = found
        device = devices[mac]
        if transaction != device.transaction or device.address:
            continue
        kind = options[53][0]
        if kind == OFFER and device.choice is None:
            device.choice = address
            send(mac, transaction, REQUEST, b"\x32\x04" + address + b"\x36\x04" + options[54])
        elif kind == ACK:
            device.address = address
            if os.environ.get("TELL"):
                print("CONFIRMED", socket.inet_ntoa(address), mac.hex(":"), flush=True)
            waiting -= 1
        elif kind == NAK:
            device.again = 0.0
        if time.monotonic() - now > 0.2:
            break
took = time.monotonic() - start
addresses = [device.address for device in devices.values() if device.address]
twice = len(addresses) - len(set(addresses))
print(f"{len(addresses)} of {count} devices have an address after {took:.2f} s, {twice} twice")
sys.exit(waiting > 0 or twice > 0)
