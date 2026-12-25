"""A pretend road between two ends of a real TCP connection, for making captures with a known problem.

Linux's own TCP does all the talking. This program only carries the packets: it reads them from a TUN device, holds them
for the trip time, drops some, limits the speed, and hands them back with the two addresses swapped, so the machine
talks to itself as if to a computer far away. It also writes down every packet that passes the reader's end.

    unshare -n python3 slow/lab/link.py out.pcapng --trip 80 --loss 0.02 --think 0.5 --nap 0

Needs Linux and root. Nothing leaves the machine: the private network namespace has no other way out.
"""

import argparse
import fcntl
import heapq
import json
import os
import random
import select
import socket
import struct
import threading
import time

HERE, THERE, PORT = "10.9.0.1", "10.9.0.2", 8080


def tun():
    fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK)
    fcntl.ioctl(fd, 0x400454CA, struct.pack("16sH", b"road", 0x0001 | 0x1000))  # TUNSETIFF: IFF_TUN | IFF_NO_PI
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    address = lambda ip: struct.pack("HH4s8x", socket.AF_INET, 0, socket.inet_aton(ip))  # noqa: E731
    fcntl.ioctl(s, 0x8916, struct.pack("16s16s", b"road", address(HERE)))  # SIOCSIFADDR
    fcntl.ioctl(s, 0x891C, struct.pack("16s16s", b"road", address("255.255.255.0")))  # SIOCSIFNETMASK
    fcntl.ioctl(s, 0x8914, struct.pack("16sH14x", b"road", 0x0001 | 0x0040))  # SIOCSIFFLAGS: up, running
    return fd


def block(kind, body):
    body += b"\0" * (-len(body) % 4)
    size = len(body) + 12
    return struct.pack("<II", kind, size) + body + struct.pack("<I", size)


class Road(threading.Thread):
    """Every packet goes from HERE to THERE. Swapping the addresses turns it into one that arrives at HERE."""

    def __init__(self, fd, path, trip, loss, rate, rng):
        super().__init__(daemon=True)
        self.fd, self.half, self.loss, self.rate, self.rng = fd, trip / 2000, loss, rate, rng
        self.queue, self.free, self.count, self.dropped, self.going = [], 0.0, 0, 0, True
        self.out = open(path, "wb")
        self.out.write(block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)))
        self.out.write(block(1, struct.pack("<HHI", 101, 0, 65535) + struct.pack("<HHB3x", 9, 1, 9) + struct.pack("<HH", 0, 0)))  # raw IP, nanoseconds

    def note(self, packet):
        now = time.time_ns()
        self.out.write(block(6, struct.pack("<IIIII", 0, now >> 32, now & 0xFFFFFFFF, len(packet), len(packet)) + packet))

    def run(self):
        while self.going:
            wait = max(0, self.queue[0][0] - time.monotonic()) if self.queue else 0.05
            if select.select([self.fd], [], [], min(wait, 0.05))[0]:
                while True:
                    try:
                        packet = os.read(self.fd, 65535)
                    except BlockingIOError:
                        break
                    if packet[0] >> 4 != 4 or packet[9] != 6:
                        continue
                    from_server = struct.unpack_from("!H", packet, 20)[0] == PORT
                    now = time.monotonic()
                    if not from_server:
                        self.note(packet)  # leaving the reader's end
                    # Only data from the server is ever lost, never the opening or closing words.
                    elif len(packet) > 500 and self.rng.random() < self.loss:
                        self.dropped += 1
                        continue
                    start = now
                    if from_server and self.rate:
                        start = self.free = max(now, self.free) + len(packet) * 8 / self.rate
                    self.count += 1
                    heapq.heappush(self.queue, (start + self.half, self.count, from_server, packet))
            while self.queue and self.queue[0][0] <= time.monotonic():
                _, _, from_server, packet = heapq.heappop(self.queue)
                packet = packet[:12] + packet[16:20] + packet[12:16] + packet[20:]
                if from_server:
                    self.note(packet)  # arriving at the reader's end
                os.write(self.fd, packet)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("out")
    p.add_argument("--trip", type=float, default=2, help="round trip, ms")
    p.add_argument("--loss", type=float, default=0, help="share of data packets lost")
    p.add_argument("--rate", type=float, default=0, help="bits a second, 0 for no limit")
    p.add_argument("--think", type=float, default=0, help="seconds the server thinks before it answers")
    p.add_argument("--nap", type=float, default=0, help="seconds the reader rests after every 16 kB")
    p.add_argument("--size", type=int, default=400_000)
    p.add_argument("--seed", type=int, default=1)
    a = p.parse_args()
    fd = tun()
    fcntl.ioctl(fd, 0x400454D0, 0)  # TUNSETOFFLOAD: none, so each read is one ordinary packet
    road = Road(fd, a.out, a.trip, a.loss, a.rate, random.Random(a.seed))
    road.start()
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HERE, PORT))
    server.listen(1)

    def serve():
        c, _ = server.accept()
        c.recv(1000)
        time.sleep(a.think)
        c.sendall(b"HTTP/1.0 200 OK\r\n\r\n" + b"porch " * (a.size // 6))
        c.shutdown(socket.SHUT_WR)
        c.recv(1)
        c.close()

    threading.Thread(target=serve, daemon=True).start()
    began = time.monotonic()
    c = socket.socket()
    if a.nap:
        c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 32_768)
    c.connect((THERE, PORT))
    c.sendall(b"GET / HTTP/1.0\r\n\r\n")
    got = rested = 0
    since = 0
    while data := c.recv(16_384):
        got += len(data)
        since += len(data)
        if a.nap and since >= 16_384:
            since -= 16_384
            time.sleep(a.nap)
            rested += a.nap
    took = time.monotonic() - began
    c.close()
    time.sleep(0.05 + a.trip / 500)
    road.going = False
    road.join()
    road.out.close()
    print(json.dumps({"trip": a.trip, "loss": a.loss, "rate": a.rate, "think": a.think, "nap": a.nap, "size": a.size, "seed": a.seed, "took": round(took, 4), "got": got, "dropped": road.dropped, "rested": round(rested, 4)}))


if __name__ == "__main__":
    main()
