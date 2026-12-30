#!/usr/bin/env python3
"""Exercise RU-05 SIGTERM with a stalled Unix-socket answer, then reopen."""

import argparse
import array
import fcntl
from pathlib import Path
import select
import signal
import socket
import struct
import subprocess
import tempfile
import termios

from legacy_process import (
    FRAME_BYTES,
    GET,
    HEADER,
    PUT,
    TIMEOUT,
    Client,
    Failure,
    Fields,
    Server,
    field,
    require,
)


BLOB = bytes(range(256)) * (3 * FRAME_BYTES // 256)


def whole(address):
    return address + struct.pack("<BQQ", 1, 0, 0)


def begin_stalled_read(client, address):
    client.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    number = client.seen + 1
    client.send(GET, number, whole(address))
    magic, op, kind, flags, length, code, serial, seen, total, zero = HEADER.unpack(
        client.read_exact(HEADER.size)
    )
    require((magic, op, kind, serial) == (b"RUR1", GET, 2, number), "wrong large-read answer")
    require(flags == code == seen == zero == 0, "large read failed before egress")
    require(length == FRAME_BYTES and total == len(BLOB) + 8, "expected a fragmented blob answer")
    headers = (total + FRAME_BYTES - 1) // FRAME_BYTES
    return total + (headers - 1) * HEADER.size


def verify_stalled(client, unread):
    # Wait for body bytes, but leave them in the kernel receive buffer. The
    # first header was drained to prove this is the expected successful GET.
    readable, _, _ = select.select([client.sock], [], [], TIMEOUT)
    require(readable, "no body arrived for the large-read answer")
    queued = array.array("i", [0])
    fcntl.ioctl(client.sock, termios.FIONREAD, queued, True)
    require(0 < queued[0] < unread, f"expected a partial answer in the socket, queued {queued[0]} of {unread}")


def run(binary):
    # Keep the private runtime path below the AF_UNIX path limit on both hosts.
    with tempfile.TemporaryDirectory(prefix="rur05-stop-", dir=Path("/tmp").resolve()) as work:
        with Server(binary, Path(work)) as server:
            endpoint = server.start()
            with Client(endpoint, server.store, b"\x01" * 16) as stalled, \
                    Client(endpoint, server.store, b"\x02" * 16) as active:
                store_id, initial_life = stalled.store, stalled.life
                seq, before = active.append("before-stalled-read")
                require(seq == 1, "fresh store did not start at receipt one")
                address = stalled.call(PUT, field(BLOB))
                require(len(address) == 34 and address[:2] == b"\x1e\x20", "invalid arena address")
                unread = begin_stalled_read(stalled, address)

                # This round trip confirms another connection made durable
                # progress after the large answer began. Never drain the rest
                # of the large answer or close that socket before shutdown.
                seq, during = active.append("while-read-stalled")
                require(seq == 2, "wrong durable sequence during stalled read")
                verify_stalled(stalled, unread)
                try:
                    server.stop(signal.SIGTERM, 0)
                except subprocess.TimeoutExpired as exc:
                    raise Failure("SIGTERM did not finish while the output peer stayed stalled") from exc

            endpoint = server.start()
            with Client(endpoint, server.store, b"\x03" * 16) as reopened:
                require(reopened.store == store_id and reopened.life != initial_life, "wrong reopened store or life")
                require(reopened.head() == 2, "durable head changed after shutdown")
                require(reopened.read(1, 2) == before + during, "durable receipt bytes changed after shutdown")
                value = Fields(reopened.call(GET, whole(address)))
                require(value.field() == BLOB, "acknowledged blob changed after shutdown")
                value.finish()
            server.stop(signal.SIGTERM, 0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("server", type=Path, help="foreground rural-server executable")
    args = parser.parse_args()
    run(args.server.resolve(strict=True))
    print("RU-05 shutdown PASS (stalled egress canceled; durable receipts and blob survived reopen)")


if __name__ == "__main__":
    main()
