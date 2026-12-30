#!/usr/bin/env python3
"""Check a lost hard append reply across three private RU-05 server lives.

The wire observer captures the receipt without acknowledging it. A malformed
continuation on the retained number must close the connection without a
reply. Within the same life the exact request still replays byte-for-byte.
The foreground daemon has
no independent custody witness across lives, so the same retry must return
RequestInDoubt and leave the durable log unchanged after each restart.
"""

import argparse
from pathlib import Path
import runpy
import secrets
import signal
import socket
import struct
import tempfile


wire = runpy.run_path(str(Path(__file__).with_name("legacy_process.py")))
Client, Server, Fields = (wire[k] for k in ("Client", "Server", "Fields"))
APPEND, HELLO, TIMEOUT = (wire[k] for k in ("APPEND", "HELLO", "TIMEOUT"))
FRAME_BYTES, frames = (wire[k] for k in ("FRAME_BYTES", "frames"))
NODE, AT, GENESIS = (wire[k] for k in ("NODE", "AT", "GENESIS"))
answer, success, require = (wire[k] for k in ("answer", "success", "require"))


class ResumedClient(Client):
    def __init__(self, endpoint, store, client_id):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.seen = 0
        try:
            self.sock.settimeout(TIMEOUT)
            self.sock.connect(str(endpoint))
            info = store.stat()
            self.send(HELLO, 0, struct.pack("<HHI16sQQ", 1, 1, 1, client_id,
                                           info.st_dev & 0xFFFFFFFFFFFFFFFF, info.st_ino))
            r = Fields(success(answer(self.read_exact, HELLO, 0), HELLO))
            require(struct.unpack("<HHI", r.take(8)) == (1, 0, 0x00010009), "wrong WELCOME version/ABI")
            self.store, self.life = r.take(16), r.take(16)
            require(r.field(32) == NODE, "wrong WELCOME node")
            newest, seen, requests, budget, frame_bytes = struct.unpack("<QQIII", r.take(28))
            r.finish()
            require((newest, seen) == (1, 0), f"RESUME has wrong pending floors: {(newest, seen)}")
            require(requests > 0 and budget > 0 and frame_bytes == wire["FRAME_BYTES"], "invalid WELCOME limits")
        except BaseException:
            self.sock.close()
            raise


def observe_append(client, payload):
    require(client.seen == 0, "test unexpectedly acknowledged the lost answer")
    client.send(APPEND, 1, payload)
    return answer(client.read_exact, APPEND, 1)


def reject_malformed_retry(client, payload):
    require(client.seen == 0, "malformed retry would acknowledge the retained result")
    # Keep the first header correlated to the retained append. The next
    # header has a valid offset and length but names a different request.
    body = payload.ljust(FRAME_BYTES + 1, b"\0")
    first_header, first_body, _, _ = frames(APPEND, 1, 1, 0, body)
    _, _, foreign_header, _ = frames(APPEND, 1, 2, 0, body)
    client.sock.sendall(first_header)
    client.sock.sendall(first_body)
    client.sock.sendall(foreign_header)
    # Leave the write side open. A server waiting for more bytes must time
    # out the test, not appear to pass because the sender closed first.
    try:
        received = client.sock.recv(1)
    except ConnectionResetError:
        return
    require(received == b"", "malformed retained retry received reply bytes instead of EOF/reset")


def read_receipt(reply, marker):
    result = Fields(success(reply, APPEND))
    raw = result.field(16384)
    result.finish()
    rows = list(wire["receipt_rows"](raw))
    require(len(rows) == 1, "append did not return exactly one receipt")
    sequence, prev, digest, kind, at, body, _ = rows[0]
    require((sequence, prev, kind, at, body) == (1, GENESIS, b"note", AT, wire["body_for"](marker)),
            "append receipt does not match the offered row")
    require(digest == wire["row_hash"](prev, sequence, kind, at, NODE, body), "append receipt hash mismatch")
    return raw


def verify_durable(server, endpoint, store_id, life, raw):
    with Client(endpoint, server.store, secrets.token_bytes(16)) as reader:
        require((reader.store, reader.life) == (store_id, life), "independent reader connected to another store/life")
        require(reader.head() == 1, "durable log lost or duplicated the pending append")
        require(reader.read(1, 2) == raw, "durable receipt changed")


def run(binary):
    client_id = secrets.token_bytes(16)
    marker = "restart.pending"
    payload = wire["append_payload"](marker)
    with tempfile.TemporaryDirectory(prefix="rur-restart-", dir="/tmp") as work:
        with Server(binary, Path(work).resolve()) as server:
            server.env.pop("NOTIFY_SOCKET", None)
            endpoint = server.start()
            with Client(endpoint, server.store, client_id) as client:
                store_id, first_life = client.store, client.life
                original_reply = observe_append(client, payload)
                raw = read_receipt(original_reply, marker)
            # Closing the writer socket abandons the reply without issuing a
            # request bearing Seen=1. A separate identity verifies durability.
            verify_durable(server, endpoint, store_id, first_life, raw)
            with ResumedClient(endpoint, server.store, client_id) as malformed:
                require((malformed.store, malformed.life) == (store_id, first_life),
                        "malformed RESUME changed store/life")
                reject_malformed_retry(malformed, payload)
            with ResumedClient(endpoint, server.store, client_id) as client:
                require((client.store, client.life) == (store_id, first_life), "same-life RESUME changed store/life")
                require(observe_append(client, payload) == original_reply, "same-life reply was not byte-exact")
            verify_durable(server, endpoint, store_id, first_life, raw)

            life_ids = {first_life}
            for cut in (1, 2):
                server.stop(signal.SIGKILL, -signal.SIGKILL)
                endpoint = server.start()
                with ResumedClient(endpoint, server.store, client_id) as client:
                    require(client.store == store_id, f"restart {cut} changed store identity")
                    require(client.life not in life_ids, f"restart {cut} reused a life")
                    life_ids.add(client.life)
                    retry = observe_append(client, payload)
                    require(retry == (12, b"RequestInDoubt", b""), f"restart {cut} returned {retry!r}")
                    verify_durable(server, endpoint, store_id, client.life, raw)
            server.stop(signal.SIGTERM, 0)
    print("RU-05 restart pending PASS (malformed retry closed, exact same-life replay, "
          "two in-doubt restarts, one byte-exact durable row)")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("server", type=Path, help="built rural-server executable")
    args = parser.parse_args()
    run(args.server.resolve(strict=True))


if __name__ == "__main__":
    main()
