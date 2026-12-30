#!/usr/bin/env python3
"""Exercise ABI 1.7, 1.8 and 1.9 consumers over private RUR1 sockets."""

import argparse
import concurrent.futures
import os
from pathlib import Path
import runpy
import signal
import socket
import struct
import subprocess
import tempfile

wire = runpy.run_path(str(Path(__file__).with_name("legacy_process.py")))
resume = runpy.run_path(str(Path(__file__).with_name("resume.py")))
Server, Fields = wire["Server"], wire["Fields"]
require, TIMEOUT = wire["require"], wire["TIMEOUT"]
HELLO, HEAD, APPEND, READ, U64 = (wire[key] for key in ("HELLO", "HEAD", "APPEND", "READ", "U64"))
HELLO_FIELDS = struct.Struct("<HHI16sQQ")
NODE = b"n19"


def fixture(server_binary, consumer, node):
    with tempfile.TemporaryDirectory(prefix="rur-abi-", dir="/tmp") as work:
        with Server(server_binary, Path(work).resolve()) as server:
            server.command = [str(server_binary), str(server.store), "--node", node]

            def run(*args, timeout=TIMEOUT):
                subprocess.run([consumer, *args], cwd=server.root, env=server.env,
                               check=True, timeout=timeout)

            server.start()
            if node == "n19":
                for head in range(3):
                    run("read", server.store, str(head))
                server.stop(signal.SIGTERM, 0)
                server.start()
                run("read", server.store, "3")
            else:
                run(server.store)
            server.stop(signal.SIGTERM, 0)


def fixture_group(server_binary, consumer):
    with tempfile.TemporaryDirectory(prefix="rur-abi-group-", dir="/tmp") as work:
        with Server(server_binary, Path(work).resolve()) as server:
            server.command = [str(server_binary), str(server.store), "--node", os.fsdecode(NODE)]
            evidence = server.root / "group-receipts.bin"

            def run(mode, *args):
                subprocess.run([consumer, mode, server.store, *args], cwd=server.root, env=server.env,
                               check=True, timeout=TIMEOUT * 8)

            server.start()
            run("served-group", evidence)
            server.stop(signal.SIGTERM, 0)
            run("offline-check")
            server.start()
            run("served-reopen", evidence)
            server.stop(signal.SIGTERM, 0)


class WrongStoreProxy(resume["Proxy"]):
    def __init__(self, server, endpoint, foreign, receipt_path):
        super().__init__(server, endpoint, receipt_path)
        self.foreign = foreign

    def wrong_store(self, original, resuming):
        client, _ = self.listener.accept()
        with client, socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as upstream:
            client.settimeout(TIMEOUT)
            upstream.settimeout(TIMEOUT)
            upstream.connect(str(self.foreign))
            request = resume["receive_request"](client, HELLO, 0)
            fields = HELLO_FIELDS.unpack(request[wire["HEADER"].size:])
            require(fields[:3] == (1, 1, int(resuming)) and fields[4:] == original[4:],
                    "wrong-store probe changed the original target")
            if resuming:
                require(fields[3] == original[3], "wrong-store resume changed client ID")
            upstream.sendall(request)
            frames = []

            def capture(size):
                data = resume["read_exact"](upstream, size)
                frames.append(data)
                return data

            require(wire["answer"](capture, HELLO, 0) == (11, b"WrongStore", b""),
                    "second daemon did not give the typed WrongStore refusal")
            require(upstream.recv(1) == b"", "second daemon kept the wrong-store connection open")
            client.sendall(b"".join(frames))

    def run(self):
        exchange = resume["exchange"]
        client, _ = self.listener.accept()
        with client, self.upstream() as upstream:
            client.settimeout(TIMEOUT)
            greeting, welcome, identity = exchange(client, upstream, HELLO, 0)
            original_hello = HELLO_FIELDS.unpack(greeting[wire["HEADER"].size:])
            require(original_hello[:3] == (1, 1, 0), "initial handshake was not a fresh connect")
            client.sendall(welcome)
            _, reply, result = exchange(client, upstream, HEAD, 1)
            require(result == U64.pack(0), "source store did not start empty")
            client.sendall(reply)
            original, dropped, result = exchange(client, upstream, APPEND, 2)
            fields = Fields(result)
            raw = fields.field()
            fields.finish()
            rows = list(wire["receipt_rows"](raw))
            require(len(rows) == 1 and rows[0][0] == 1 and rows[0][5] == b'{"w":"wrong-store pending","z":1}',
                    "dropped response did not contain the committed original append")
            with self.receipt_path.open("xb") as evidence:
                evidence.write(raw)
                evidence.flush()
                os.fsync(evidence.fileno())

        self.wrong_store(original_hello, resuming=False)
        self.wrong_store(original_hello, resuming=True)
        client, _ = self.listener.accept()
        with client, self.upstream() as upstream:
            client.settimeout(TIMEOUT)
            greeting, welcome, reattached = exchange(client, upstream, HELLO, 0)
            reopened = HELLO_FIELDS.unpack(greeting[wire["HEADER"].size:])
            require(reopened[:3] == (1, 1, 1) and reopened[3:] == original_hello[3:],
                    "same-store resume lost its original identity")
            require(reattached[8:40] == identity[8:40], "same-store resume changed store or life")
            client.sendall(welcome)
            retry, reply, _ = exchange(client, upstream, APPEND, 2)
            require(retry == original and reply == dropped, "same-store resume changed request or reply bytes")
            client.sendall(reply)
            for serial, op in enumerate((HEAD, READ, resume["BYE"]), 3):
                _, reply, result = exchange(client, upstream, op, serial)
                if op == HEAD:
                    require(result == U64.pack(1), "same-store retry applied the append twice")
                elif op == READ:
                    require(result == wire["field"](raw), "same-store read returned another receipt")
                client.sendall(reply)
        return raw


def audit_store(server, endpoint, expected):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as peer:
        peer.settimeout(TIMEOUT)
        peer.connect(str(endpoint))
        info = server.store.stat()
        hello = HELLO_FIELDS.pack(1, 1, 0, os.urandom(16), info.st_dev & 0xFFFFFFFFFFFFFFFF, info.st_ino)

        def call(op, number, payload):
            peer.sendall(b"".join(wire["frames"](op, 1, number, max(0, number - 1), payload)))
            return wire["success"](wire["answer"](lambda n: resume["read_exact"](peer, n), op, number), op)

        store, _, node = wire["parse_welcome"](call(HELLO, 0, hello))
        require(node == NODE, "direct audit connected to the wrong node")
        require(call(HEAD, 1, wire["field"](NODE)) == U64.pack(int(bool(expected))),
                "wrong-store control changed a durable head")
        query = wire["field"](NODE) + struct.pack("<QQ", 1, 2)
        require(call(READ, 2, query) == wire["field"](expected), "direct audit found unexpected receipt history")
        return store


def fixture_wrong_store(server_binary, consumer):
    with tempfile.TemporaryDirectory(prefix="rur-abi-route-", dir="/tmp") as work:
        private = Path(work).resolve()
        roots = [private / "source", private / "foreign"]
        for root in roots:
            root.mkdir(mode=0o700)
        with Server(server_binary, roots[0]) as source, Server(server_binary, roots[1]) as foreign:
            # One private socket runtime lets both real endpoints satisfy local
            # socket validation. Each daemon owns its own store directory.
            foreign.runtime = source.runtime
            foreign.env = source.env
            for server in (source, foreign):
                server.command = [str(server_binary), str(server.store), "--node", os.fsdecode(NODE)]
            endpoint = source.start()
            other = foreign.start()
            receipt = private / "dropped-receipt.bin"
            with WrongStoreProxy(source, endpoint, other, receipt) as proxy:
                with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                    worker = pool.submit(proxy.run)
                    result = subprocess.run([consumer, "wrong-store", source.store, receipt],
                                            cwd=private, env=source.env, timeout=TIMEOUT * 2,
                                            text=True, capture_output=True, check=False)
                    print(result.stdout + result.stderr, end="", flush=True)
                    require(result.returncode == 0, f"wrong-store C consumer exited {result.returncode}")
                    raw = worker.result(timeout=TIMEOUT)
            require(audit_store(source, endpoint, raw) != audit_store(foreign, other, b""),
                    "the two real daemons reported the same store identity")
            source.stop(signal.SIGTERM, 0)
            foreign.stop(signal.SIGTERM, 0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("server", type=Path)
    parser.add_argument("c17", type=Path)
    parser.add_argument("c18", type=Path)
    parser.add_argument("c19", type=Path)
    args = parser.parse_args()
    daemon = args.server.resolve(strict=True)
    for consumer, node in ((args.c17, "c17"), (args.c18, "n18"), (args.c19, "n19")):
        fixture(daemon, consumer.resolve(strict=True), node)
    consumer = args.c19.resolve(strict=True)
    fixture_group(daemon, consumer)
    fixture_wrong_store(daemon, consumer)


if __name__ == "__main__":
    main()
