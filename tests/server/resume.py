#!/usr/bin/env python3
"""Drop exactly one successful append reply from a real private RUR1 server."""

import argparse
import concurrent.futures
import os
from pathlib import Path
import runpy
import secrets
import signal
import socket
import struct
import subprocess
import tempfile

# Reuse the process test's fixture isolation and strict response codec. Run it
# as a library even with Python -I, without creating an import cache in the repo.
wire = runpy.run_path(str(Path(__file__).with_name("legacy_process.py")))
Server = wire["Server"]
Client = wire["Client"]
Fields = wire["Fields"]
U64 = wire["U64"]
HEADER = wire["HEADER"]
TIMEOUT = wire["TIMEOUT"]
APPEND, READ, HEAD, HELLO = (wire[k] for k in ("APPEND", "READ", "HEAD", "HELLO"))
BYE, MAP_EMPTY, MAP_FORK, MAP_DROP = 0x0002, 0x0020, 0x0021, 0x0026
PUT_BEGIN, PUT_ABORT = 0x0018, 0x001B
BODY = b'{"id":"lost_append","n":1}'


def require(condition, message):
    wire["require"](condition, message)


def read_exact(conn, size):
    parts = bytearray()
    while len(parts) < size:
        part = conn.recv(size - len(parts))
        require(part, "closed before complete proxy frame")
        parts.extend(part)
    return bytes(parts)


def receive_request(client, operation, number):
    header = read_exact(client, HEADER.size)
    magic, op, kind, flags, length, code, serial, seen, total, zero = HEADER.unpack(header)
    require((magic, op, kind, flags, code, serial, seen, zero)
            == (b"RUR1", operation, 1, 0, 0, number, max(0, number - 1), 0),
            f"unexpected request at serial {number}: opcode={op:#06x} serial={serial} seen={seen}")
    require(length == total and length < 65536, "resume fixture requests must fit one small frame")
    return header + read_exact(client, length)


def exchange(client, upstream, operation, number):
    request = receive_request(client, operation, number)
    upstream.sendall(request)
    reply_frames = []

    def capture(size):
        payload = read_exact(upstream, size)
        reply_frames.append(payload)
        return payload

    result = wire["success"](wire["answer"](capture, operation, number), operation)
    return request, b"".join(reply_frames), result


def replace_address(path, data):
    with tempfile.NamedTemporaryFile(prefix=".resume-address-", dir=path.parent, delete=False) as file:
        staged = Path(file.name)
        try:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
            os.replace(staged, path)
        finally:
            staged.unlink(missing_ok=True)


class Proxy:
    def __init__(self, server, endpoint, receipt_path):
        self.server = server
        self.endpoint = endpoint
        self.receipt_path = receipt_path
        self.address = endpoint.parent / (secrets.token_hex(8) + ".sock")
        self.listener = None

    def __enter__(self):
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            listener.settimeout(TIMEOUT)
            listener.bind(str(self.address))
            self.address.chmod(0o600)
            listener.listen(2)
            replace_address(self.server.address_file, os.fsencode(self.address))
        except BaseException:
            listener.close()
            self.address.unlink(missing_ok=True)
            raise
        self.listener = listener
        return self

    def __exit__(self, *_):
        self.listener.close()
        self.address.unlink(missing_ok=True)
        if self.server.address_file.exists():
            replace_address(self.server.address_file, os.fsencode(self.endpoint))

    def upstream(self):
        conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            conn.settimeout(TIMEOUT)
            conn.connect(str(self.endpoint))
        except BaseException:
            conn.close()
            raise
        return conn

    def run(self):
        client, _ = self.listener.accept()
        with client, self.upstream() as upstream:
            client.settimeout(TIMEOUT)
            hello, welcome, initial_welcome = exchange(client, upstream, HELLO, 0)
            client.sendall(welcome)
            for number, op in enumerate((HEAD, MAP_EMPTY, MAP_FORK, PUT_BEGIN), 1):
                _, reply, result = exchange(client, upstream, op, number)
                if op == HEAD:
                    before = U64.unpack(result)[0]
                client.sendall(reply)

            original, dropped, result = exchange(client, upstream, APPEND, 5)
            reader = Fields(result)
            raw = reader.field()
            reader.finish()
            rows = list(wire["receipt_rows"](raw))
            require(len(rows) == 1 and rows[0][0] == before + 1 and rows[0][5] == BODY,
                    "the dropped reply was not the expected committed append")
            with self.receipt_path.open("xb") as file:
                file.write(raw)
                file.flush()
                os.fsync(file.fileno())
            # Never forward a byte of the complete, successful original reply.
            # Leaving this scope closes both sockets while the server stays up.

        resumed, _ = self.listener.accept()
        with resumed, self.upstream() as upstream:
            resumed.settimeout(TIMEOUT)
            hello2, welcome, resumed_welcome = exchange(resumed, upstream, HELLO, 0)
            fmt = struct.Struct("<HHI16sQQ")
            first = fmt.unpack(hello[HEADER.size:])
            second = fmt.unpack(hello2[HEADER.size:])
            require(first[0:3] == (1, 1, 0) and second[0:3] == (1, 1, 1) and first[3:] == second[3:],
                    "RESUME changed client ID or directory identity")
            require(initial_welcome[8:40] == resumed_welcome[8:40], "RESUME changed server/store life")
            resumed.sendall(welcome)
            retry, replayed, _ = exchange(resumed, upstream, APPEND, 5)
            require(retry == original, "RESUME did not send the byte-identical K request")
            require(replayed == dropped, "replayed response differs from the dropped wire bytes")
            resumed.sendall(replayed)

            # The intervening mismatch, retry collection, and stale handle
            # operations must remain local, so no additional requests fit here.
            expected = (MAP_FORK, PUT_BEGIN, MAP_DROP, PUT_ABORT, HEAD, READ, BYE)
            for number, op in enumerate(expected, 6):
                _, reply, result = exchange(resumed, upstream, op, number)
                if op == HEAD:
                    require(U64.unpack(result)[0] == before + 1, "resume advanced the head twice")
                resumed.sendall(reply)
        return before + 1, raw


def run(server_binary, client_binary):
    with tempfile.TemporaryDirectory(prefix="rur-res-", dir="/tmp") as work:
        root = Path(work).resolve()
        with Server(server_binary, root) as server:
            real_socket = server.start()
            capture = root / "dropped-receipt.bin"
            with Proxy(server, real_socket, capture) as proxy:
                with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                    worker = pool.submit(proxy.run)
                    client = subprocess.run([str(client_binary), str(server.store), str(capture)],
                                            cwd=root, env=server.env, text=True, capture_output=True,
                                            timeout=TIMEOUT + 5, check=False)
                    print(client.stdout + client.stderr, end="", flush=True)
                    require(client.returncode == 0, f"C resume client exited with {client.returncode}")
                    sequence, raw = worker.result(timeout=TIMEOUT)
            # A separate, non-resuming client checks the real server directly.
            with Client(real_socket, server.store, os.urandom(16)) as reader:
                require(reader.head() == sequence, "independent client saw another append")
                require(reader.read(sequence, 2) == raw, "independent client saw different durable receipt bytes")
            server.stop(signal.SIGTERM, 0)
    print("RU-05 resume process PASS (same K request, exact reply, one durable append)")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("server", type=Path, help="foreground rural-server executable")
    parser.add_argument("resume_client", type=Path, help="linked tests/server/resume.c consumer")
    args = parser.parse_args()
    run(args.server.resolve(strict=True), args.resume_client.resolve(strict=True))


if __name__ == "__main__":
    main()
