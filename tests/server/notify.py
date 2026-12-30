#!/usr/bin/env python3
"""Check readiness and clean shutdown against a private supervisor socket.

Linux checks systemd-compatible pathname and abstract sockets. The shared
notifier intentionally does nothing on other platforms, where the fixture
still checks startup, writer exclusion, and SIGTERM teardown.
"""

import argparse
import os
from pathlib import Path
import runpy
import secrets
import signal
import socket
import stat
import subprocess
import sys
import tempfile

wire = runpy.run_path(str(Path(__file__).with_name("legacy_process.py")))
Client = wire["Client"]
Server = wire["Server"]
TIMEOUT = wire["TIMEOUT"]
require = wire["require"]
LINUX = sys.platform.startswith("linux")


def pending(receiver):
    timeout = receiver.gettimeout()
    receiver.setblocking(False)
    try:
        return receiver.recv(128)
    except BlockingIOError:
        return None
    finally:
        receiver.settimeout(timeout)


def start_after_ready(server, receiver):
    # Observe the supervisor event before reading private-address. Waiting for
    # the address first would mask readiness arriving before publication.
    with server.output.open("ab") as log:
        server.proc = subprocess.Popen(server.command, cwd=server.root, env=server.env,
                                       stdout=log, stderr=subprocess.STDOUT)
    require(receiver.recv(128) == b"READY=1", "supervisor received an unexpected readiness datagram")
    path = Path(os.fsdecode(server.address_file.read_bytes()))
    require(path.is_absolute() and path.parent.resolve() == (server.runtime / "rural").resolve(),
            "READY=1 advertised no private listening address")
    require(stat.S_ISSOCK(path.lstat().st_mode), "READY=1 preceded socket publication")
    require(server.proc.poll() is None, "server failed after emitting READY=1")
    server.path = path
    return path


def supervisor_case(binary, root, abstract=False):
    with Server(binary, root) as server, socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as receiver:
        if abstract:
            name = "rural-ready-" + secrets.token_hex(12)
            address, configured = "\0" + name, "@" + name
        else:
            address = configured = str(root / "notify.sock")
        receiver.bind(address)
        receiver.settimeout(TIMEOUT)
        server.env["NOTIFY_SOCKET"] = configured
        endpoint = start_after_ready(server, receiver) if LINUX else server.start()
        require(pending(receiver) is None, "unexpected extra readiness before admission")
        with Client(endpoint, server.store, os.urandom(16)) as client:
            require(client.head() == 0, "newly published writer did not serve its initial cut")
            sequence, record = client.append("notify-check")
            server.check_second_owner()
            require(server.address_file.read_bytes() == os.fsencode(endpoint), "contender replaced the live address")
            require(pending(receiver) is None, "contending writer emitted READY=1")
            server.stop(signal.SIGTERM, 0)
        require(pending(receiver) is None, "unexpected datagram during shutdown")

        endpoint = start_after_ready(server, receiver) if LINUX else server.start()
        with Client(endpoint, server.store, os.urandom(16)) as reader:
            require(reader.head() == sequence and reader.read(sequence, 1) == record,
                    "reopened writer did not serve its durable prefix")
            server.stop(signal.SIGTERM, 0)
        require(pending(receiver) is None, "unexpected extra datagram after reopen")


def optional_socket_case(binary, root, missing):
    with Server(binary, root) as server:
        server.env.pop("NOTIFY_SOCKET", None)
        if missing:
            server.env["NOTIFY_SOCKET"] = str(root / "absent.sock")
        endpoint = server.start()
        with Client(endpoint, server.store, os.urandom(16)) as client:
            require(client.head() == 0, "optional supervisor setting prevented service")
            server.stop(signal.SIGTERM, 0)


def busy_supervisor_case(binary, root):
    with Server(binary, root) as server, socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as receiver, \
            socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as filler:
        destination = str(root / "notify.sock")
        receiver.bind(destination)
        filler.setblocking(False)
        for _ in range(4096):
            try:
                filler.sendto(b"fill", destination)
            except BlockingIOError:
                break
        else:
            raise wire["Failure"]("could not fill the private supervisor receive queue")
        server.env["NOTIFY_SOCKET"] = destination
        endpoint = server.start()
        # Do not drain receiver. A blocking notify wedges the writer before it
        # accepts this HELLO, even though its private address already exists.
        with Client(endpoint, server.store, os.urandom(16)) as client:
            require(client.head() == 0, "full supervisor queue prevented service")
            server.stop(signal.SIGTERM, 0)


def run(binary):
    with tempfile.TemporaryDirectory(prefix="rur-notify-", dir="/tmp") as work:
        private = Path(work).resolve()

        def case(name):
            root = private / name
            root.mkdir(mode=0o700)
            return root

        supervisor_case(binary, case("path"))
        optional_socket_case(binary, case("missing"), missing=True)
        optional_socket_case(binary, case("unset"), missing=False)
        if LINUX:
            supervisor_case(binary, case("abstract"), abstract=True)
            busy_supervisor_case(binary, case("busy"))
    if LINUX:
        print("RU-05 notify PASS (pathname/abstract readiness, full or missing supervisor, exclusion, SIGTERM)")
    else:
        print("RU-05 notify PASS (non-Linux no-op, optional supervisor, exclusion, SIGTERM)")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("server", type=Path, help="foreground rural-server executable")
    args = parser.parse_args()
    run(args.server.resolve(strict=True))


if __name__ == "__main__":
    main()
