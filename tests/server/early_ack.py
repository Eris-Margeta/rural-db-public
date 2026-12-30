#!/usr/bin/env python3
"""Compare first-append replies with recovery after private process kills.

The planted early reply must fail the same external receipt oracle that the
production control passes. The committed-but-unanswered case checks the
other direction. --embedded also exercises the public embedded writer and its
change notification. These cuts preserve the kernel's filesystem state.
"""

import argparse
import os
from pathlib import Path
import runpy
import select
import signal
import stat
import subprocess
import tempfile
import time


wire = runpy.run_path(str(Path(__file__).with_name("legacy_process.py")))
Client, Failure, Ledger, Oracle, Server = (
    wire[name] for name in ("Client", "Failure", "Ledger", "Oracle", "Server")
)
require, append_payload, make_receipt = (
    wire[name] for name in ("require", "append_payload", "make_receipt")
)
APPEND, TIMEOUT = (wire[name] for name in ("APPEND", "TIMEOUT"))
MARKER = 314159
LOST_RECEIPT = "lost acknowledged row: durable head 0, acknowledged 1"


def prepare_mutant(server, executable, variant):
    server.store.rmdir()
    permit = server.root / "ack-test-only"
    fd = os.open(permit, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, "wb") as file:
        file.write(b"RURAL-ACK-TEST-1")
    server.command = [str(executable)]
    server.env["RURAL_ACK_TEST"] = variant


def wait_durable_ready(server):
    path = server.root / "durable-ready"
    deadline = time.monotonic() + TIMEOUT
    while time.monotonic() < deadline:
        require(server.proc is not None and server.proc.poll() is None,
                "test daemon exited before the durable cut")
        try:
            info = path.lstat()
        except FileNotFoundError:
            time.sleep(0.01)
            continue
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size == 0,
                "invalid durable-ready checkpoint")
        return
    raise Failure("test daemon never reached the durable cut")


def collect_reply(writer, ledger, expected):
    sequence, receipt = writer.append(MARKER)
    record_reply(ledger, expected, sequence, receipt)


def record_reply(ledger, expected, sequence, receipt):
    require(sequence == 1 and receipt == expected, "first receipt differs from independent prediction")
    ledger.append(MARKER, sequence, receipt)
    require(ledger.reload() == {1: expected}, "external acknowledgment was not recorded exactly")


def inspect_reopen(reader, ledger, expected, variant):
    acknowledgments = ledger.reload()
    if variant in ("lost", "before"):
        require(acknowledgments == {} and ledger.highest == 0,
                "unanswered request had an external acknowledgment")
    else:
        require(acknowledgments == {1: expected} and ledger.highest == 1,
                "observed acknowledgment is missing from the external ledger")

    audit = Oracle()
    if variant == "before":
        audit.advance(reader, acknowledgments, ledger.highest, {MARKER})
        require(audit.mark == 0 and reader.read(1, 2) == b"", "pre-signal cut left a durable row")
    elif variant == "early":
        try:
            audit.advance(reader, acknowledgments, ledger.highest, {MARKER})
        except Failure as err:
            require(str(err) == LOST_RECEIPT, f"wrong early-ack oracle verdict: {err}")
        else:
            raise Failure("oracle accepted the planted early acknowledgment after restart")
        require(reader.head() == 0 and reader.read(1, 2) == b"",
                "planted early cut left a durable row")
    else:
        audit.advance(reader, acknowledgments, ledger.highest, {MARKER})
        require(audit.mark == 1 and audit.observed == {MARKER} and not audit.repairs,
                "expected exactly one durable append")
        require(reader.read(1, 2) == expected, "reopened receipt differs from independent prediction")


def trial(production, mutant, variant, identity):
    expected = make_receipt(MARKER)
    # A short private path permits Darwin and Linux AF_UNIX address limits.
    with tempfile.TemporaryDirectory(prefix="rur-ack-", dir="/tmp") as work:
        root = Path(work).resolve()
        with Server(production, root) as server, Ledger(root / "observed.jsonl") as ledger:
            server.env.pop("NOTIFY_SOCKET", None)
            server.env.pop("RURAL_ACK_TEST", None)
            production_command = server.command
            if variant != "real":
                prepare_mutant(server, mutant, variant)

            endpoint = server.start()
            writer_id = bytes((identity, 1)) + bytes(14)
            with Client(endpoint, server.store, writer_id) as writer:
                store_id, initial_life = writer.store, writer.life
                if variant == "lost":
                    writer.send(APPEND, 1, append_payload(MARKER))
                    wait_durable_ready(server)
                    readable, _, _ = select.select([writer.sock], [], [], 0)
                    require(not readable, "durable cut exposed an append reply or closed its socket")
                else:
                    collect_reply(writer, ledger, expected)

                server.stop(signal.SIGKILL, -signal.SIGKILL)
                if variant == "lost":
                    require(writer.sock.recv(1) == b"", "append reply reached the socket before process loss")

            server.command = production_command
            server.env.pop("RURAL_ACK_TEST", None)
            endpoint = server.start()
            reader_id = bytes((identity, 2)) + bytes(14)
            with Client(endpoint, server.store, reader_id) as reader:
                require(reader.store == store_id and reader.life != initial_life,
                        "restart did not reopen the same store under a fresh life")
                inspect_reopen(reader, ledger, expected, variant)
            server.stop(signal.SIGTERM, 0)


def counter(line, name, maximum=(1 << 64) - 1):
    prefix, separator, number = line.partition(b" ")
    require(separator and prefix == name and 1 <= len(number) <= 20 and number.isdigit(),
            f"invalid embedded checkpoint: {line!r}")
    value = int(number)
    require(value <= maximum, f"embedded checkpoint overflow: {line!r}")
    return value


class CutOutput:
    def __init__(self, pipe):
        self.pipe = pipe

    def chunk(self, size, deadline):
        remaining = max(0, deadline - time.monotonic())
        ready, _, _ = select.select([self.pipe], [], [], remaining)
        require(ready, "embedded child did not reach its visible cut")
        data = os.read(self.pipe.fileno(), size)
        require(data, "embedded child exited before the expected cut")
        return data

    def line(self, name):
        data = bytearray()
        deadline = time.monotonic() + TIMEOUT
        while len(data) < 48:
            part = self.chunk(1, deadline)
            if part == b"\n":
                return counter(bytes(data), name)
            data.extend(part)
        raise Failure("oversized embedded checkpoint")

    def receipt(self):
        size = self.line(b"ACK")
        require(0 < size <= 4096, "invalid embedded acknowledgment size")
        data = bytearray()
        deadline = time.monotonic() + TIMEOUT
        while len(data) < size:
            data.extend(self.chunk(size - len(data), deadline))
        return bytes(data)


def embedded_reopen(executable, root):
    result = subprocess.run([executable, "reopen"], cwd=root, stdout=subprocess.PIPE,
                            check=True, timeout=TIMEOUT)
    head_line, sep1, rest = result.stdout.partition(b"\n")
    rows_line, sep2, raw = rest.partition(b"\n")
    require(sep1 and sep2, "truncated embedded reopen evidence")
    head = counter(head_line, b"HEAD", 16)
    require(counter(rows_line, b"ROWS", 4096) == len(raw), "embedded reopen length disagrees")
    rows = list(wire["receipt_rows"](raw))
    require(len(rows) == head, "embedded reopen receipt count disagrees with durable mark")
    return wire["TestRows"]([row[-1] for row in rows])


def embedded_trial(executable, variant):
    expected = make_receipt(MARKER)
    with tempfile.TemporaryDirectory(prefix="rur-embedded-ack-", dir="/tmp") as work:
        root = Path(work).resolve()
        permit = root / "embedded-ack-test-only"
        fd = os.open(permit, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
        with os.fdopen(fd, "wb") as file:
            file.write(b"RURAL-EMBEDDED-ACK-1")

        with Ledger(root / "observed.jsonl") as ledger:
            with subprocess.Popen([executable, variant], cwd=root, stdout=subprocess.PIPE, bufsize=0) as child:
                try:
                    output = CutOutput(child.stdout)
                    baseline = output.line(b"BASE")
                    require(output.line(b"SOFT") == baseline, "soft assignment advanced the notification")
                    if variant in ("real", "lost"):
                        require(output.line(b"SIGNAL") > baseline, "durable wait did not signal a new generation")
                    if variant in ("real", "early"):
                        receipt = output.receipt()
                        sequence, = (row[0] for row in wire["receipt_rows"](receipt))
                        record_reply(ledger, expected, sequence, receipt)
                    readable, _, _ = select.select([child.stdout], [], [], 0)
                    require(not readable and child.poll() is None, "embedded child emitted an extra result or exited")
                    child.kill()
                    require(child.wait(timeout=TIMEOUT) == -signal.SIGKILL, "embedded child missed the owned cut")
                    require(child.stdout.read(1) == b"", "extra acknowledgment reached the pipe at the cut")
                finally:
                    if child.poll() is None:
                        child.kill()
                        child.wait(timeout=TIMEOUT)
            inspect_reopen(embedded_reopen(executable, root), ledger, expected, variant)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("real_server", nargs="?", type=Path)
    parser.add_argument("zig_test_exe", nargs="?", type=Path)
    parser.add_argument("--embedded", type=Path, help="run cuts against the linked embedded_ack C fixture")
    args = parser.parse_args()
    if (args.real_server is None) != (args.zig_test_exe is None):
        parser.error("service cuts require both REAL_SERVER and ZIG_TEST_EXE")
    if args.real_server is None and args.embedded is None:
        parser.error("supply the service executables or --embedded")
    if args.real_server is not None:
        production = args.real_server.resolve(strict=True)
        mutant = args.zig_test_exe.resolve(strict=True)
        for identity, variant in enumerate(("real", "early", "lost"), 1):
            trial(production, mutant, variant, identity)
        print("RU-05 early-ack PASS real=one-exact-row early=oracle-rejected lost=one-exact-unanswered-row")
    if args.embedded is not None:
        embedded = args.embedded.resolve(strict=True)
        for variant in ("before", "early", "lost", "real"):
            embedded_trial(embedded, variant)
        print("RU-02 embedded acknowledgment PASS before=empty early=oracle-rejected "
              "lost=one-exact-unanswered-row real=one-exact-row")


if __name__ == "__main__":
    main()
