#!/usr/bin/env python3
"""Concurrent hard/soft RUR1 append rounds on private foreground servers.

Timings are observations. This driver does not infer a sync count or group
size from client request timing. Each server run uses a fresh Format-2 root.
"""

import argparse
import concurrent.futures
import hashlib
import json
from pathlib import Path
import runpy
import signal
import tempfile
import threading
import time
from typing import NamedTuple

wire = runpy.run_path(str(Path(__file__).with_name("legacy_process.py")))
Client = wire["Client"]
Fields = wire["Fields"]
Server = wire["Server"]
Oracle = wire["Oracle"]
require = wire["require"]
field = wire["field"]
NODE, AT, U64, TIMEOUT = (wire[k] for k in ("NODE", "AT", "U64", "TIMEOUT"))
APPEND = wire["APPEND"]
APPEND_SOFT, WAIT = 0x0031, 0x0032


class Sample(NamedTuple):
    sequence: int
    marker: str
    receipt: bytes
    round_number: int
    soft: bool
    reply_ns: int
    durable_ns: int
    wait_ns: int


def id_for(clients, index):
    return hashlib.sha256(f"rural group fixture/{clients}/{index}".encode("ascii")).digest()[:16]


def append(client, index, round_number):
    marker = f"group.{round_number}.{index}"
    soft = (index + round_number) % 2 == 1
    start = time.perf_counter_ns()
    r = Fields(client.call(APPEND_SOFT if soft else APPEND, wire["append_payload"](marker)))
    reply_time = time.perf_counter_ns()
    raw = r.field()
    rows = list(wire["receipt_rows"](raw))
    require(len(rows) == 1 and rows[0][5] == wire["body_for"](marker),
            f"append returned another request's receipt for {marker}")
    sequence = rows[0][0]
    wait_ns = 0
    durable_time = reply_time
    if soft:
        require(r.integer(U64) == sequence, f"soft receipt/sequence disagreement for {marker}")
        start_wait = time.perf_counter_ns()
        require(client.call(WAIT, field(NODE) + U64.pack(sequence) + client.life) == b"",
                f"nonempty WAIT success for {marker}")
        durable_time = time.perf_counter_ns()
        wait_ns = durable_time - start_wait
    r.finish()
    return Sample(sequence, marker, raw, round_number, soft, reply_time - start,
                  durable_time - start, wait_ns)


class Rounds:
    def __init__(self, clients):
        self.started = []
        self.ended = []
        self.ready = threading.Barrier(clients + 1)
        self.begin = threading.Barrier(clients + 1, action=lambda: self.started.append(time.perf_counter_ns()))
        self.end = threading.Barrier(clients + 1, action=lambda: self.ended.append(time.perf_counter_ns()))

    def abort(self):
        for gate in (self.ready, self.begin, self.end):
            gate.abort()


def writer(server, endpoint, clients, index, count, gates):
    samples = []
    try:
        with Client(endpoint, server.store, id_for(clients, index)) as client:
            gates.ready.wait(timeout=TIMEOUT)
            for round_number in range(count):
                gates.begin.wait(timeout=TIMEOUT)
                samples.append(append(client, index, round_number))
                gates.end.wait(timeout=TIMEOUT)
    except BaseException:
        gates.abort()
        raise
    return samples


def invalid_row(endpoint, store, clients):
    with Client(endpoint, store, id_for(clients, -1)) as client:
        before = client.head()
        require(before == 0, "negative control did not start at an empty log")
        serial = client.seen + 1
        body = b'{"z":1,"a":2}'
        raw = field(NODE) + field(b"note") + field(AT) + field(body)
        client.send(APPEND, serial, raw)
        status, reason, result = wire["answer"](client.read_exact, APPEND, serial)
        client.seen = serial
        require((status, reason, result) == (3, b"InvalidRecord", b""),
                f"invalid-row refusal was {(status, reason, result)!r}")
        require(client.head() == before, "refused row moved the durable head")


def collect(server, endpoint, clients, count):
    gates = Rounds(clients)
    with concurrent.futures.ThreadPoolExecutor(max_workers=clients) as workers:
        jobs = [workers.submit(writer, server, endpoint, clients, index, count, gates)
                for index in range(clients)]
        try:
            gates.ready.wait(timeout=TIMEOUT)
            for _ in range(count):
                gates.begin.wait(timeout=TIMEOUT)
                gates.end.wait(timeout=TIMEOUT)
        except threading.BrokenBarrierError:
            # Surface the triggering client failure rather than a secondary
            # barrier error from peers canceled while waiting for that client.
            for job in concurrent.futures.as_completed(jobs):
                try:
                    job.result()
                except threading.BrokenBarrierError:
                    continue
            raise
    return [sample for job in jobs for sample in job.result()], sum(
        end - begin for begin, end in zip(gates.started, gates.ended))


def verify(server, endpoint, clients, count, samples):
    ordered = sorted(samples, key=lambda x: x.sequence)
    require(len(ordered) == clients * count, "missing append acknowledgments")
    expected = {}
    markers = set()
    for number, item in enumerate(ordered, 1):
        require(item.sequence == number, f"duplicate or missing acknowledgment at {number}: {item.sequence}")
        require(item.round_number == (number - 1) // clients, f"row crossed a synchronized round at {number}")
        require(item.marker not in markers, f"duplicate acknowledgment for {item.marker}")
        expected[number] = item.receipt
        markers.add(item.marker)
    with Client(endpoint, server.store, id_for(clients, -2)) as client:
        audit = Oracle()
        audit.advance(client, expected, len(ordered), markers)
        require(audit.mark == len(ordered) and audit.observed == markers and not audit.repairs,
                "durable receipts differ from the ordered acknowledgments")


def latency(values):
    if not values:
        return None
    ordered = sorted(values)

    def nearest_rank(percent):
        index = (len(ordered) * percent + 99) // 100 - 1
        return round(ordered[index] / 1e6, 3)

    return {"samples": len(ordered), "p50_ms": nearest_rank(50),
            "p95_ms": nearest_rank(95), "max_ms": nearest_rank(100)}


def workload(binary, clients, count):
    with tempfile.TemporaryDirectory(prefix="rur-g-", dir="/tmp") as work:
        with Server(binary, Path(work).resolve()) as server:
            endpoint = server.start()
            invalid_row(endpoint, server.store, clients)
            samples, elapsed = collect(server, endpoint, clients, count)
            verify(server, endpoint, clients, count, samples)
            server.stop(signal.SIGTERM, 0)
    require(elapsed > 0, "nonpositive observed duration")
    hard = [x for x in samples if not x.soft]
    soft = [x for x in samples if x.soft]
    return {
        "clients": clients,
        "rounds": count,
        "durable_rows": len(samples),
        "elapsed_ms": round(elapsed / 1e6, 3),
        "rows_per_second": round(len(samples) * 1e9 / elapsed, 3),
        "hard_reply": latency([x.reply_ns for x in hard]),
        "soft_reply": latency([x.reply_ns for x in soft]),
        "soft_wait": latency([x.wait_ns for x in soft]),
        "soft_durable": latency([x.durable_ns for x in soft]),
        "invalid_row_refused": True,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("server", type=Path, help="foreground rural-server executable")
    parser.add_argument("--rounds", type=int, default=20, help="number of synchronized rounds for each client count")
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error("--rounds must be positive")
    binary = args.server.resolve(strict=True)
    for clients in (1, 16, 32):
        print(json.dumps(workload(binary, clients, args.rounds), sort_keys=True), flush=True)
    print("RU-05 append rounds PASS (ordered durable readback; latency and throughput are observations)")


if __name__ == "__main__":
    main()
