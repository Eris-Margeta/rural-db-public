#!/usr/bin/env python3
"""Private RU-05 foreground-process test. SIGKILL targets only children owned here.

Cuts use seeded pauses after submitting traffic. With --mixed-cuts, 32 clients
submit a mix of appends, reads and idempotent puts at every cut. These are
process restarts, not physical power cuts. --self-test uses no server.
"""

import argparse
import concurrent.futures
import contextlib
import hashlib
import json
import os
from pathlib import Path
import random
import re
import signal
import socket
import stat
import struct
import subprocess
import tempfile
import threading
import time

HEADER = struct.Struct("<4sHBBIIQQII")
U32 = struct.Struct("<I")
U64 = struct.Struct("<Q")
FRAME_BYTES = 1 << 20
TEST_MESSAGE_BYTES = 4 << 20
GENESIS = b"\x12\x20" + bytes(32)
NODE = b"local"
AT = b"2026-12-26T00:00:00Z"
EPOCH = b"1970-01-01T00:00:00Z"
MAX_JSON_INT = (1 << 53) - 1
HELLO, PUT, GET = 0x0001, 0x0010, 0x0011
APPEND, READ, HEAD = 0x0030, 0x0034, 0x0035
CAS, GET_KEY, SCAN = 0x0040, 0x0042, 0x0052
CLIENTS = 32
TIMEOUT = 25


class Failure(Exception):
    pass


class ConnectionLost(Failure):
    pass


def require(condition, message):
    if not condition:
        raise Failure(message)


def field(data):
    return U32.pack(len(data)) + data


class Fields:
    def __init__(self, data):
        self.data = data
        self.offset = 0

    def take(self, length):
        end = self.offset + length
        require(end <= len(self.data), "truncated field")
        data = self.data[self.offset:end]
        self.offset = end
        return data

    def integer(self, layout):
        return layout.unpack(self.take(layout.size))[0]

    def field(self, limit=TEST_MESSAGE_BYTES):
        length = self.integer(U32)
        require(length <= limit, "field exceeds test limit")
        return self.take(length)

    def finish(self):
        require(self.offset == len(self.data), "trailing fields")


def frames(operation, kind, number, seen, body, code=0):
    size = len(body)
    require(size <= TEST_MESSAGE_BYTES, "message exceeds test limit")
    for offset in range(0, max(1, size), FRAME_BYTES):
        part = body[offset:offset + FRAME_BYTES]
        yield HEADER.pack(b"RUR1", operation, kind, 0, len(part), code, number, seen, size, 0)
        yield part


def answer(read_exact, operation, number):
    data = bytearray()
    known = None
    while True:
        values = HEADER.unpack(read_exact(HEADER.size))
        magic, op, kind, flags, length, code, serial, seen, total, zero = values
        require((magic, op, kind, serial) == (b"RUR1", operation, 2, number), "unmatched RUR1 answer")
        require(flags == seen == zero == 0 and 0 <= code <= 12, "invalid RUR1 answer metadata")
        require(len(data) <= total <= TEST_MESSAGE_BYTES, "bad RUR1 total")
        require(known is None or known == (code, total), "changed metadata mid-message")
        require(length == min(FRAME_BYTES, total - len(data)), "bad RUR1 fragment length")
        known = (code, total)
        data.extend(read_exact(length))
        if len(data) == total:
            break
    fields = Fields(bytes(data))
    error_text = fields.field(512)
    require(not (code == 0 and error_text), "success carried error text")
    result = fields.take(len(data) - fields.offset)
    require(code == 0 or (code == 6 and operation == CAS) or not result, "refusal carried unexpected fields")
    return code, error_text, result


def success(reply, operation):
    code, text, data = reply
    require(code == 0, f"operation {operation:#06x} refused ({code}): {text!r}")
    return data


def parse_welcome(data):
    r = Fields(data)
    require(struct.unpack("<HHI", r.take(8)) == (1, 0, 0x00010009), "wrong WELCOME version/ABI")
    store = r.take(16)
    life = r.take(16)
    node = r.field(32)
    newest, seen, requests, budget, frame_bytes = struct.unpack("<QQIII", r.take(28))
    r.finish()
    require(seen == newest == 0, "fresh client inherited request numbers")
    require(requests > 0 and budget > 0 and frame_bytes == FRAME_BYTES, "invalid WELCOME limits")
    return store, life, node


def row_hash(prev, seq, kind, at, node, body):
    predecessor = b"GENESIS" if prev == GENESIS else prev[2:].hex().encode("ascii")
    envelope = (b'{"at":"' + at + b'","body":' + body + b',"kind":"' + kind
                + b'","node":"' + node + b'","prev_hash":"' + predecessor
                + b'","seq":' + str(seq).encode("ascii") + b'}')
    return b"\x12\x20" + hashlib.sha256(predecessor + envelope).digest()


def receipt_rows(data):
    r = Fields(data)
    while r.offset < len(data):
        start = r.offset
        seq = r.integer(U64)
        prev = r.take(34)
        digest = r.take(34)
        kind = r.field(32)
        at = r.field(20)
        body = r.field(16384)
        yield seq, prev, digest, kind, at, body, data[start:r.offset]


def append_payload(marker):
    body = body_for(marker)
    return field(NODE) + field(b"note") + field(AT) + field(body)


def body_for(marker):
    return json.dumps({"id": marker}, ensure_ascii=True, separators=(",", ":")).encode("ascii")


class Client:
    def __init__(self, endpoint, store, client_id):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(TIMEOUT)
        self.seen = 0
        try:
            self.sock.connect(str(endpoint))
            info = store.stat()
            hello = struct.pack("<HHI16sQQ", 1, 1, 0, client_id, info.st_dev & 0xFFFFFFFFFFFFFFFF, info.st_ino)
            self.send(HELLO, 0, hello)
            welcome = success(answer(self.read_exact, HELLO, 0), HELLO)
            self.store, self.life, node = parse_welcome(welcome)
            require(node == NODE, f"unexpected node {node!r}")
        except BaseException:
            self.sock.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.sock.close()

    def read_exact(self, size):
        parts = bytearray()
        while len(parts) < size:
            chunk = self.sock.recv(size - len(parts))
            if not chunk:
                raise ConnectionLost("server closed mid-answer")
            parts.extend(chunk)
        return bytes(parts)

    def send(self, operation, number, data):
        for part in frames(operation, 1, number, self.seen, data):
            if part:
                self.sock.sendall(part)

    def call(self, operation, data):
        number = self.seen + 1
        self.send(operation, number, data)
        reply = answer(self.read_exact, operation, number)
        self.seen = number
        return success(reply, operation)

    def append(self, marker):
        r = Fields(self.call(APPEND, append_payload(marker)))
        raw = r.field()
        r.finish()
        rows = list(receipt_rows(raw))
        require(len(rows) == 1 and rows[0][5] == body_for(marker), "append returned another request's receipt")
        return rows[0][0], raw

    def head(self):
        r = Fields(self.call(HEAD, field(NODE)))
        mark = r.integer(U64)
        r.finish()
        return mark

    def read(self, start, count):
        r = Fields(self.call(READ, field(NODE) + struct.pack("<QQ", start, count)))
        rows = r.field()
        r.finish()
        return rows


    def recovery_proof(self, sequence):
        # Kind 4 yields sparse native proofs with 8-byte big-endian keys.
        after = (sequence - 1).to_bytes(8, "big")
        query = U32.pack(4) + field(after) + struct.pack("<IQ", 1, 0)
        r = Fields(self.call(SCAN, query))
        require(r.integer(U64) != 0, "missing recovery scan generation")
        records = Fields(r.field())
        require(r.take(1) in (b"\0", b"\1"), "bad recovery scan more flag")
        r.finish()
        if not records.data:
            return None
        key = records.field(8)
        require(len(key) == 8 and key > after, "bad recovery scan key")
        proof = records.field(65536 + 48)
        records.finish()
        return proof if int.from_bytes(key, "big") == sequence else None


class Ledger:
    def __init__(self, path):
        self.path = path
        self.file = path.open("xb")
        self.lock = threading.Lock()
        self.by_seq = {}
        self.highest = 0
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.file.close()

    def append(self, marker, sequence, raw):
        record = json.dumps({"id": marker, "seq": sequence, "receipt": raw.hex()}, separators=(",", ":"))
        with self.lock:
            require(sequence > 0 and sequence not in self.by_seq, f"duplicate acknowledgment at sequence {sequence}")
            self.file.write(record.encode("ascii") + b"\n")
            self.file.flush()
            os.fsync(self.file.fileno())
            self.by_seq[sequence] = raw
            self.highest = max(self.highest, sequence)

    def reload(self):
        recorded = {}
        with self.path.open("rb") as file:
            for line in file:
                item = json.loads(line)
                seq = item["seq"]
                require(seq not in recorded, f"duplicate row in external journal at {seq}")
                raw = bytes.fromhex(item["receipt"])
                row, = receipt_rows(raw)
                require(row[0] == seq and row[5] == body_for(item["id"]), "external journal row mismatch")
                recorded[seq] = raw
        require(recorded == self.by_seq, "external journal differs from recorded acknowledgments")
        return recorded


# grove_format.makeAudit writes this exact closed, canonical JSON grammar.
RECOVERY_BODY = re.compile(rb'\{"bytes_dropped":(0|[1-9][0-9]{0,15}),'
                           rb'"segment":"log/local/seg-([0-9]{6})\.log",'
                           rb'"seq":(0|[1-9][0-9]{0,15})\}')


def recovery_receipt(seq, prev, digest, at, body):
    prev_text = b"GENESIS" if prev == GENESIS else prev[2:].hex().encode("ascii")
    return (b'{"at":"' + at + b'","body":' + body + b',"hash":"' + digest[2:].hex().encode("ascii")
            + b'","kind":"torn_tail","node":"' + NODE + b'","prev_hash":"' + prev_text
            + b'","seq":' + str(seq).encode("ascii") + b'}')


def verify_recovery_proof(proof, seq, prev, digest, at, body):
    require(proof is not None, f"torn_tail row at {seq} has no native recovery proof")
    r = Fields(proof)
    magic, version, kind, length = struct.unpack("<8sHHI", r.take(16))
    require((magic, version, kind) == (b"RGRV0002", 2, 5) and length <= 65536,
            f"bad recovery proof envelope at {seq}")
    content = Fields(r.take(length))
    require(hashlib.sha256(proof[:16 + length]).digest() == r.take(32), f"bad recovery proof checksum at {seq}")
    r.finish()
    event_id = content.take(32)
    require(event_id != bytes(32) and content.take(34) == prev, f"bad recovery proof predecessor at {seq}")
    require(content.field(32768) == recovery_receipt(seq, prev, digest, at, body),
            f"recovery proof does not name exact local receipt at {seq}")
    content.finish()
    return event_id


class Oracle:
    def __init__(self):
        self.mark = 0
        self.digest = GENESIS
        self.at = EPOCH
        self.observed = set()
        self.repairs = {}
        self.events = set()
        self.repair_base = 0
        self.last_repair_segment = 0

    def repair(self, client, seq, prev, digest, at, body):
        match = RECOVERY_BODY.fullmatch(body)
        require(match is not None, f"invalid torn_tail body at {seq}: {body[:500]!r}")
        dropped, segment, boundary = map(int, match.groups())
        require(dropped <= MAX_JSON_INT and 1 <= segment <= 999999, f"invalid torn_tail extent at {seq}")
        require(boundary == self.repair_base and boundary < seq and segment > self.last_repair_segment,
                f"invalid torn_tail boundary or segment order at {seq}")
        require(at == self.at, f"torn_tail timestamp differs from predecessor at {seq}")
        proof = client.recovery_proof(seq)
        event = verify_recovery_proof(proof, seq, prev, digest, at, body)
        require(event not in self.events, f"duplicate recovery event at {seq}")
        self.last_repair_segment = segment
        self.events.add(event)
        self.repairs[seq] = (event, digest)
        return proof

    def advance(self, client, acknowledged, highest_ack, offered, observe=None):
        head = client.head()
        require(head >= highest_ack, f"lost acknowledged row: durable head {head}, acknowledged {highest_ack}")
        require(head >= self.mark, f"durable head rolled back: {head} < {self.mark}")
        while self.mark < head:
            count = min(16, head - self.mark)
            rows = list(receipt_rows(client.read(self.mark + 1, count)))
            require(len(rows) == count, f"lost acknowledged row or hole after sequence {self.mark}")
            for seq, prev, digest, kind, at, body, raw in rows:
                require(seq == self.mark + 1 and seq <= MAX_JSON_INT and prev == self.digest,
                        f"noncontiguous durable receipts at {seq}")
                require(digest == row_hash(prev, seq, kind, at, NODE, body), f"bad receipt chain hash at {seq}")
                if seq in acknowledged:
                    require(kind != b"torn_tail" and raw == acknowledged[seq],
                            f"lost acknowledged row: receipt bytes differ at {seq}")
                proof = None
                if kind == b"torn_tail":
                    # No operation in the harness issues torn_tail. The
                    # native scan verifies the archived plan and log anchor.
                    proof = self.repair(client, seq, prev, digest, at, body)
                else:
                    require(kind == b"note" and at == AT,
                            f"unexpected receipt envelope at {seq}: {kind!r} {at!r} {body[:500]!r}")
                    marker = json.loads(body)["id"]
                    require(marker in offered and body == body_for(marker), f"unrequested receipt at {seq}: {marker!r}")
                    require(marker not in self.observed, f"duplicate receipt for {marker!r}")
                    self.observed.add(marker)
                    self.repair_base = seq
                    self.last_repair_segment = 0
                self.mark = seq
                self.digest = digest
                self.at = at
                if observe is not None:
                    observe(raw, proof)


class ReplayEvidence:
    # RURRPL01 + u64 row count; each row is b(receipt), b(proof or empty).
    # The trailer is a u32 count of b(key), hash[34], b(blob) triples.
    def __init__(self, path):
        self.file = path.open("xb")
        self.rows = 0
        self.file.write(b"RURRPL01" + U64.pack(0))

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.file.close()

    def observe(self, raw, proof):
        self.file.write(field(raw) + field(proof if proof is not None else b""))
        self.rows += 1

    def finish(self, mark, mixed):
        require(self.rows == mark, "embedded replay fixture missed some durable rows")
        self.file.write(U32.pack(len(mixed)))
        for key, digest, blob in mixed:
            self.file.write(field(key) + digest + field(blob))
        self.file.seek(8)
        self.file.write(U64.pack(mark))
        self.file.flush()
        os.fsync(self.file.fileno())


class Server:
    def __init__(self, binary, root):
        self.root = root
        self.store = root / "store"
        self.store.mkdir(mode=0o700)
        self.runtime = root / "runtime"
        self.runtime.mkdir(mode=0o700)
        self.address_file = self.store / ".embedder" / "rural-server" / "private-address"
        self.command = [str(binary), str(self.store), "--node", NODE.decode("ascii")]
        self.env = dict(os.environ, XDG_RUNTIME_DIR=str(self.runtime))
        self.output = root / "server.log"
        self.proc = None
        self.path = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, *_):
        if self.proc is not None:
            try:
                if self.proc.poll() is None:
                    self.proc.kill()
                self.proc.wait(timeout=TIMEOUT)
            finally:
                self.proc = None
        if exc_type is not None and self.output.exists():
            with self.output.open("rb") as file:
                file.seek(max(0, self.output.stat().st_size - 32768))
                print(file.read().decode("utf-8", errors="replace"), flush=True)

    def start(self):
        require(self.proc is None, "test tried to start over a live child")
        with self.output.open("ab") as log:
            self.proc = subprocess.Popen(self.command, cwd=self.root, env=self.env, stdout=log, stderr=subprocess.STDOUT)
        deadline = time.monotonic() + TIMEOUT
        while time.monotonic() < deadline:
            rc = self.proc.poll()
            require(rc is None, f"server exited during startup with {rc}")
            try:
                raw = self.address_file.read_bytes()
                path = Path(os.fsdecode(raw))
                require(path.is_absolute() and path.parent.resolve() == (self.runtime / "rural").resolve(),
                        "server advertised a socket outside the private runtime")
                if path != self.path and stat.S_ISSOCK(path.lstat().st_mode):
                    self.path = path
                    return path
            except FileNotFoundError:
                pass
            time.sleep(0.01)
        raise Failure("server did not publish a new private socket")

    def stop(self, sig, expected):
        require(self.proc is not None and self.proc.poll() is None, "server was not alive at requested cut")
        self.proc.send_signal(sig)
        rc = self.proc.wait(timeout=TIMEOUT)
        self.proc = None
        require(rc == expected, f"server exited {rc} after {sig.name}, wanted {expected}")
        if sig == signal.SIGTERM:
            require(not self.address_file.exists(), "clean shutdown left address file")
            require(not self.path.exists(), "clean shutdown left listening socket")

    def check_second_owner(self):
        result = subprocess.run(self.command, cwd=self.root, env=self.env, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=TIMEOUT, check=False)
        require(result.returncode == 8 and b"StoreOwned" in result.stdout,
                f"second owner did not refuse: rc={result.returncode} {result.stdout!r}")


def id_for(rng):
    return rng.getrandbits(128).to_bytes(16, "little")


def mixed_blob(index):
    return f"mixed blob {index}".encode("ascii")


def mixed_key(index):
    return field(f"mixed/{index:02d}".encode("ascii"))


def mixed_client(endpoint, store, client_id, index, rendezvous, ledger):
    with Client(endpoint, store, client_id) as client:
        rendezvous.wait(timeout=TIMEOUT)
        marker = f"mixed.{index}"
        sequence, row = client.append(marker)
        ledger.append(marker, sequence, row)
        require(client.head() >= sequence, f"head behind acknowledged mixed request {index}")
        blob = mixed_blob(index)
        digest = client.call(PUT, field(blob))
        require(len(digest) == 34 and digest[:2] == b"\x1e\x20", "invalid arena put address")
        found = Fields(client.call(GET, digest + b"\x01" + bytes(16)))
        require(found.field() == blob, "arena get did not return written bytes")
        found.finish()
        key = mixed_key(index)
        require(client.call(CAS, key + bytes(35) + digest) == bytes(35), "CAS success result is not canonical")
        require(client.call(GET_KEY, key) == b"\x01" + digest, "CAS did not publish its value")
        return client.store, client.life, digest


def start_mixed_load(server, endpoint, rng, ledger):
    barrier = threading.Barrier(CLIENTS)
    with concurrent.futures.ThreadPoolExecutor(max_workers=CLIENTS) as pool:
        tasks = [pool.submit(mixed_client, endpoint, server.store, id_for(rng), index, barrier, ledger)
                 for index in range(CLIENTS)]
        results = [task.result() for task in tasks]
    identities = {(store, life) for store, life, _ in results}
    require(len(identities) == 1, "concurrent clients observed different store/life identities")
    store_id, initial_life = identities.pop()
    return store_id, initial_life, [digest for _, _, digest in results]


def verify_mixed_load(client, digests):
    mixed = []
    for index, digest in enumerate(digests):
        key = mixed_key(index)
        require(client.call(GET_KEY, key) == b"\x01" + digest, f"reopen lost mixed CAS key {index}")
        raw = client.call(GET, digest + b"\x01" + bytes(16))
        require(raw == field(mixed_blob(index)), f"reopen lost mixed blob {index}")
        mixed.append((key[4:], digest, raw[4:]))
    return mixed


def run(binary, cuts, seed, replay=None):
    rng = random.Random(seed)
    offered = {f"mixed.{index}" for index in range(CLIENTS)}
    audit = Oracle()
    # AF_UNIX paths are capped at 103 bytes. Keep the fixture root short even
    # when the caller's checkout or macOS default TMPDIR has a long path.
    with tempfile.TemporaryDirectory(prefix="rur05-", dir="/tmp") as work:
        private = Path(work).resolve()
        evidence_path = private / "observed.replay"
        recording = contextlib.nullcontext() if replay is None else ReplayEvidence(evidence_path)
        with Server(binary, private) as server, Ledger(private / "acknowledged.jsonl") as ledger, recording as evidence:
            endpoint = server.start()
            server.check_second_owner()
            store_id, initial_life, digests = start_mixed_load(server, endpoint, rng, ledger)
            lives = {initial_life}
            active_life = initial_life
            for cut in range(cuts + 1):
                if cut > 0:
                    endpoint = server.start()
                with Client(endpoint, server.store, id_for(rng)) as client:
                    require(client.store == store_id, f"reopen changed store identity at cut {cut}")
                    if cut > 0:
                        require(client.life not in lives, f"reopen reused a life at cut {cut}")
                        lives.add(client.life)
                        active_life = client.life
                    require(client.life == active_life, f"socket was replaced during life {cut}")
                    audit.advance(client, ledger.by_seq, ledger.highest, offered)
                    if cut == cuts:
                        # One whole-log pass catches any corruption of rows
                        # that earlier cycles had already checked incrementally.
                        full = Oracle()
                        full.advance(client, ledger.reload(), ledger.highest, offered,
                                     observe=None if evidence is None else evidence.observe)
                        require((full.mark, full.digest, full.observed, full.repairs)
                                == (audit.mark, audit.digest, audit.observed, audit.repairs),
                                "previously verified durable history or recovery evidence changed")
                        mixed = verify_mixed_load(client, digests)
                        if evidence is not None:
                            evidence.finish(full.mark, mixed)
                        break
                    marker = f"ack.{cut}"
                    offered.add(marker)
                    sequence, row = client.append(marker)
                    ledger.append(marker, sequence, row)
                    pending = f"pending.{cut}"
                    offered.add(pending)
                    client.send(APPEND, client.seen + 1, append_payload(pending))
                    time.sleep(rng.choice((0.0, 0.00025, 0.001, 0.003)))
                    server.stop(signal.SIGKILL, -signal.SIGKILL)
                if (cut + 1) % 100 == 0:
                    print(f"seed={seed} completed {cut + 1} process-kill cuts", flush=True)
            server.stop(signal.SIGTERM, 0)
            if replay is not None:
                # Run only after clean writer release. The evidence and the
                # independently generated embedded store are outside SOURCE.
                subprocess.run([str(replay), str(server.store), str(evidence_path), str(private / "embedded")],
                               cwd=private, timeout=TIMEOUT + 60 + cuts, check=True)
            require(len(ledger.by_seq) == CLIENTS + cuts, "missing external acknowledgments")
            print(f"RU-05 process PASS seed={seed} clients={CLIENTS} cuts={cuts} "
                  f"acknowledged={len(ledger.by_seq)} durable={audit.mark} repairs={len(audit.repairs)}")


CUT_OPERATIONS = [APPEND] * 4 + [READ] * 4 + [HEAD] * 4 + [GET_KEY] * 8 + [GET] * 6 + [PUT] * 6


def cut_reply(client, operation, serial, cutting):
    try:
        reply = answer(client.read_exact, operation, serial)
    except (ConnectionLost, ConnectionResetError, ConnectionAbortedError) as err:
        require(cutting.is_set(), f"connection lost before the owned process cut: {err}")
        return None
    # A complete refusal, corrupt frame, or timeout never counts as a cut.
    return success(reply, operation)


def check_live_head(raw, floor, appends):
    require(len(raw) == U64.size, "invalid mixed head length")
    mark = U64.unpack(raw)[0]
    require(floor <= mark <= floor + appends, "mixed head outside the submitted range")
    return mark


class MixedCut:
    def __init__(self, number, rng, offered, baseline, digests, floor):
        require(len(CUT_OPERATIONS) == len(digests) == CLIENTS, "incomplete mixed client cohort")
        self.operations = list(CUT_OPERATIONS)
        rng.shuffle(self.operations)
        self.markers = [f"cut.{number}.{index}" for index in range(CLIENTS)]
        self.anchor = f"anchor.{number}"
        self.anchor_index = rng.randrange(CLIENTS)
        self.delay = rng.choice((0.0, 0.00025, 0.001, 0.003, 0.008, 0.015))
        offered.add(self.anchor)
        offered.update(marker for marker, op in zip(self.markers, self.operations) if op == APPEND)
        self.baseline = baseline
        self.digests = digests
        self.floor = floor
        self.observed_heads = [floor] * CLIENTS
        self.connected = threading.Barrier(CLIENTS)
        self.launch = threading.Barrier(CLIENTS)
        self.submitted = threading.Barrier(CLIENTS + 1)
        self.cutting = threading.Event()

    def worker(self, endpoint, store, client_id, identity, index, ledger):
        try:
            with Client(endpoint, store, client_id) as client:
                require((client.store, client.life) == identity, f"client {index} joined the wrong store or life")
                self.connected.wait(timeout=TIMEOUT)
                if index == self.anchor_index:
                    seq, row = client.append(self.anchor)
                    require(seq == self.floor + 1, "anchor must immediately follow the last audited head")
                    ledger.append(self.anchor, seq, row)
                self.launch.wait(timeout=TIMEOUT)
                op = self.operations[index]
                marker = self.markers[index]
                digest = self.digests[index]
                blob = mixed_blob(index)
                if op == APPEND:
                    data = append_payload(marker)
                elif op == READ:
                    data = field(NODE) + struct.pack("<QQ", 1, 1)
                elif op == HEAD:
                    data = field(NODE)
                elif op == GET_KEY:
                    data = mixed_key(index)
                elif op == GET:
                    data = digest + b"\x01" + bytes(16)
                else:
                    data = field(blob)

                serial = client.seen + 1
                client.send(op, serial, data)
                self.submitted.wait(timeout=TIMEOUT)
                result = cut_reply(client, op, serial, self.cutting)
                if result is None:
                    return op, False
                if op == APPEND:
                    fields = Fields(result)
                    raw = fields.field()
                    fields.finish()
                    rows = list(receipt_rows(raw))
                    require(len(rows) == 1 and rows[0][5] == body_for(marker), "mixed append returned wrong receipt")
                    ledger.append(marker, rows[0][0], raw)
                elif op == READ:
                    require(result == field(self.baseline), "mixed read changed the first durable receipt")
                elif op == HEAD:
                    self.observed_heads[index] = check_live_head(
                        result, self.floor + 1, self.operations.count(APPEND))
                elif op == GET_KEY:
                    require(result == b"\x01" + digest, "mixed map read changed the committed key")
                elif op == GET:
                    require(result == field(blob), "mixed get changed the committed blob")
                else:
                    require(result == digest, "mixed idempotent put changed the committed address")
                return op, True
        except BaseException:
            self.connected.abort()
            self.launch.abort()
            self.submitted.abort()
            raise

    def interrupt(self, server, endpoint, identity, rng, pool, ledger):
        tasks = [pool.submit(self.worker, endpoint, server.store, id_for(rng), identity, index, ledger)
                 for index in range(CLIENTS)]
        try:
            self.submitted.wait(timeout=TIMEOUT)
        except threading.BrokenBarrierError:
            # Report the originating failure, rather than a peer's aborted barrier.
            for task in concurrent.futures.as_completed(tasks):
                error = task.exception()
                if error is not None and not isinstance(error, threading.BrokenBarrierError):
                    raise error
            raise Failure("the 32-client cohort did not submit every request")
        if self.delay:
            time.sleep(self.delay)
        self.cutting.set()
        server.stop(signal.SIGKILL, -signal.SIGKILL)
        return [task.result() for task in tasks]


def run_mixed_cuts(binary, cuts, seed, replay):
    rng = random.Random(seed)
    offered = {f"mixed.{index}" for index in range(CLIENTS)}
    audit = Oracle()
    interrupted, answered_appends, interrupted_appends = 0, 0, 0
    with tempfile.TemporaryDirectory(prefix="rur05-", dir="/tmp") as work:
        private = Path(work).resolve()
        evidence_path = private / "observed.replay"
        with (Server(binary, private) as server, Ledger(private / "acknowledged.jsonl") as ledger,
              ReplayEvidence(evidence_path) as evidence,
              concurrent.futures.ThreadPoolExecutor(max_workers=CLIENTS) as pool):
            endpoint = server.start()
            server.check_second_owner()
            store_id, initial_life, digests = start_mixed_load(server, endpoint, rng, ledger)
            lives = {initial_life}
            for cut in range(cuts + 1):
                if cut:
                    endpoint = server.start()
                with Client(endpoint, server.store, id_for(rng)) as client:
                    require(client.store == store_id, f"reopen changed store identity at cut {cut}")
                    if cut:
                        require(client.life not in lives, f"reopen reused a life at cut {cut}")
                        lives.add(client.life)
                    else:
                        require(client.life == initial_life, "initial life changed")
                    identity = (client.store, client.life)
                    audit.advance(client, ledger.by_seq, ledger.highest, offered)
                    if cut:
                        require(max(batch.observed_heads) <= audit.mark, "restart lost a served durable head")
                    if cut == cuts:
                        full = Oracle()
                        full.advance(client, ledger.reload(), ledger.highest, offered, observe=evidence.observe)
                        require((full.mark, full.digest, full.observed, full.repairs)
                                == (audit.mark, audit.digest, audit.observed, audit.repairs),
                                "previously verified durable history or recovery evidence changed")
                        evidence.finish(full.mark, verify_mixed_load(client, digests))
                        break

                batch = MixedCut(cut, rng, offered, ledger.by_seq[1], digests, audit.mark)
                outcomes = batch.interrupt(server, endpoint, identity, rng, pool, ledger)
                for op, answered in outcomes:
                    interrupted += not answered
                    answered_appends += answered and op == APPEND
                    interrupted_appends += not answered and op == APPEND
                if (cut + 1) % 100 == 0:
                    print(f"seed={seed} completed {cut + 1} mixed-client process cuts", flush=True)

            require(interrupted_appends > 0, "no concurrent append was interrupted by a process cut")
            if cuts >= 1000:
                require(answered_appends > 0, "no concurrent append completed before a process cut")
            require(len(ledger.by_seq) == CLIENTS + cuts + answered_appends, "missing external acknowledgments")
            server.stop(signal.SIGTERM, 0)
            subprocess.run([str(replay), str(server.store), str(evidence_path), str(private / "embedded")],
                           cwd=private, timeout=TIMEOUT + 60 + cuts, check=True)
            print(f"RU-05 mixed process PASS seed={seed} clients={CLIENTS} cuts={cuts} "
                  f"requests_at_cut={CLIENTS * cuts} interrupted={interrupted} "
                  f"interrupted_appends={interrupted_appends} answered_appends={answered_appends} "
                  f"acknowledged={len(ledger.by_seq)} "
                  f"durable={audit.mark} repairs={len(audit.repairs)}", flush=True)


def expect_failure(action, expected):
    try:
        action()
    except Failure as err:
        require(expected in str(err), f"wrong negative-control verdict: {err}")
    else:
        raise Failure(f"negative control passed unexpectedly: {expected}")


def decode_buffer(data, operation, number):
    r = Fields(data)
    result = answer(r.take, operation, number)
    r.finish()
    return result


def make_receipt(marker, seq=1, prev=GENESIS):
    kind = b"note"
    body = body_for(marker)
    digest = row_hash(prev, seq, kind, AT, NODE, body)
    return U64.pack(seq) + prev + digest + field(kind) + field(AT) + field(body)


def make_repair(seq, prev, body, event_id, actor=NODE):
    kind = b"torn_tail"
    digest = row_hash(prev, seq, kind, AT, NODE, body)
    raw = U64.pack(seq) + prev + digest + field(kind) + field(AT) + field(body)
    receipt = recovery_receipt(seq, prev, digest, AT, body).replace(b'"node":"local"', b'"node":"' + actor + b'"')
    payload = event_id + prev + field(receipt)
    envelope = struct.pack("<8sHHI", b"RGRV0002", 2, 5, len(payload)) + payload
    return raw, envelope + hashlib.sha256(envelope).digest()


class TestRows:
    def __init__(self, rows, proofs=None):
        self.rows = rows
        self.proofs = {} if proofs is None else proofs

    def recovery_proof(self, sequence):
        return self.proofs.get(sequence)

    def head(self):
        return len(self.rows)

    def read(self, start, count):
        return b"".join(self.rows[start - 1:start - 1 + count])


def self_test():
    hello_sample = bytes.fromhex(
        "525552310100010028000000000000000000000000000000000000000000000028000000000000000100010000000000"
        "0713958a47fdbcf636ae18bacf20a00d02030100000000000500020000000000"
    )
    example_id = bytes.fromhex("0713958a47fdbcf636ae18bacf20a00d")
    hello = struct.pack("<HHI16sQQ", 1, 1, 0, example_id, 0x10302, 131077)
    require(b"".join(frames(HELLO, 1, 0, 0, hello)) == hello_sample, "RU-05 HELLO fixture differed")
    welcome = bytes.fromhex(
        "525552310100020051000000000000000000000000000000000000000000000051000000000000000000000001000000"
        "09000100bfce7906d9bb064c85a5bf681e35df5800d3efa845202e412cbed3c28cb54d540500000061746c6173000000"
        "00000000000000000000000000400000000000200000001000"
    )
    require(parse_welcome(success(decode_buffer(welcome, HELLO, 0), HELLO))[2] == b"atlas", "RU-05 WELCOME fixture differed")
    appended = bytes.fromhex(
        "52555231300002007f00000000000000010000000000000000000000000000007f000000000000000000000077000000"
        "01000000000000001220000000000000000000000000000000000000000000000000000000000000000012205be3c6aa"
        "d598db69b662b4520f90b84acfcb537738593b49d03c505a56b98d6a040000006e6f746514000000323032362d31322d"
        "32365430303a30303a30305a070000007b226e223a317d"
    )
    r = Fields(success(decode_buffer(appended, APPEND, 1), APPEND))
    parsed, = receipt_rows(r.field())
    r.finish()
    seq, prev, digest, kind, at, body, _ = parsed
    require(seq == 1 and prev == GENESIS and body == b'{"n":1}', "RU-05 receipt fixture differed")
    require(row_hash(prev, seq, kind, at, b"atlas", body) == digest, "RU-05 fixture hash mismatch")
    for i in range(len(welcome)):
        expect_failure(lambda i=i: decode_buffer(welcome[:i], HELLO, 0), "truncated field")
    expect_failure(lambda: decode_buffer(welcome, HEAD, 1), "unmatched RUR1 answer")
    body = field(b"") + b"z" * FRAME_BYTES
    chunks = list(frames(READ, 2, 1, 0, body))
    require(len(chunks) == 4 and decode_buffer(b"".join(chunks), READ, 1)[2] == body[4:], "fragment round trip")
    second = bytearray(chunks[2])
    second[12] = 8
    expect_failure(lambda: decode_buffer(b"".join(chunks[:2] + [second, chunks[-1]]), READ, 1), "changed metadata")

    row = make_receipt("ack.0")
    pending = make_receipt("pending.0")
    duplicate = make_receipt("ack.0", 2, row[42:76])
    acknowledged = {1: row}
    offered = {"ack.0", "pending.0"}
    Oracle().advance(TestRows([row]), acknowledged, 1, offered)
    expect_failure(lambda: Oracle().advance(TestRows([]), acknowledged, 1, offered), "lost acknowledged row")
    expect_failure(lambda: Oracle().advance(TestRows([pending]), acknowledged, 1, offered), "receipt bytes differ")
    expect_failure(lambda: Oracle().advance(TestRows([row, duplicate]), acknowledged, 1, offered), "duplicate receipt")
    repair_body = b'{"bytes_dropped":195,"segment":"log/local/seg-000001.log","seq":1}'
    row2, proof2 = make_repair(2, row[42:76], repair_body, b"a" * 32)
    roll_body = b'{"bytes_dropped":0,"segment":"log/local/seg-000002.log","seq":1}'
    row3, proof3 = make_repair(3, row2[42:76], roll_body, b"b" * 32)
    proofs = {2: proof2, 3: proof3}
    incremental, full_audit = Oracle(), Oracle()
    incremental.advance(TestRows([row, row2], proofs), acknowledged, 1, offered)
    incremental.advance(TestRows([row, row2, row3], proofs), acknowledged, 1, offered)
    full_audit.advance(TestRows([row, row2, row3], proofs), acknowledged, 1, offered)
    require(len(full_audit.repairs) == 2 and full_audit.repairs == incremental.repairs,
            "recovery audit differs across page boundaries")
    expect_failure(lambda: Oracle().advance(TestRows([row, row2]), acknowledged, 1, offered), "has no native recovery proof")
    expect_failure(lambda: Oracle().advance(TestRows([row, row2], proofs), {1: row, 2: row2}, 2, offered),
                   "lost acknowledged row")
    bad_body = row2[:-2] + b"0}"
    expect_failure(lambda: Oracle().advance(TestRows([row, bad_body], proofs), acknowledged, 1, offered), "bad receipt chain hash")
    malformed, malformed_proof = make_repair(2, row[42:76], repair_body.replace(b'"seq":1', b'"seq":2'), b"a" * 32)
    expect_failure(lambda: Oracle().advance(TestRows([row, malformed], {2: malformed_proof}), acknowledged, 1, offered),
                   "invalid torn_tail boundary")
    _, foreign = make_repair(2, row[42:76], repair_body, b"a" * 32, actor=b"other")
    expect_failure(lambda: Oracle().advance(TestRows([row, row2], {2: foreign}), acknowledged, 1, offered),
                   "does not name exact local receipt")
    print("RU-05 codec and oracle PASS (loss, substituted row, duplicates, fake and tampered repairs detected)")


def mixed_cuts_self_test():
    require(check_live_head(U64.pack(12), 8, 4) == 12, "last eligible head refused")
    for impossible in (U64.pack(7), U64.pack(13), U64.pack(2**64 - 1)):
        expect_failure(lambda: check_live_head(impossible, 8, 4), "outside the submitted range")
    def receive(data, cutting, op=APPEND):
        incoming, outgoing = socket.socketpair()
        with incoming, outgoing:
            outgoing.sendall(data)
            outgoing.shutdown(socket.SHUT_WR)
            client = Client.__new__(Client)
            client.sock = incoming
            return cut_reply(client, op, 1, cutting)

    cutting = threading.Event()
    raw = make_receipt("cut.0.0")
    accepted = b"".join(frames(APPEND, 2, 1, 0, field(b"") + field(raw)))
    busy = b"".join(frames(APPEND, 2, 1, 0, field(b"WriterBusy"), code=8))
    expect_failure(lambda: receive(accepted[:-1], cutting), "connection lost before")
    cutting.set()
    require(receive(accepted[:-1], cutting) is None, "interrupted append reported an answer")
    expect_failure(lambda: receive(busy, cutting), "WriterBusy")
    expect_failure(lambda: receive(accepted, cutting, op=HEAD), "unmatched RUR1 answer")

    # Plant an early success, record the complete reply after the kill and
    # prove that its absence from the reopened history fails the campaign.
    with tempfile.TemporaryDirectory(prefix="rur05-oracle-") as work:
        with Ledger(Path(work) / "acknowledged.jsonl") as ledger:
            result = Fields(receive(accepted, cutting))
            ledger.append("cut.0.0", 1, result.field())
            result.finish()
            recorded = ledger.reload()
            Oracle().advance(TestRows([raw]), recorded, ledger.highest, {"cut.0.0"})
            expect_failure(lambda: Oracle().advance(TestRows([]), recorded, ledger.highest, {"cut.0.0"}),
                           "lost acknowledged row")
            duplicate = make_receipt("cut.0.0", 2, raw[42:76])
            expect_failure(lambda: Oracle().advance(TestRows([raw, duplicate]), recorded, ledger.highest, {"cut.0.0"}),
                           "duplicate receipt")
    print("RU-05 mixed-cut oracle PASS (early acknowledgment, duplicate effect, busy and invalid replies detected)")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("server", nargs="?", type=Path, help="foreground rural-server executable")
    parser.add_argument("--cuts", type=int, default=3, help="seeded kill/reopen cycles after the mixed load")
    parser.add_argument("--stores", type=int, choices=range(1, 5), default=1,
                        help="independent concurrent stores, each with its own seed and full cut count")
    parser.add_argument("--seed", type=lambda text: int(text, 0), default=0x5205)
    parser.add_argument("--replay", type=Path, help="embedded ABI verifier to run after each clean SIGTERM")
    parser.add_argument("--self-test", action="store_true", help="test codec and oracle without a server")
    parser.add_argument("--mixed-cuts", action="store_true",
                        help="submit traffic from 32 clients at every cut; requires --replay outside self-test")
    args = parser.parse_args()
    if args.cuts < 0:
        parser.error("--cuts must be nonnegative")
    if args.self_test:
        require(args.server is None and args.replay is None, "--self-test takes no executable")
        self_test()
        if args.mixed_cuts:
            mixed_cuts_self_test()
    else:
        if args.server is None:
            parser.error("a rural-server executable or --self-test is required")
        if args.mixed_cuts and (args.replay is None or not 1 <= args.cuts <= 10_000):
            parser.error("--mixed-cuts requires --replay and a cut count from 1 to 10000")
        binary = args.server.resolve(strict=True)
        replay = None if args.replay is None else args.replay.resolve(strict=True)
        run_trial = run_mixed_cuts if args.mixed_cuts else run
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.stores) as pool:
            trials = [pool.submit(run_trial, binary, args.cuts, args.seed + i, replay) for i in range(args.stores)]
            for trial in trials:
                trial.result()


if __name__ == "__main__":
    main()
