"""Bounded local admission fixture over one Rural head, for a single offline epoch.

A committed frame is the reservation, evidence and recoverable reply together.
An event address can be used to resolve a lost reply. It is never a launch token.
No GC, time source, grant-signature validation or cross-machine authority here.
"""
from __future__ import annotations

import io
import struct
from dataclasses import dataclass

import rural_stream as r

# Contract header, one fixed child policy per epoch. Costs are unsigned integers.
HEADER = struct.Struct(">4s16sQQQQQ")  # magic, epoch, slots, budget, charge, deadline, safety
ROW = struct.Struct(">34sQQB")  # predecessor (zero for first), tick, child, phase
EMPTY = bytes(r.ADDRESS)
MAX_SLOTS = 65536
MAX_U64 = (1 << 64) - 1


class Refused(ValueError):
    pass


def _nat(x):
    return type(x) is int and 0 <= x <= MAX_U64


@dataclass(frozen=True)
class Envelope:
    epoch: bytes
    slots: int
    budget: int
    charge: int
    deadline: int
    safety: int  # worst run + cleanup + clock uncertainty in ticks

    def encode(self):
        fields = (self.slots, self.budget, self.charge, self.deadline, self.safety)
        if (type(self.epoch) is not bytes or len(self.epoch) != 16
                or not all(map(_nat, fields)) or not 1 <= self.slots <= MAX_SLOTS
                or self.safety == 0):
            raise Refused("bad envelope")
        return HEADER.pack(b"RGL1", self.epoch, *fields)


class Journal:
    """One serialized writer per open handle, on a dedicated test store.

    The expected head fences stale writers. Reopen after any uncertain result.
    Resolution repeats a receipt, never an effect. No slot recycling in this test.
    """
    def __init__(self, store, envelope):
        self.db = store
        self.policy = envelope
        self.header = envelope.encode()
        self.key = b"RGL1-" + envelope.epoch.hex().encode()
        self.uncertain = False
        self.head = None
        self.started = self.owed = self.tick = 0
        self.receipts = {}
        tail = self.db.head(self.key)
        rows = []
        while tail is not None:
            if len(rows) >= envelope.slots:
                raise Refused("history exceeds epoch capacity")
            length = HEADER.size + ROW.size
            if r.length(self.db, tail) != length:
                raise Refused("unexpected record length")
            blob = b"".join(r.read_range(self.db, tail))
            if not blob.startswith(self.header):
                raise Refused("different policy at this epoch")
            prev, tick, child, phase = ROW.unpack_from(blob, HEADER.size)
            rows.append((tail, child, phase, tick))
            tail = None if prev == EMPTY else prev
        for address, child, phase, tick in reversed(rows):
            if (child, phase) in self.receipts:
                raise Refused("duplicate historical event")
            self._check(child, phase, tick)
            self._accept(address, child, phase, tick)

    @property
    def debit(self):
        return self.started * self.policy.charge

    @property
    def reserved(self):
        return len(self.receipts) + self.owed

    def _check(self, child, phase, tick):
        if not child or tick < self.tick or phase not in (0, 1, 2):
            raise Refused("invalid sequence or time")
        if phase and (child, phase - 1) not in self.receipts:
            raise Refused("missing prior event")
        if phase == 0:
            e = self.policy
            if self.reserved + 3 > e.slots:
                raise Refused("journal full")
            if self.debit + e.charge > e.budget:
                raise Refused("budget exhausted")
            if tick + e.safety > e.deadline:
                raise Refused("insufficient remaining time")
        if phase == 1 and tick >= self.policy.deadline:
            raise Refused("grant expired")
        # A late termination report remains mandatory after expiry.

    def _accept(self, address, child, phase, tick):
        self.head, self.tick = address, tick
        self.receipts[child, phase] = (tick, address)
        self.started += phase == 0
        self.owed += 2 if phase == 0 else -1

    def resolve(self, child, phase, tick):
        if self.uncertain or self.db.head(self.key) != self.head:
            raise Refused("reopen to reconcile")
        if not all(map(_nat, (child, phase, tick))):
            raise Refused("expected unsigned event fields")
        row = self.receipts.get((child, phase))
        if row is None:
            return None
        if row[0] != tick:
            raise Refused("operation identity conflict")
        return row[1]

    def record(self, child, phase, tick):
        """Return (committed address, inserted). Never repeat an external action."""
        previous = self.resolve(child, phase, tick)
        if previous is not None:
            return previous, False
        self._check(child, phase, tick)
        payload = self.header + ROW.pack(self.head or EMPTY, tick, child, phase)
        self.uncertain = True
        address = r.ingest(self.db, io.BytesIO(payload), 4096)
        self.db.publish(self.key, self.head, address)
        self._accept(address, child, phase, tick)
        self.uncertain = False
        return address, True
