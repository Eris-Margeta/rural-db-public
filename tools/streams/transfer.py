"""One authorized RLO1 closure over a trusted, ordered duplex stream.

There is no listener or authentication here. Bind the transport to the one
authorized root out of band. Do not expose this fixture to untrusted peers.
Both sides bound visits and bytes. A repeated transfer reuses local parts.
"""
from __future__ import annotations

import struct
from rural_stream import (ADDRESS, InvalidObject, RuralError, _address, _closure,
                          verify)

HELLO = b"RLO1-PULL\x01"
ENTRY = struct.Struct(">34sI")


def _exact(reader, amount):
    data = bytearray()
    while len(data) < amount:
        piece = reader.read(amount - len(data))
        if not piece:
            raise EOFError("transfer ended between frames")
        data.extend(piece)
    return bytes(data)


def _write(writer, data):
    view = memoryview(data)
    while view:
        n = writer.write(view)
        if not n:
            raise OSError("no write progress")
        view = view[n:]
    writer.flush()


class _Budget:
    def __init__(self, visits, credit):
        if any(type(x) is not int or x < 0 for x in (visits, credit)):
            raise ValueError("invalid transfer limits")
        self.visits, self.credit, self.sent, self.hits = visits, credit, 0, 0

    def visit(self):
        if not self.visits:
            raise OverflowError("visit limit")
        self.visits -= 1

    def spend(self, n):
        if n > self.credit:
            raise OverflowError("payload credit")
        self.credit -= n
        self.sent += n


def send(store, root, reader, writer, *, visits, credit):
    """Offer exactly the authorized root and its typed children, in tree order."""
    budget = _Budget(visits, credit)
    _write(writer, HELLO + _address(root))

    def offer(addr, limit):
        budget.visit()
        data = store.get(addr, limit)
        _write(writer, ENTRY.pack(addr, len(data)))
        reply = _exact(reader, 1)
        if reply == b"W":
            budget.spend(len(data))
            _write(writer, data)
        elif reply == b"H":
            budget.hits += 1
        else:
            raise InvalidObject("invalid receiver response")
        return data

    _closure(offer, lambda *_: None, root)
    _write(writer, b"D")
    if _exact(reader, 1) != b"V":
        raise InvalidObject("no verification acknowledgment")
    return budget.sent, budget.hits


def receive(store, root, reader, writer, *, visits, credit):
    """Validate the receiver's expected tree walk before accepting each frame."""
    budget = _Budget(visits, credit)
    if _exact(reader, len(HELLO) + ADDRESS) != HELLO + _address(root):
        raise InvalidObject("unexpected root")

    def get(addr, limit):
        budget.visit()
        request, n = ENTRY.unpack(_exact(reader, ENTRY.size))
        if request != addr or n > limit:
            raise InvalidObject("unexpected address or length")
        try:
            local = store.get(addr, limit)
        except RuralError as err:
            if err.status != 1:
                raise
        else:
            if len(local) != n:
                raise InvalidObject("inconsistent length")
            budget.hits += 1
            _write(writer, b"H")
            return local
        budget.spend(n)
        _write(writer, b"W")
        data = _exact(reader, n)
        if store.put(data) != addr:
            raise InvalidObject("incorrect payload")
        return data

    _closure(get, lambda *_: None, root)
    if _exact(reader, 1) != b"D":
        raise InvalidObject("missing end marker")
    verify(store, root)
    _write(writer, b"V")
    return budget.sent, budget.hits
