"""RLO1 reference implementation on the real Rural C ABI.

Use dedicated, trusted local test stores without collection. The protocol is a
typed object format. It grants no permissions and provides no network listener.
"""
from __future__ import annotations

import ctypes as c
import os
import struct
import threading
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import BinaryIO

FANOUT = 128
DEFAULT = 4 << 20
MAX_LENGTH = (1 << 64) - 1
PAGE = struct.Struct(">4sBIQH")
MAGIC = b"RLO1"
ADDRESS = 34


class RuralError(RuntimeError):
    def __init__(self, operation, status):
        super().__init__(f"{operation} returned Rural status {status}")
        self.status = status


class InvalidObject(ValueError):
    pass


class Buf(c.Structure):
    _fields_ = [("ptr", c.c_void_p), ("len", c.c_size_t)]


def _address(value):
    if not isinstance(value, bytes) or len(value) != ADDRESS:
        raise InvalidObject("expected an exact Rural address")
    return value


class Store:
    """One locked Rural engine. The caller owns its directory and persistence policy."""

    def __init__(self, library: Path, folder: Path, node: bytes):
        self._lib = lib = c.CDLL(str(Path(library).resolve(strict=True)))
        self._lock = threading.RLock()
        self._engine = c.c_void_p()
        self._fenced = False
        p, z, u, i = c.c_void_p, c.c_size_t, c.c_uint64, c.c_int32
        signatures = {
            "abi_version": (c.c_uint32, []),
            "open_v1": (i, [p, z, p, z, p]),
            "close": (None, [p]),
            "buf_free": (None, [Buf]),
            "arena_put": (i, [p, p, z, p]),
            "arena_get": (i, [p, p, i, u, u, p]),
            "cas": (i, [p, p, z, p, p, p, p]),
            "get_key": (i, [p, p, z, p, p]),
        }
        for name, (result, args) in signatures.items():
            f = getattr(lib, "rural_" + name)
            f.argtypes, f.restype = args, result
        if lib.rural_abi_version() != 0x10009:
            raise RuntimeError("expected the test ABI 1.9")
        if not isinstance(node, bytes) or not node:
            raise ValueError("node must be nonempty bytes")
        folder = Path(folder)
        folder.mkdir(mode=0o700, exist_ok=True)
        path = os.fsencode(folder.resolve(strict=True))
        rc = lib.rural_open_v1(path, len(path), node, len(node), c.byref(self._engine))
        if rc:
            raise RuralError("open", rc)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        with self._lock:
            if self._engine:
                self._lib.rural_close(self._engine)
                self._engine = c.c_void_p()

    def _call(self, name, *args):
        with self._lock:
            if not self._engine or self._fenced:
                raise RuntimeError("reopen and reconcile the store before use")
            status = getattr(self._lib, "rural_" + name)(self._engine, *args)
            if status:
                self._fenced = status == 12
                raise RuralError(name, status)

    def put(self, data: bytes) -> bytes:
        if not isinstance(data, bytes):
            raise TypeError("expected bytes")
        out = c.create_string_buffer(ADDRESS)
        self._call("arena_put", data, len(data), out)
        return out.raw

    def get(self, address: bytes, limit: int) -> bytes:
        if not 0 <= limit <= (8 << 20):
            raise InvalidObject("invalid read credit")
        out = Buf()
        try:
            self._call("arena_get", _address(address), 0, 0, limit + 1, c.byref(out))
            if out.len > limit:
                raise InvalidObject("object exceeds declared length")
            return c.string_at(out.ptr, out.len) if out.len else b""
        finally:
            self._lib.rural_buf_free(out)

    def head(self, key: bytes) -> bytes | None:
        if not isinstance(key, bytes) or not key:
            raise ValueError("key must be nonempty bytes")
        out = c.create_string_buffer(ADDRESS)
        found = c.c_int32()
        self._call("get_key", key, len(key), c.byref(found), out)
        return out.raw if found.value else None

    def publish(self, key: bytes, old: bytes | None, root: bytes):
        """Conditional local pointer. Validate the closure before exposing it."""
        if not isinstance(key, bytes) or not key:
            raise ValueError("key must be nonempty bytes")
        if old is not None:
            _address(old)
        with self._lock:
            verify(self, root)
            found, current = c.c_int32(), c.create_string_buffer(ADDRESS)
            self._call("cas", key, len(key), old, _address(root), c.byref(found), current)


def _check_size(size):
    if type(size) is not int or not 4096 <= size <= 8 << 20 or size & (size - 1):
        raise InvalidObject("invalid part size")


def _level(size, length):
    level, span = 0, size * FANOUT
    while span < length:
        level += 1
        span *= FANOUT
    return level


def ingest(store: Store, reader: BinaryIO, size=DEFAULT, *, limit=MAX_LENGTH) -> bytes:
    """Build pages bottom up with at most 127 pending children per level."""
    _check_size(size)
    if type(limit) is not int or not 0 <= limit <= MAX_LENGTH:
        raise ValueError("invalid input budget")
    pending, total = [[]], 0

    def page(level):
        entries = pending[level]
        length = sum(n for _, n in entries)
        raw = PAGE.pack(MAGIC, level, size, length, len(entries))
        raw += b"".join(addr for addr, _ in entries)
        result = store.put(raw), length
        entries.clear()
        return result

    def add(level, entry):
        if level == len(pending):
            pending.append([])
        pending[level].append(entry)
        if len(pending[level]) == FANOUT:
            add(level + 1, page(level))

    while True:
        part = bytearray()
        while len(part) < size:
            n = min(size - len(part), limit - total - len(part) + 1)
            raw = reader.read(n)
            if not isinstance(raw, bytes) or len(raw) > n:
                raise OSError("expected a bounded blocking binary stream")
            if not raw:
                break
            if len(part) + total + len(raw) > limit:
                raise OverflowError("input exceeds its budget")
            part.extend(raw)
        if not part:
            break
        total += len(part)
        add(0, (store.put(bytes(part)), len(part)))
        if len(part) < size:
            break
    if not total:
        return page(0)[0]
    level = 0
    while True:
        if pending[level]:
            if level and level == len(pending) - 1 and len(pending[level]) == 1:
                return pending[level][0][0]
            if level == len(pending) - 1:
                return page(level)[0]
            add(level + 1, page(level))
        level += 1


def _parse(raw, expected=None):
    if len(raw) < PAGE.size:
        raise InvalidObject("short page")
    magic, level, size, length, count = PAGE.unpack_from(raw)
    _check_size(size)
    if magic != MAGIC or level > _level(size, MAX_LENGTH):
        raise InvalidObject("invalid header")
    if expected is None:
        if _level(size, length) != level:
            raise InvalidObject("noncanonical root height")
    elif expected != (level, size, length) or length == 0:
        raise InvalidObject("inconsistent child")
    span = size * FANOUT**level
    if count > FANOUT or count != (length + span - 1) // span:
        raise InvalidObject("inconsistent child count")
    if len(raw) != PAGE.size + ADDRESS * count:
        raise InvalidObject("inconsistent page size")
    return level, size, length, span, count


PAGE_LIMIT = PAGE.size + FANOUT * ADDRESS


def length(store: Store, root: bytes) -> int:
    return _parse(store.get(root, PAGE_LIMIT))[2]


def read_range(store: Store, root: bytes, start=0, end=None) -> Iterator[bytes]:
    """Yield only authenticated pieces overlapping [start,end)."""
    if type(start) is not int or not 0 <= start <= MAX_LENGTH:
        raise ValueError("invalid start")
    if end is not None and (type(end) is not int or not start <= end <= MAX_LENGTH):
        raise ValueError("invalid end")

    def walk(addr, lo, hi, expected):
        raw = store.get(addr, PAGE_LIMIT)
        level, size, n, span, _ = _parse(raw, expected)
        if lo > n:
            raise ValueError("start past end of object")
        hi = n if hi is None else min(n, hi)
        if lo >= hi:
            return
        for i in range(lo // span, (hi - 1) // span + 1):
            p, base = PAGE.size + i * ADDRESS, i * span
            child = raw[p:p + ADDRESS]
            child_len = min(n - base, span)
            a, b = max(0, lo - base), min(child_len, hi - base)
            if level:
                yield from walk(child, a, b, (level - 1, size, child_len))
            else:
                data = store.get(child, child_len)
                if len(data) != child_len:
                    raise InvalidObject("short part")
                yield data[a:b]

    yield from walk(_address(root), start, end, None)


def _closure(get, accept, addr, expected=None):
    raw = get(addr, PAGE_LIMIT)
    level, size, n, span, count = _parse(raw, expected)
    for i in range(count):
        p = PAGE.size + i * ADDRESS
        child = raw[p:p + ADDRESS]
        amount = min(span, n - i * span)
        if level:
            _closure(get, accept, child, (level - 1, size, amount))
        else:
            data = get(child, amount)
            if len(data) != amount:
                raise InvalidObject("wrong part length")
            accept(child, data)
    accept(addr, raw)


def verify(store: Store, root: bytes):
    _closure(store.get, lambda *_: None, _address(root))


def pull(target: Store, root: bytes, fetch: Callable[[bytes, int], bytes], *,
         byte_credit: int, operation_credit: int) -> dict:
    """Copy missing parts from a trusted source, verifying each Rural address.

    Works across interruptions. Caller controls publication and must protect the
    store against collection while this operation is staged. No remote authority.
    """
    if any(type(x) is not int or x < 0 for x in (byte_credit, operation_credit)):
        raise ValueError("invalid credit")
    stats = {"requests": 0, "bytes": 0, "reused": 0, "visits": 0}

    def get(addr, limit):
        stats["visits"] += 1
        if stats["visits"] > operation_credit:
            raise OverflowError("operation budget exhausted")
        try:
            data = target.get(addr, limit)
            stats["reused"] += 1
            return data
        except RuralError as err:
            if err.status != 1:
                raise
        credit = min(limit, byte_credit - stats["bytes"])
        if credit <= 0:
            raise OverflowError("byte budget exhausted")
        data = fetch(addr, credit)
        if not isinstance(data, bytes) or len(data) > credit:
            raise InvalidObject("source exceeded credit")
        stats["bytes"] += len(data)
        stats["requests"] += 1
        if target.put(data) != addr:
            raise InvalidObject("wrong address from source")
        return data

    _closure(get, lambda *_: None, _address(root))
    return stats
