"""Single-range response for an already pinned RLO1 generation.

The host owns the pin and the authenticated caller policy. These helpers
prepare response headers and a body iterator. A driver must stop sending on
policy or storage error and keep the pin until the response is finished.
"""
from dataclasses import dataclass
import hashlib
import re

from rural_stream import ADDRESS, MAX_LENGTH, length, read_range


@dataclass(frozen=True, slots=True)
class MediaBinding:
    """The host supplies the exact store, tenant, domain, root and generation."""

    scope: tuple[bytes, bytes, bytes]
    root: bytes
    generation: int

    def __post_init__(self):
        if (type(self.scope) is not tuple or len(self.scope) != 3 or
                any(type(part) is not bytes or len(part) != 16 for part in self.scope)):
            raise ValueError("invalid media scope")
        if type(self.root) is not bytes or len(self.root) != ADDRESS or self.root[:2] != b"\x1e\x20":
            raise ValueError("invalid media root")
        if type(self.generation) is not int or not 1 <= self.generation <= MAX_LENGTH:
            raise ValueError("invalid media generation")

    def validator(self):
        material = b"rural-rlo1-http-v1\0" + b"".join(self.scope) + self.root
        material += self.generation.to_bytes(8, "big")
        return '"rlo1-v1-' + hashlib.sha256(material).hexdigest() + '"'


class MediaDenied(PermissionError):
    """Stop delivery because the host's current policy denies the binding."""


class _AuthorizedSource:
    def __init__(self, store, binding, authorize):
        self.store = store
        self.binding = binding
        self.authorize = authorize

    def check(self):
        if self.authorize(self.store, self.binding) is not True:
            raise MediaDenied("media access denied")

    def get(self, address, limit):
        self.check()
        return self.store.get(address, limit)

    def deliver(self, body):
        try:
            for piece in body:
                # The policy may have changed during the native read.
                # Suppress the chunk if access was revoked.
                self.check()
                yield piece
        finally:
            body.close()


def response(store, root, *, method="GET", byte_range=None, if_range=None,
             media_type="application/octet-stream"):
    """Compatibility path for a caller that owns authorization and lifetime."""
    return _response(store, root, None, method, byte_range, if_range, media_type)


def authorized_response(store, binding, *, authorize, method="GET", byte_range=None,
                        if_range=None, media_type="application/octet-stream"):
    """Check authorize(store, binding) against the host's live pinned grant.

    A denial during response preparation returns 403 without object
    metadata. A denial after return raises MediaDenied from the body
    iterator, so the driver can terminate the response. The driver owns the
    socket write boundary and the durable pin.
    """
    if type(binding) is not MediaBinding or not callable(authorize):
        raise ValueError("expected trusted media binding and authorizer")
    source = _AuthorizedSource(store, binding, authorize)
    try:
        source.check()
        status, headers, body = _response(
            source, binding.root, binding.validator(), method, byte_range, if_range, media_type,
        )
        source.check()
    except MediaDenied:
        return 403, {"Cache-Control": "private, no-store"}, iter(())
    if method == "GET" and status in (200, 206):
        body = source.deliver(body)
    return status, headers, body


def _response(store, root, tag, method, byte_range, if_range, media_type):
    if method not in ("GET", "HEAD"):
        return 405, {"Allow": "GET, HEAD"}, iter(())
    if not re.fullmatch(r"[a-zA-Z0-9._+-]+/[a-zA-Z0-9._+-]+", media_type):
        raise ValueError("invalid media type")
    size = length(store, root)
    if tag is None:
        tag = '"' + root.hex() + '"'
    headers = {"Accept-Ranges": "bytes", "ETag": tag, "Content-Type": media_type,
               "Content-Length": str(size), "Cache-Control": "private, no-store"}
    if method == "HEAD":
        return 200, headers, iter(())
    # Ignore unsupported units, multiple ranges and malformed fields.
    match = None
    if isinstance(byte_range, str) and len(byte_range) <= 128 and if_range in (None, tag):
        match = re.fullmatch(r"bytes=([0-9]*)-([0-9]*)", byte_range.strip(" \t"), re.I)
    if not match or not any(match.groups()):
        return 200, headers, read_range(store, root)
    first, last = match.groups()
    if first:
        start = int(first)
        stop = min(size, int(last) + 1) if last else size
    else:
        start, stop = max(size - int(last), 0), size
    if start >= stop:
        headers.update({"Content-Range": f"bytes */{size}", "Content-Length": "0"})
        return 416, headers, iter(())
    headers.update({"Content-Range": f"bytes {start}-{stop - 1}/{size}",
                    "Content-Length": str(stop - start)})
    return 206, headers, read_range(store, root, start, stop)
