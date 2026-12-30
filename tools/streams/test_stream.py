"""Native conformance fixtures. Use only a scratch Rural ABI 1.9 build."""
from dataclasses import replace
import hashlib
import io
import os
from pathlib import Path
import random
import shutil
import tempfile
import unittest

from media import MediaBinding, MediaDenied, authorized_response
import rural_stream as r


MEDIA_SCOPE = (b"s" * 16, b"t" * 16, b"d" * 16)


def media_head(binding):
    """Reserve a stable native key for each authorized fixture generation.

    The legacy ABI exposes durable CAS heads. These private test stores
    run with collection disabled. The typed transaction pin is exercised
    separately by the native media range fixture.
    """
    scope = b"".join(binding.scope).hex().encode("ascii")
    generation = str(binding.generation).encode("ascii")
    return b"fixture-media/" + scope + b"/" + generation


def allows_media(store, binding, requested_store, requested_binding):
    return (requested_store is store and requested_binding == binding and
            store.head(media_head(binding)) == binding.root)


class Short(io.BytesIO):
    def read(self, n):
        if not 0 < n <= 4096:
            raise OSError("unbounded read")
        return super().read(min(n, 77))


class Native(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.lib = Path(os.environ["RURAL_LIBRARY"])
        self.a, self.b = self.store("source"), self.store("target")

    def store(self, name):
        s = r.Store(self.lib, Path(self.dir.name) / name, name.encode())
        self.addCleanup(s.close)
        return s

    def test_splits(self):
        rng = random.Random(29)
        for n in [0, 1, 4095, 4096, 4097, 8192, 128 * 4096 - 1, 128 * 4096,
                  128 * 4096 + 1, 130 * 4096 + 17]:
            raw = rng.randbytes(n)
            root = r.ingest(self.a, Short(raw), 4096)
            self.assertEqual(root, r.ingest(self.a, io.BytesIO(raw), 4096))
            self.assertEqual(n, r.length(self.a, root))
            self.assertEqual(raw, b"".join(r.read_range(self.a, root)))
            for _ in range(20):
                i, j = sorted((rng.randrange(n+1), rng.randrange(n+1)))
                self.assertEqual(raw[i:j], b"".join(r.read_range(self.a, root, i, j)))
            self.assertEqual(b"", b"".join(r.read_range(self.a, root, n, n+1)))
            for bad in [(-1, n), (n+1, n+3), (2, 1), (0, 1 << 64)]:
                with self.assertRaises(ValueError):
                    list(r.read_range(self.a, root, *bad))

    def test_conditional_and_reopen(self):
        before = r.ingest(self.a, io.BytesIO(b"before"))
        after = r.ingest(self.a, io.BytesIO(b"after"))
        self.a.publish(b"recording", None, before)
        self.a.publish(b"recording", before, after)
        with self.assertRaises(r.RuralError) as failure:
            self.a.publish(b"recording", before, before)
        self.assertEqual(6, failure.exception.status)
        self.a.close()
        fresh = self.store("source")
        self.assertEqual(fresh.head(b"recording"), after)
        self.assertEqual(b"before", b"".join(r.read_range(fresh, before)))
        self.assertEqual(b"after", b"".join(r.read_range(fresh, after)))

    def test_interruption_restart_and_replay(self):
        data = random.Random(30).randbytes(39_003)
        root = r.ingest(self.a, io.BytesIO(data), 4096)
        options = dict(byte_credit=50000, operation_credit=30)
        with self.assertRaises(OverflowError):
            r.pull(self.b, root, self.a.get, **{**options, "operation_credit": 3})
        self.assertIsNone(self.b.head(b"movie"))
        with self.assertRaises(r.RuralError):
            self.b.publish(b"movie", None, root)
        self.b.close()
        b = self.store("target")
        resume = r.pull(b, root, self.a.get, **options)
        self.assertEqual(3, resume["reused"])
        self.assertEqual(8, resume["requests"])
        self.assertLess(resume["bytes"], len(data))
        b.publish(b"movie", None, root)
        self.assertEqual(b"".join(r.read_range(b, root)), data)
        again = r.pull(b, root, self.a.get, byte_credit=0, operation_credit=11)
        self.assertEqual(0, again["requests"])
        self.assertEqual(0, again["bytes"])

    def test_bad_source_and_limits(self):
        root = r.ingest(self.a, io.BytesIO(b"movie"), 4096)
        with self.assertRaises(r.InvalidObject):
            r.pull(self.b, root, lambda *_: b"bad", byte_credit=500, operation_credit=2)
        with self.assertRaises(OverflowError):
            r.pull(self.b, root, self.a.get, byte_credit=0, operation_credit=2)
        with self.assertRaises(OverflowError):
            r.ingest(self.a, io.BytesIO(b"aaa"), 4096, limit=2)
        with self.assertRaises(ValueError):
            r.ingest(self.a, io.BytesIO(), 4097)
        with self.assertRaises(ValueError):
            list(r.read_range(self.a, b"x"))
        self.assertIsNone(self.b.head(b"movie"))

    def test_noncanonical(self):
        addr = self.a.put(b"x")
        hdr = r.PAGE.pack
        invalid = [b"", b"junk", hdr(r.MAGIC, 1, 4096, 1, 1) + addr,
                   hdr(r.MAGIC, 0, 4096, 0, 0) + b"x",
                   hdr(r.MAGIC, 0, 4096, 2, 1) + addr,
                   hdr(r.MAGIC, 0, 4096, 5000, 1) + addr]
        for raw in invalid:
            with self.assertRaises(r.InvalidObject):
                self.a.publish(b"x", None, self.a.put(raw))
        self.assertIsNone(self.a.head(b"x"))

    def test_video_ranges(self):
        from media import response
        raw = bytes(range(256)) * 20
        root = r.ingest(self.a, io.BytesIO(raw), 4096)
        for header, status, expected in [
            ("bytes=4095-4096", 206, raw[4095:4097]),
            ("bytes=0-0", 206, raw[:1]),
            ("bytes=-10", 206, raw[-10:]),
            ("bytes=5000-", 206, raw[5000:]),
            ("bytes=5100-99999999", 206, raw[5100:]),
            ("bytes=5120-", 416, b""),
            ("bytes=-0", 416, b""),
            ("bytes=0-1,4-5", 200, raw),
        ]:
            code, h, stream = response(self.a, root, byte_range=header, media_type="video/mp4")
            self.assertEqual(code, status)
            self.assertEqual(h["Content-Length"], str(len(expected)))
            self.assertEqual(b"".join(stream), expected)
        code, h, stream = response(self.a, root, method="HEAD")
        self.assertEqual((code, h["Content-Length"], list(stream)), (200, str(len(raw)), []))
        code, h, stream = response(self.a, root, byte_range="bytes=0-0", if_range='"older"')
        self.assertEqual((code, b"".join(stream)), (200, raw))
        empty = r.ingest(self.a, io.BytesIO(b""))
        self.assertEqual(response(self.a, empty, byte_range="bytes=0-0")[0], 416)

    def media_fixture(self):
        raw = b"r" * 4096 + bytes(range(256)) * 20
        root = r.ingest(self.a, io.BytesIO(raw), 4096)
        binding = MediaBinding(MEDIA_SCOPE, root, 1)
        self.a.publish(media_head(binding), None, root)
        return raw, binding

    def test_authorized_media_statuses_and_generation_validator(self):
        raw, binding = self.media_fixture()
        admitted = binding

        def authorize(store, requested):
            return allows_media(self.a, admitted, store, requested)

        def request(*args, **kwargs):
            return authorized_response(self.a, *args, authorize=authorize,
                                       media_type="video/mp4", **kwargs)

        code, h, stream = request(binding, method="HEAD", byte_range="bytes=0-0")
        self.assertEqual((code, h["Content-Length"], h["Content-Type"], list(stream)),
                         (200, str(len(raw)), "video/mp4", []))
        tag = h["ETag"]

        code, h, stream = request(binding, byte_range="bytes=4095-4096", if_range=tag)
        self.assertEqual((code, h["Content-Range"], h["Content-Length"], h["ETag"], b"".join(stream)),
                         (206, f"bytes 4095-4096/{len(raw)}", "2", tag, raw[4095:4097]))
        self.assertEqual(h["Content-Type"], "video/mp4")

        code, h, stream = request(binding, byte_range=f"bytes={len(raw)}-")
        self.assertEqual((code, h["Content-Range"], h["Content-Length"], h["ETag"], list(stream)),
                         (416, f"bytes */{len(raw)}", "0", tag, []))

        # A new generation can bind the same immutable bytes. The old tag
        # must not authorize a partial response or make the old grant live.
        admitted = replace(binding, generation=2)
        self.a.publish(media_head(admitted), None, admitted.root)
        code, h, stream = request(admitted, byte_range="bytes=0-0", if_range=tag)
        self.assertEqual((code, b"".join(stream)), (200, raw))
        new_tag = h["ETag"]
        self.assertNotEqual(tag, new_tag)
        code, h, stream = request(admitted, byte_range="bytes=0-0", if_range=new_tag)
        self.assertEqual((code, h["ETag"], b"".join(stream)), (206, new_tag, raw[:1]))
        self.assertEqual(request(binding, if_range=tag)[0], 403)

        for scope in ((b"x" * 16, *binding.scope[1:]),
                      (binding.scope[0], b"x" * 16, binding.scope[2]),
                      (*binding.scope[:2], b"x" * 16)):
            self.assertNotEqual(binding.validator(), replace(binding, scope=scope).validator())
        different = r.ingest(self.a, io.BytesIO(b"other media"), 4096)
        self.assertNotEqual(binding.validator(), replace(binding, root=different).validator())

    def test_authorized_media_malformed_selectors_and_wrong_binding(self):
        raw, binding = self.media_fixture()

        def authorize(store, requested):
            return allows_media(self.a, binding, store, requested)

        for selector in ("bytes=,,", "bytes=-", "bytes=0-1,4-5", "items=0-0",
                         "bytes=0-0\r\n", "bytes=" + "1" * 130 + "-", ["bytes=0-0"]):
            with self.subTest(selector=selector):
                code, h, stream = authorized_response(self.a, binding, authorize=authorize, byte_range=selector)
                self.assertEqual((code, h["Content-Length"], b"".join(stream)), (200, str(len(raw)), raw))

        for changes in ({"scope": binding.scope[:2]}, {"scope": [*binding.scope]}, {"scope": (b"", *binding.scope[1:])},
                        {"root": b"x"}, {"root": b"xx" + binding.root[2:]},
                        {"generation": 0}, {"generation": 1 << 64}, {"generation": True}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                replace(binding, **changes)

        # Only the independently authorized store/binding may disclose
        # metadata, even for HEAD or an otherwise unsatisfiable request.
        other_root = r.ingest(self.a, io.BytesIO(b"other media"), 4096)

        def unexpected_read(*_):
            self.fail("authorization failure accessed native storage")

        self.a.get = self.b.get = unexpected_read
        cases = (
            (self.a, replace(binding, scope=(binding.scope[0], b"x" * 16, binding.scope[2]))),
            (self.a, replace(binding, generation=2)),
            (self.a, replace(binding, root=other_root)),
            (self.b, binding),
        )
        for store, candidate in cases:
            for method in ("GET", "HEAD"):
                code, h, stream = authorized_response(
                    store, candidate, authorize=authorize, method=method, byte_range="bytes=99999-",
                )
                self.assertEqual((code, h, list(stream)), (403, {"Cache-Control": "private, no-store"}, []))

    def test_authorized_media_rechecks_after_metadata_io_and_during_streaming(self):
        raw, binding = self.media_fixture()
        live = True
        revoke_after = None
        reads = 0
        get = self.a.get

        def authorize(store, requested):
            return live and allows_media(self.a, binding, store, requested)

        def observe(*args):
            nonlocal live, reads
            data = get(*args)
            reads += 1
            if reads == revoke_after:
                live = False
            return data

        self.a.get = observe
        for method in ("GET", "HEAD"):
            reads, revoke_after, live = 0, 1, True
            code, h, stream = authorized_response(self.a, binding, authorize=authorize, method=method)
            self.assertEqual((code, h, list(stream)), (403, {"Cache-Control": "private, no-store"}, []))
            self.assertEqual(reads, 1)

        for revoke_inside_read in (False, True):
            with self.subTest(revoke_inside_read=revoke_inside_read):
                reads, revoke_after, live = 0, None, True
                code, h, stream = authorized_response(self.a, binding, authorize=authorize)
                self.assertEqual((code, h["Content-Length"], next(stream)), (200, str(len(raw)), raw[:4096]))
                before = reads
                if revoke_inside_read:
                    revoke_after = reads + 1
                else:
                    live = False
                with self.assertRaises(MediaDenied):
                    next(stream)
                self.assertEqual(reads, before + revoke_inside_read)
                self.assertEqual(list(stream), [])

    def test_authorized_media_rechecks_native_head_during_streaming(self):
        raw, binding = self.media_fixture()
        replacement = r.ingest(self.a, io.BytesIO(b"replacement"), 4096)

        def authorize(store, requested):
            return allows_media(self.a, binding, store, requested)

        code, h, stream = authorized_response(self.a, binding, authorize=authorize)
        self.assertEqual((code, h["Content-Length"], next(stream)), (200, str(len(raw)), raw[:4096]))
        self.a.publish(media_head(binding), binding.root, replacement)
        self.assertEqual(self.a.head(media_head(binding)), replacement)
        with self.assertRaises(MediaDenied):
            next(stream)
        self.assertEqual(list(stream), [])
        self.assertEqual(authorized_response(self.a, binding, authorize=authorize)[0], 403)

    def test_only_intersecting_parts(self):
        data = random.Random(1).randbytes(4096 * 129)
        root = r.ingest(self.a, io.BytesIO(data), 4096)
        original = self.a.get
        seen = []

        def observe(addr, n):
            seen.append(addr)
            return original(addr, n)

        self.a.get = observe
        self.assertEqual(b"".join(r.read_range(self.a, root, 6, 10)), data[6:10])
        self.assertEqual(len(seen), 3)
        seen.clear()
        pos = 128 * 4096
        self.assertEqual(b"".join(r.read_range(self.a, root, pos-1, pos+1)), data[pos-1:pos+1])
        self.assertEqual(len(seen), 5)
        seen.clear()
        reader = r.read_range(self.a, root)
        next(reader)
        reader.close()
        self.assertEqual(len(seen), 3)

    @unittest.skipUnless(os.getenv("RURAL_LARGE_TEST"), "explicit large-object run")
    def test_beyond_four_gib(self):
        class Pattern:
            remaining = (4 << 30) + 37
            block = bytes(range(256)) * (r.DEFAULT // 256)

            def read(self, n):
                amount = min(n, self.remaining)
                self.remaining -= amount
                return self.block[:amount]

        root = r.ingest(self.a, Pattern())
        self.assertEqual((4 << 30) + 37, r.length(self.a, root))
        self.a.close()
        a = self.store("source")
        for pos in [(256 << 20), (1 << 32)]:
            out = b"".join(r.read_range(a, root, pos-13, pos+37))
            self.assertEqual(out, bytes(range(243, 256)) + bytes(range(37)))

    @unittest.skipUnless(os.getenv("RURAL_LARGE_TEST"), "explicit distinct-payload run")
    def test_distinct_bytes_across_arena_limit(self):
        full = os.getenv("RURAL_DISTINCT_4G") == "1"
        size = ((4 << 30) if full else (257 << 20)) + 23
        if full and shutil.disk_usage(self.dir.name).free < (6 << 30):
            self.fail("RURAL_DISTINCT_4G requires at least 6 GiB free in test scratch")
        digest = hashlib.sha256()
        crossing = bytearray()

        class Distinct:
            remaining = size
            rng = random.Random(44)

            def read(self, n):
                amount = min(n, self.remaining)
                self.remaining -= amount
                at = size - self.remaining - amount
                data = self.rng.randbytes(amount)
                digest.update(data)
                crossing.extend(data[max(0, size - 54 - at):])
                return data

        root = r.ingest(self.a, Distinct())
        binding = MediaBinding(MEDIA_SCOPE, root, 1)
        self.a.publish(media_head(binding), None, root)
        self.a.close()
        db = self.store("source")
        self.assertEqual(db.head(media_head(binding)), root)
        self.assertEqual(r.length(db, root), size)
        actual = hashlib.sha256()

        def allowed(store, claim):
            return allows_media(db, binding, store, claim)

        status, headers, body = authorized_response(
            db, binding, authorize=allowed, byte_range=f"bytes={size - 54}-{size - 1}",
            if_range=binding.validator(),
        )
        self.assertEqual(status, 206)
        self.assertEqual(headers["Content-Range"], f"bytes {size - 54}-{size - 1}/{size}")
        self.assertEqual(b"".join(body), bytes(crossing))
        status, headers, body = authorized_response(
            db, binding, authorize=allowed, byte_range=f"bytes={size}-",
        )
        self.assertEqual((status, headers["Content-Range"], list(body)), (416, f"bytes */{size}", []))
        status, headers, body = authorized_response(
            db, binding, authorize=allowed, byte_range="bytes=0-0", if_range='"stale"',
        )
        self.assertEqual((status, headers["Content-Length"]), (200, str(size)))
        for part in body:
            actual.update(part)
        self.assertEqual(actual.digest(), digest.digest())

    @unittest.skipUnless(os.getenv("RURAL_MEDIA_FILE"), "explicit video fixture")
    def test_encoded_file(self):
        path = Path(os.environ["RURAL_MEDIA_FILE"])
        with path.open("rb") as f:
            root = r.ingest(self.a, f, 4096)
        r.pull(self.b, root, self.a.get, byte_credit=2*path.stat().st_size, operation_credit=10000)
        binding = MediaBinding(MEDIA_SCOPE, root, 1)
        self.b.publish(media_head(binding), None, root)
        self.b.close()
        b = self.store("target")
        self.assertEqual(root, b.head(media_head(binding)))
        size = path.stat().st_size

        def authorize(store, requested):
            return allows_media(b, binding, store, requested)

        with path.open("rb") as f:
            expected = hashlib.file_digest(f, "sha256").digest()
            for pos in [4095, size // 2, 0, size - 16]:
                f.seek(pos)
                exact = f.read(16384)
                self.assertEqual(b"".join(r.read_range(b, root, pos, pos+16384)), exact)
                code, headers, stream = authorized_response(
                    b, binding, authorize=authorize, media_type="video/mp4",
                    byte_range=f"bytes={pos}-{pos+16383}",
                )
                content_range = f"bytes {pos}-{pos+len(exact)-1}/{size}"
                self.assertEqual((code, headers["Content-Range"], headers["Content-Type"], b"".join(stream)),
                                 (206, content_range, "video/mp4", exact))
        h = hashlib.sha256()
        for block in r.read_range(b, root):
            h.update(block)
        self.assertEqual(expected, h.digest())


if __name__ == "__main__":
    unittest.main()
