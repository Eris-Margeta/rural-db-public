"""Exercise two distinct processes. Reopen after interruption and reuse existing parts."""
import io
import multiprocessing
import os
from pathlib import Path
import random
import socket
import tempfile
import unittest

import rural_stream as r
import transfer


def source(path, channel, root, budget):
    with channel, channel.makefile("rb") as reader, channel.makefile("wb") as writer:
        with r.Store(os.environ["RURAL_LIBRARY"], path, b"origin") as origin:
            try:
                transfer.send(origin, root, reader, writer, visits=budget, credit=3000000)
            except OverflowError:
                if budget != 3:
                    raise


class Transfer(unittest.TestCase):
    def test_interrupted_process(self):
        lib = os.environ["RURAL_LIBRARY"]
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            raw = random.Random(12).randbytes(129 * 4096 + 43)
            with r.Store(lib, base / "origin", b"origin") as db:
                root = r.ingest(db, io.BytesIO(raw), 4096)

            def copy(budget):
                a, b = socket.socketpair()
                worker = multiprocessing.get_context("spawn").Process(
                    target=source, args=(base / "origin", a, root, budget))
                worker.start()
                a.close()
                try:
                    with b, b.makefile("rb") as reader, b.makefile("wb") as writer:
                        with r.Store(lib, base / "peer", b"peer") as db:
                            return transfer.receive(db, root, reader, writer,
                                                    visits=200, credit=3000000)
                finally:
                    worker.join()
                    self.assertEqual(worker.exitcode, 0)

            with self.assertRaises(EOFError):
                copy(3)
            with r.Store(lib, base / "peer", b"peer") as db:
                with self.assertRaises(r.RuralError):
                    db.publish(b"version", None, root)
                self.assertIsNone(db.head(b"version"))
            sent, hits = copy(200)
            self.assertEqual(hits, 3)
            self.assertLess(sent, len(raw))
            self.assertEqual(copy(200), (0, 133))
            with r.Store(lib, base / "peer", b"peer") as db:
                db.publish(b"version", None, root)
                self.assertEqual(raw, b"".join(r.read_range(db, db.head(b"version"))))

    def test_refuse_wrong_root_and_overcredit(self):
        addr = bytes(34)
        for data, error in [
            (transfer.HELLO + bytes([1])*34, r.InvalidObject),
            (transfer.HELLO + addr + transfer.ENTRY.pack(addr, 4294967295), r.InvalidObject),
            (transfer.HELLO + addr + transfer.ENTRY.pack(addr, 2), OverflowError),
        ]:
            with tempfile.TemporaryDirectory() as d, r.Store(os.environ["RURAL_LIBRARY"], Path(d), b"b") as db:
                with self.assertRaises(error):
                    transfer.receive(db, addr, io.BytesIO(data), io.BytesIO(), visits=1, credit=1)


if __name__ == "__main__":
    unittest.main()
