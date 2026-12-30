"""One local Rural commit point. Simulated children only."""
from dataclasses import replace
import io
import multiprocessing
import os
from pathlib import Path
import tempfile
import unittest

from grant_log import Envelope, Journal, Refused
import rural_stream as r

POLICY = Envelope(bytes(range(16)), 384, 120000, 500, 300, 40)


def store(folder):
    return r.Store(os.environ["RURAL_LIBRARY"], folder, b"supervisor")


def crash(folder, after):
    with store(folder) as db:
        j = Journal(db, POLICY)
        publish = db.publish

        def interrupted(*args):
            if after:
                publish(*args)
            os._exit(79)

        db.publish = interrupted
        j.record(1, 0, 0)


class Local(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.folder = Path(d.name)

    def test_process_exit_on_both_sides_of_commit(self):
        for after in (False, True):
            proc = multiprocessing.get_context("spawn").Process(
                target=crash, args=(self.folder, after))
            proc.start()
            proc.join(20)
            if proc.is_alive():
                proc.kill()
                proc.join()
            self.assertEqual(proc.exitcode, 79)
            with store(self.folder) as db:
                j = Journal(db, POLICY)
                self.assertEqual(j.debit, 500 if after else 0)
                self.assertEqual(j.reserved, 3 if after else 0)
                receipt = j.resolve(1, 0, 0)
                if after:
                    self.assertIsNotNone(receipt)
                    self.assertEqual(j.record(1, 0, 0), (receipt, False))
                    self.assertEqual(j.debit, 500)
                    with self.assertRaises(Refused):
                        j.record(1, 0, 1)
                else:
                    self.assertIsNone(receipt)
                    with self.assertRaises(Refused):
                        j.record(1, 1, 1)

    def test_stale_writer_and_unknown_result(self):
        with store(self.folder) as db:
            j = Journal(db, POLICY)
            stale = Journal(db, POLICY)
            j.record(1, 0, 0)
            with self.assertRaises(Refused):
                stale.record(2, 0, 0)
            with self.assertRaises(Refused):
                Journal(db, replace(POLICY, budget=200000))
            publish = db.publish

            def drop_reply(*args):
                publish(*args)
                raise OSError("reply lost")

            db.publish = drop_reply
            with self.assertRaises(OSError):
                j.record(1, 1, 1)
            with self.assertRaises(Refused):
                j.record(1, 2, 20)
        with store(self.folder) as db:
            j = Journal(db, POLICY)
            self.assertEqual(j.record(1, 1, 1)[1], False)
            j.record(1, 2, 20)
            self.assertEqual((j.debit, j.owed), (500, 0))

    def test_deadline_and_debit(self):
        with store(self.folder) as db:
            j = Journal(db, POLICY)
            j.record(1, 0, 260)
            with self.assertRaises(Refused):
                j.record(2, 0, 261)
            with self.assertRaises(Refused):
                j.record(1, 1, 300)
            j.record(1, 1, 261)
            j.record(1, 2, 301)
            k = Journal(db, replace(POLICY, epoch=b"X"*16, budget=501))
            k.record(1, 0, 0)
            with self.assertRaises(Refused):
                k.record(2, 0, 0)

    def test_reject_invalid_head(self):
        with store(self.folder) as db:
            j = Journal(db, POLICY)
            bad = r.ingest(db, io.BytesIO(b"wrong type"))
            db.publish(j.key, None, bad)
            with self.assertRaises(Refused):
                Journal(db, POLICY)

    def test_offline_capacity(self):
        with store(self.folder) as db:
            j = Journal(db, POLICY)
            for t in range(148):
                if t >= 20:
                    j.record(t - 19, 2, t)
                if 1 <= t <= 128:
                    j.record(t, 1, t)
                if t < 128:
                    j.record(t + 1, 0, t)
                elif t == 128:
                    self.assertEqual((j.reserved, len(j.receipts), j.owed), (384, 365, 19))
                    with self.assertRaisesRegex(Refused, "journal full"):
                        j.record(129, 0, t)
            final = j.head
        with store(self.folder) as db:
            k = Journal(db, POLICY)
            self.assertEqual(k.head, final)
            self.assertEqual((k.started, k.debit, k.reserved, k.owed), (128, 64000, 384, 0))
            self.assertIsNone(k.resolve(129, 0, 128))
            self.assertEqual(k.record(128, 2, 147), (final, False))


if __name__ == "__main__":
    unittest.main()
