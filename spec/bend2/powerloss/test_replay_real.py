import json
import subprocess
import unittest
from itertools import product

import replay_real


def result(stdout, status=0):
    return subprocess.CompletedProcess([], status, stdout, "")


class PredictionTests(unittest.TestCase):
    def setUp(self):
        slots = ("absent", "torn", "valid1", "valid2", "garbage")
        self.rows = [f"V {a} {b} sel2 clean" for a, b in product(slots, repeat=2)]

    def prediction(self, status=0):
        return result(json.dumps("\n".join(self.rows) + "\n"), status)

    def test_complete_table(self):
        self.assertEqual(len(replay_real.prediction_rows(self.prediction())), 25)

    def test_duplicate_row_hides_missing_pair(self):
        self.rows[-1] = self.rows[0]
        with self.assertRaisesRegex(ValueError, "duplicate slot pair"):
            replay_real.prediction_rows(self.prediction())

    def test_failed_bend_with_complete_table(self):
        with self.assertRaisesRegex(ValueError, "Bend exited 1"):
            replay_real.prediction_rows(self.prediction(1))

    def test_unknown_prediction_atoms(self):
        for line in (
            "V bogus absent sel2 clean",
            "V absent absent sel9 clean",
            "V absent absent sel1 bogus",
        ):
            with self.subTest(line=line), self.assertRaises(ValueError):
                self.rows[0] = line
                replay_real.prediction_rows(self.prediction())


class CheckerTests(unittest.TestCase):
    def test_supported_fsck_replies(self):
        for verdict, status in (("clean", 0), ("unacknowledged", 6), ("corrupt", 6)):
            with self.subTest(verdict=verdict):
                reply = result(json.dumps({"verdict": verdict}), status)
                self.assertEqual(replay_real.fsck_verdict(reply), verdict)

    def test_invalid_fsck_replies(self):
        for stdout, status in (
            ("", 0),
            ("not JSON", 0),
            ("[]", 0),
            ("{}", 0),
            ('{"verdict":"io_error"}', 6),
            ('{"verdict":"clean"}', 6),
            ('{"verdict":"corrupt"}', 0),
            ('{"verdict":"corrupt"}', 42),
            ('{"verdict":"clean"}', -9),
        ):
            with self.subTest(stdout=stdout, status=status):
                self.assertIsNone(replay_real.fsck_verdict(result(stdout, status)))

    def test_supported_open_replies(self):
        self.assertEqual(replay_real.open_rc(result("open_v1 rc=0\n")), "0")
        self.assertEqual(replay_real.open_rc(result("open_v1 rc=10\n", 1)), "10")

    def test_invalid_open_replies(self):
        for stdout, status in (
            ("", 1),
            ("unexpected reply", 1),
            ("rc=0\n", 0),
            ("open_v1 rc=10\nextra\n", 1),
            ("open_v1 rc=11\n", 1),
            ("open_v1 rc=10\n", 0),
            ("open_v1 rc=0\n", 1),
            ("open_v1 rc=10\n", -9),
        ):
            with self.subTest(stdout=stdout, status=status):
                self.assertIsNone(replay_real.open_rc(result(stdout, status)))
