# What: controls for the TLA+ case inventory.
# Implements: missing, truncated and duplicated cases must fail before model checking.
# Depends on: Python 3 standard library.
# Used by: contributor and CI checks.
# Know: fixtures are synthetic and use no external tools.
#
# SPDX-License-Identifier: Apache-2.0
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_cases import check


class InventoryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for name in ("Model.tla", "Code.cfg", "Broken.cfg"):
            (self.root / name).touch()
        self.ledger = self.root / "expected.tsv"
        self.good = "Model.tla\tCode.cfg\tgreen\nModel.tla\tBroken.cfg\tcex:Bound\n"
        self.ledger.write_text(self.good)

    def test_complete(self):
        self.assertEqual(check(self.root), (1, 2))

    def test_malformed_or_duplicated_rows(self):
        for text in ("", self.good[:-1], self.good + self.good,
                     self.good.replace("cex:Bound", "cex:"),
                     self.good.replace("Code.cfg", "Missing.cfg"),
                     self.good.replace("cex:Bound", "green"),
                     self.good.replace("green", "cex:Bound")):
            with self.subTest(text=text), self.assertRaises(ValueError):
                self.ledger.write_text(text)
                check(self.root)

    def test_unregistered_source_or_configuration(self):
        for name in ("Extra.tla", "Extra.cfg"):
            extra = self.root / name
            extra.touch()
            with self.subTest(name=name), self.assertRaises(ValueError):
                check(self.root)
            extra.unlink()


if __name__ == "__main__":
    unittest.main()
