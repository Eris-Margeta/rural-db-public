"""Negative controls for the link between executable models and native fixtures."""

from collections import Counter
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_vectors as gate


class VectorTests(unittest.TestCase):
    def test_each_inline_table_has_a_test_selected_by_the_native_filter(self):
        # These three roots run in full. All remaining tables are replayed
        # through inline-all with -Dtest-filter=Bend2. A table match alone
        # cannot establish that the consumer ran.
        full_roots = {
            "src/u1203_trinity_abi16_test.zig",
            "src/u1203_trinity_abi17_test.zig",
            "src/transaction_process_test.zig",
        }
        counts = Counter(name for _, name, _, _ in gate.VECTORS if name not in full_roots)
        self.assertTrue(counts)
        for name, count in counts.items():
            with self.subTest(source=name):
                source = (gate.ROOT / name).read_text(encoding="utf-8")
                selected = [s for s in source.splitlines()
                            if s.startswith('test "') and 'Bend2' in s.split('"')[1]]
                self.assertGreaterEqual(len(selected), count, f"missing Bend2 test in {name}")

    def test_inventory_and_native_sections(self):
        self.assertTrue(gate.law_files(gate.HERE))
        for _, name, section, _ in gate.VECTORS:
            with self.subTest(source=name, marker=section):
                text = (gate.ROOT / name).read_text(encoding="utf-8")
                self.assertTrue(gate.zig_rows(text, section))

    def test_missing_and_unclassified_models(self):
        with tempfile.TemporaryDirectory() as base:
            root = Path(base)
            for path in gate.HERE.rglob("*.bend"):
                other = root / path.relative_to(gate.HERE)
                other.parent.mkdir(parents=True, exist_ok=True)
                other.touch()
            gate.law_files(root)
            extra = root / "missing-case.bend"
            extra.touch()
            with self.assertRaisesRegex(ValueError, "missing-case"):
                gate.law_files(root)
            extra.unlink()
            (root / "abi16/Abi16.bend").unlink()
            with self.assertRaisesRegex(ValueError, "Abi16.bend"):
                gate.law_files(root)

    def test_exact_section_boundaries(self):
        block = "// BEGIN VECTORS\n  \\\\one\n  \\\\two\n// END VECTORS\n"
        self.assertEqual(gate.zig_rows(block, "VECTORS"), "one\ntwo")
        for text in (block * 2, block.replace("END", "OTHER"), block.replace("one", ""),
                     block.replace("  \\\\one", "garbage"), "// END VECTORS\n// BEGIN VECTORS\n"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                gate.zig_rows(text, "VECTORS")

    def test_escaped_capacity_bytes(self):
        block = '// BEGIN CAPACITY VECTORS\n    "row\\tvalue",\n// END CAPACITY VECTORS'
        self.assertEqual(gate.zig_rows(block, "CAPACITY VECTORS"), "row\tvalue")
        with self.assertRaises(ValueError):
            gate.zig_rows(block.replace('",', '"'), "CAPACITY VECTORS")

    def test_success_text_cannot_mask_failed_process_or_failed_proof(self):
        for status, err in [(7, ""), (0, "SOME PROOFS FAIL\n")]:
            result = subprocess.CompletedProcess([], status, "ALL PROOFS CHECK\n", err)
            with patch.object(subprocess, "run", return_value=result), self.assertRaises(ValueError):
                gate.run("bend", "model.bend")

    def test_wrong_prediction_cannot_pass(self):
        with patch.object(gate, "law_files", return_value=[]), \
                patch.object(gate, "run", return_value=json.dumps("wrong")):
            with self.assertRaisesRegex(ValueError, "vectors drift"):
                gate.verify("bend")


if __name__ == "__main__":
    unittest.main()
