# What: prove that the Lean runner rejects unfinished or unsupported proofs.
# Implements: negative controls for the compiled declaration audit.
# Depends on: the same Lean toolchain as run.sh.
# Used by: strict contributor checks.
# Know: intentionally invalid models exist only in disposable directories.
#
# SPDX-License-Identifier: Apache-2.0
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


class LeanControls(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for name in ("run.sh", "lean-toolchain"):
            shutil.copyfile(Path(__file__).with_name(name), self.root / name)

    def verify(self, source, expected):
        if source is not None:
            (self.root / "Control.lean").write_text(source, encoding="utf-8")
        result = subprocess.run(
            ["zsh", str(self.root / "run.sh")],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn(expected, result.stdout)

    def test_sorry(self):
        self.verify("theorem incomplete : False := by sorry\n", "sorry")

    def test_hidden_axiom(self):
        self.verify(
            "axiom «hidden axiom» : False\n"
            "opaque disguised : False := «hidden axiom»\n"
            "theorem good : True := by trivial\n",
            "disallowed axiom",
        )

    def test_no_proof_files(self):
        self.verify(None, "no proof files found")

    def test_empty_file(self):
        self.verify("def value := 5\n", "no source theorems")


if __name__ == "__main__":
    unittest.main()
