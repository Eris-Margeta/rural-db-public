"""Check the real Justfile with recording stand-ins. Real model and native runs are separate."""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
STAGES = ("tla", "lean", "controls", "bend2", "process", "abi16", "abi17", "open-report", "predictions")

# Require the dedicated Zig targets for the ABI and prediction consumers.
DRIVER = """\
import os
import sys

args = set(sys.argv[1:])
if "scripts/test_transactions.zsh" in args:
    stage = "process"
elif "test-trinity-abi16" in args:
    stage = "abi16"
elif "test-trinity-abi17" in args:
    stage = "abi17"
elif "test-trinity-rs08" in args:
    stage = "open-report"
elif "test-trinity-native" in args:
    stage = "predictions"
else:
    sys.exit("Unexpected native test invocation")
with open("trace", "a") as out:
    print(stage, file=out)
sys.exit(int(os.environ["FAIL_STAGE"] == stage))
"""


class TrinityGate(unittest.TestCase):
    def test_readme_explains_the_command(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        section = readme.partition("## Holy Trinity testing\n")[2].split("\n## ", 1)[0]
        for term in ("TLA+", "Lean 4", "Bend 2", "just trinity"):
            self.assertIn(term, section)

    def test_every_failure_stops_the_recipe(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shutil.copyfile(ROOT / "Justfile", root / "Justfile")
            for stage in ("tla", "lean", "bend2"):
                script = root / "spec" / stage / "run.sh"
                script.parent.mkdir(parents=True)
                script.write_text(f'echo {stage} >> trace\ntest "$FAIL_STAGE" != {stage}\n')
            (root / "spec/lean/test_controls.py").write_text(
                'import os, sys\nwith open("trace", "a") as out: print("controls", file=out)\n'
                'sys.exit(int(os.environ["FAIL_STAGE"] == "controls"))\n'
            )
            (root / "scripts").mkdir()
            (root / "scripts/build_guard.py").write_text(DRIVER)
            trace = root / "trace"
            for fail in (*STAGES, ""):
                with self.subTest(fail=fail):
                    trace.write_text("")
                    result = subprocess.run(
                        ["just", "trinity"], cwd=root, env=dict(os.environ, FAIL_STAGE=fail),
                        text=True, capture_output=True,
                    )
                    expected = STAGES[: STAGES.index(fail) + 1] if fail else STAGES
                    self.assertEqual(trace.read_text().splitlines(), list(expected), result.stderr)
                    self.assertEqual(result.returncode == 0, not fail, result.stderr)

    def test_strict_runs_every_command_once(self):
        def plan(recipe):
            result = subprocess.run(
                ["just", "--dry-run", recipe], cwd=ROOT, text=True, capture_output=True, check=True
            )
            return (result.stdout + result.stderr).splitlines()

        strict = plan("check-strict")
        commands = plan("trinity")
        self.assertTrue(commands)
        for command in commands:
            self.assertEqual(strict.count(command), 1, command)


if __name__ == "__main__":
    unittest.main()
