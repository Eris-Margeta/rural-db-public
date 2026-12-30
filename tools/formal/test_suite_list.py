#!/usr/bin/env python3
"""Every formal/*.tla that has a .cfg, and every .cfg, must be a case in suite.py.

A model that is not listed in suite.py is never run, so a later change could
break it unseen. This test fails on any such gap and on any case whose files
are missing.
"""

from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE))
import suite  # noqa: E402  (stdlib-only module; CASES is the list under test)


def main():
    formal = ROOT / "formal"
    cases = {module + suffix for module, suffix, _ in suite.CASES}
    cfgs = {p.stem for p in formal.glob("*.cfg")}
    tlas = {p.stem for p in formal.glob("*.tla")}
    problems = []

    # Each case must have its module and its config on disk.
    for name in sorted(cases):
        owners = [m for m in tlas if name == m or name.startswith(m + "_")]
        if not owners:
            problems.append(f"case {name}: no formal/<module>.tla")
        if name not in cfgs:
            problems.append(f"case {name}: no formal/{name}.cfg")

    # Each .cfg must be a case.
    for name in sorted(cfgs - cases):
        problems.append(f"formal/{name}.cfg is not a case in suite.py")

    # Each .tla that has a .cfg must have at least one case.
    for module in sorted(tlas):
        has_cfg = any(c == module or c.startswith(module + "_") for c in cfgs)
        covered = any(c == module or c.startswith(module + "_") for c in cases)
        if has_cfg and not covered:
            problems.append(f"formal/{module}.tla has configs but no case in suite.py")

    for line in problems:
        print("FAIL", line)
    print(
        f"{len(cases)} cases, {len(cfgs)} configs, {len(tlas)} modules; "
        + ("ok" if not problems else f"{len(problems)} problem(s)")
    )
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
