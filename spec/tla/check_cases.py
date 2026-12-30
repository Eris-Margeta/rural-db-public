# What: validate the complete list of model checker cases.
# Implements: one expectation and one log name for every TLC configuration.
# Depends on: Python 3 and expected.tsv in the model directory.
# Used by: the Holy Trinity testing gate before the first Java process.
# Know: a missing control, duplicate or unregistered model is an error.
#
# SPDX-License-Identifier: Apache-2.0
from pathlib import Path
import re
import sys


def check(root):
    ledger = (root / "expected.tsv").read_text(encoding="utf-8")
    if not ledger.endswith("\n"):
        raise ValueError("expected.tsv needs a complete final line")
    names = set()
    modules = set()
    configs = set()
    outcomes = set()
    for number, line in enumerate(ledger.split("\n"), 1):
        if not line or line.startswith("#"):
            continue
        fields = line.split("\t")
        if len(fields) != 3 or not re.fullmatch(r"green|cex:[A-Za-z0-9_]+", fields[2]):
            raise ValueError(f"expected.tsv:{number} invalid row")
        module, config, outcome = fields
        if not module.endswith(".tla") or not config.endswith(".cfg"):
            raise ValueError(f"expected.tsv:{number} invalid extensions")
        stem = Path(config).stem
        if stem in names:
            raise ValueError(f"expected.tsv:{number} duplicate configuration or log name {stem}")
        names.add(stem)
        configs.add(config)
        modules.add(module)
        outcomes.add(outcome.split(":")[0])
    if outcomes != {"green", "cex"}:
        raise ValueError("expected.tsv needs both passing models and counterexamples")
    for suffix, registered in [("tla", modules), ("cfg", configs)]:
        actual = {p.relative_to(root).as_posix() for p in root.rglob("*." + suffix)
                  if p.is_file() and not p.is_symlink()}
        if registered != actual:
            raise ValueError(f"expected.tsv differs from {suffix} files: {sorted(registered ^ actual)}")
    return len(modules), len(configs)


if __name__ == "__main__":
    try:
        count, cases = check(Path(__file__).resolve().parent)
    except (OSError, ValueError) as error:
        sys.exit(f"TLA+ case inventory failed: {error}")
    print(f"TLA+ inventory: {count} models, {cases} cases")
