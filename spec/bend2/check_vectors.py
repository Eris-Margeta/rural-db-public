"""Check every Bend 2 model and match its predictions to the native fixtures."""

import difflib
import json
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
# Model, native consumer, unique section in that source and diagnostic label.
VECTORS = (
    ("abi16/Vectors.bend", "src/u1203_trinity_abi16_test.zig", "VECTORS", "abi16"),
    ("stream/Vectors.bend", "src/u1203_trinity_abi17_test.zig", "VECTORS", "stream"),
    ("grants/Vectors.bend", "src/storage/grant_journal_test.zig", "VECTORS", "grant"),
    ("transactions/Vectors.bend", "src/storage/transaction_predictions_test.zig", "VECTORS", "transaction"),
    ("writer/Vectors.bend", "src/storage/writer_fence_test.zig", "VECTORS", "writer"),
    ("handover/Vectors.bend", "src/storage/register_handover_test.zig", "VECTORS", "handover"),
    ("upgrade/Vectors.bend", "src/upgrade_readiness_test.zig", "VECTORS", "upgrade"),
    ("majority/Vectors.bend", "src/register_consensus_test.zig", "VECTORS", "majority"),
    ("reply_window/Vectors.bend", "src/storage/large_upload_test.zig", "VECTORS", "reply_window"),
    ("pipe/Vectors.bend", "src/pipe_counters_test.zig", "VECTORS", "pipe"),
    ("pipe/Meter.bend", "src/pipe_meter_test.zig", "VECTORS", "pipe meter"),
    ("keeper/Reuse.bend", "src/transaction_certified_test.zig", "REUSE VECTORS", "verified object reuse"),
    ("keeper/Vectors.bend", "src/transaction_reopen_budget_test.zig", "VECTORS", "checkpoint keeper"),
    ("handoff/Vectors.bend", "src/storage/transaction_checkpoint_index.zig", "VECTORS", "checkpoint handoff"),
    ("jointprefix/Vectors.bend", "src/register_majority_replay_test.zig", "VECTORS", "joint prefix"),
    ("voterlog/Vectors.bend", "src/register_consensus_test.zig", "VOTER VECTORS", "durable voter"),
    ("voterlog/Prepared.bend", "src/register_consensus_test.zig", "PREPARED VECTORS", "prepared decision"),
    ("voterlog/Flight.bend", "src/register_consensus_test.zig", "VOTER FLIGHT VECTORS", "voter session"),
    ("voterlog/Repair.bend", "src/transaction_process_test.zig", "VOTER REPAIR VECTORS", "voter repair"),
    ("remotecustody/Vectors.bend", "src/storage/restore_object.zig", "REMOTE CUSTODY VECTORS", "remote custody"),
    ("projection/Vectors.bend", "src/register_majority_replay_test.zig", "PROJECTION VECTORS", "projection reply floor"),
    ("projection/Keeper.bend", "src/register_consensus_test.zig", "KEEPER CUT VECTORS", "projection keeper cuts"),
    ("projection/Retirement.bend", "src/transaction_process_test.zig", "KEEPER RETIREMENT VECTORS", "keeper retirement"),
    ("rotation/Vectors.bend", "src/transaction_process_test.zig", "VECTORS", "rotation"),
    ("collection/Vectors.bend", "src/transaction_process_test.zig", "COLLECTION VECTORS", "collection"),
    ("capacity/Vectors.bend", "src/storage/transaction_space_test.zig", "CAPACITY VECTORS", "capacity"),
)
# This table is replayed against installed tools instead of being compiled into Zig.
REPLAY = "powerloss/Vectors.bend"
LAWS = {
    "powerloss/PowerLoss.bend", "abi16/Abi16.bend", "capacity/Stream.bend",
    "collection/Stream.bend", "grants/Stream.bend", "handover/Stream.bend",
    "majority/Stream.bend", "ranges/Stream.bend", "reply_window/Stream.bend",
    "rotation/Stream.bend", "stream/Stream.bend", "transactions/Stream.bend",
    "upgrade/Stream.bend", "writer/Stream.bend",
}


def law_files(directory):
    actual = {p.relative_to(directory).as_posix() for p in directory.rglob("*.bend")
              if p.is_file() and not p.is_symlink()}
    tables = {row[0] for row in VECTORS}
    sections = {(source, marker) for _, source, marker, _ in VECTORS}
    if len(tables) != len(VECTORS) or len(sections) != len(VECTORS):
        raise ValueError("duplicate prediction table or native section")
    required = tables | {REPLAY} | LAWS
    if not LAWS or actual != required:
        raise ValueError(f"unclassified or missing models: {sorted(actual ^ required)}")
    return sorted(LAWS)


def zig_rows(text, marker):
    lines = text.splitlines()

    def boundary(word):
        pattern = rf"\s*// {word} {re.escape(marker)}(?: \(.*\))?\s*"
        hits = [i for i, line in enumerate(lines) if re.fullmatch(pattern, line)]
        if len(hits) != 1:
            raise ValueError(f"expected a unique {word} {marker}")
        return hits[0]

    rows = []
    for line in lines[boundary("BEGIN") + 1:boundary("END")]:
        line = line.lstrip()
        if marker == "CAPACITY VECTORS":
            if not line.startswith('"') or not line.endswith('",'):
                raise ValueError(f"invalid quoted row in {marker}")
            rows.append(json.loads(line[:-1]))
        elif line.startswith("\\\\"):
            rows.append(line[2:])
        elif not (line == ";" or re.fullmatch(r"const \w+ =", line)):
            raise ValueError(f"unexpected native row in {marker}")
    if not rows or not all(rows):
        raise ValueError(f"empty native prediction in {marker}")
    return "\n".join(rows)


def run(bend, model):
    result = subprocess.run([bend, str(HERE / model)], text=True, capture_output=True)
    if result.returncode:
        raise ValueError(f"{model} exited {result.returncode}: {result.stderr[-500:]}")
    if "SOME PROOFS FAIL" in (result.stdout + result.stderr).splitlines():
        raise ValueError(f"{model} rejected a proof")
    return result.stdout


def verify(bend):
    for model in law_files(HERE):
        if "ALL PROOFS CHECK" not in run(bend, model).splitlines():
            raise ValueError(f"{model} missing proof confirmation")
        print(f"ok   {model} laws", flush=True)
    for model, source, marker, label in VECTORS:
        result = json.loads(run(bend, model))
        if not isinstance(result, str) or not result.strip():
            raise ValueError(f"{model} must output a nonempty string")
        expected = result.rstrip("\n")
        actual = zig_rows((ROOT / source).read_text(encoding="utf-8"), marker)
        if expected != actual:
            difference = difflib.unified_diff(
                expected.splitlines(), actual.splitlines(), model, source, lineterm=""
            )
            raise ValueError(f"{label} vectors drift\n" + "\n".join(difference)[:1600])
        print(f"ok   {label} vectors match {source}", flush=True)


if __name__ == "__main__":
    try:
        verify(sys.argv[1])
    except (OSError, ValueError) as error:
        sys.exit(f"FAIL Bend 2: {error}")
