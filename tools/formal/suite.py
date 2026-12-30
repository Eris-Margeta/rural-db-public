#!/usr/bin/env python3
"""Check finite models and require the intended counterexample for each mutant."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
CASES = [
    ("RuralKernel", "", None),
    ("RuralKernel", "_Live", None),
    ("RuralKernel", "_BrokenAck", "AckDurable"),
    ("RuralKernel", "_BrokenHash", "ExactReceiptIdentity"),
    ("RuralWorlds", "", None),
    ("RuralWorlds", "_Broken", "BranchIsolation"),
    ("RuralAuthority", "", None),
    ("RuralAuthority", "_Broken", "CurrentPermissionAtDelivery"),
    ("RuralAuthority", "_BrokenCommit", "CurrentPermissionAtCommit"),
    ("RuralEconomy", "", None),
    ("RuralEconomy", "_Broken", "UnknownCovered"),
    ("RuralIntake", "", None),
    ("RuralIntake", "_Broken", "DeletedNeverResurrected"),
    ("RuralIntake", "_BrokenCorrection", "ReplacementCorrect"),
    ("RuralDocuments", "", None),
    ("RuralDocuments", "_Broken", "ReferentialIntegrity"),
    ("RuralCellIdentity", "", None),
    ("RuralCellIdentity", "_BrokenCopy", "CopyDoesNotGrant"),
    ("RuralCellIdentity", "_BrokenRestore", "RestoredEffectsQuarantined"),
    ("RuralCellTransfer", "", None),
    ("RuralCellTransfer", "_BrokenFence", "DeletedNeverResurrected"),
    ("RuralCellTransfer", "_BrokenCoverage", "CompleteRequiresCoverage"),
    ("RuralCellReplication", "", None),
    ("RuralCellReplication", "_BrokenAck", "StrongAckHasQuorum"),
    ("RuralCellReplication", "_BrokenEpoch", "AgreementAcrossBallots"),
    ("RuralSlots", "", None),
    ("RuralSlots", "_BrokenCurrent", "AckedIsRecoverable"),
    ("RuralSlots", "_BrokenAck", "AckedIsRecoverable"),
    ("RuralMajority", "", None),
    ("RuralMajority", "_BrokenQuorum", "NoVolunteerAuthority"),
    ("RuralVectorManifest", "", None),
    ("RuralVectorManifest", "_BrokenLostAck", "AckedNeverLost"),
    ("RuralVectorManifest", "_BrokenTwoCurrent", "OneCurrentManifest"),
    ("RuralVectorManifest", "_BrokenDerivedTruth", "DerivedNeverTruth"),
    ("RuralDurableMark", "", None),
    ("RuralDurableMark", "_AckBeforeMark", "NoAckAboveMark"),
    ("RuralDurableMark", "_FailedSyncAcks", "NoAckAboveMark"),
    ("RuralDurableMark", "_MarkBeforeSync", "MarkIsDurable"),
    ("RuralDurableMark", "_RecoverBelowMark", "AckedStays"),
    ("RuralDurableMark", "_SwapBeforeRows", "HeadCovered"),
    ("RuralDurableMark", "_WakeWrongWriter", "NoAckAboveMark"),
    ("RuralSignedHeads", "", None),
    ("RuralSignedHeads", "_ForgedReceiptAccepted", "AcceptedOnlyFromNode"),
    ("RuralSignedHeads", "_HeadAboveDurableMark", "HeadNeverAboveMark"),
    ("RuralSignedHeads", "_OldTableReplayed", "TableNeverGoesBack"),
    ("RuralSignedHeads", "_OneMachineCountsTwice", "MachineCountedOnce"),
    ("RuralSignedHeads", "_UnenrolledKeyAccepted", "OnlyEnrolledKeys"),
    ("RuralReplV0", "", None),
    ("RuralStoreServer", "", None),
    ("RuralStoreServer", "_Fair", None),
    ("RuralStoreServer", "_Live", None),
    ("RuralStoreServer", "_AnswerBeforeMark", "NoAnswerBeforeMark"),
    ("RuralStoreServer", "_OldLineKept", "NoAnswerBeforeMark"),
    ("RuralStoreServer", "_RetryAppliedTwice", "AppliedOnce"),
    ("RuralStoreServer", "_GreedyClientStarves", "NoClientStarves"),
    ("RuralStoreServer", "_TurnOfConnection", "NoClientStarves"),
    ("RuralStoreServer", "_TwoOwners", "OneOwner"),
    ("RuralWriterHistory", "", None),
    ("RuralWriterHistory", "_Deep", None),
    ("RuralWriterHistory", "_Twice", None),
    ("RuralWriterHistory", "_BrokenFork", "ForkSeenAtContact"),
    ("RuralWriterHistory", "_BrokenHeads", "OneReceiptPerNumber"),
    ("RuralWriterHistory", "_BrokenReconcile", "OneHistory"),
    ("RuralWriterHistory", "_BrokenSuspect", "OneHistory"),
    ("RuralWriterHistory", "_CanReconcile", "ReconciledNeverWrites"),
    ("RuralWriterHistory", "_CanRename", "RenamedNeverWrites"),
    ("RuralWriterHistory", "_LimitRawCopy", "RawCopyNeverForks"),
]

# Per-configuration TLC stage timeouts in seconds (default 120).
# Allow more time for larger searches without reducing their bounds.
TIMEOUTS = {
    "RuralVectorManifest": 600,
    "RuralStoreServer": 600,
    "RuralStoreServer_Fair": 600,
    "RuralWriterHistory_Deep": 3000,
    "RuralWriterHistory_Twice": 3000,
}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--evidence",
        type=Path,
        required=True,
        help="New directory; earlier evidence is never overwritten",
    )
    args = parser.parse_args()
    out = args.evidence.resolve()
    if out.exists():
        parser.error("choose a new evidence directory")
    out.mkdir(parents=True)
    suite = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "scope": "Finite abstract models; no Zig refinement proof",
        "toolchain": json.loads((ROOT / "tools/formal/toolchain.json").read_text()),
        "runner_sha256": sha(ROOT / "tools/formal/check.py"),
        "suite_sha256": sha(Path(__file__)),
        "cases": [],
        "passed": False,
    }
    for module, suffix, expected in CASES:
        name = module + suffix
        command = [
            sys.executable,
            str(ROOT / "tools/formal/check.py"),
            str(ROOT / "formal" / (module + ".tla")),
            "--config",
            str(ROOT / "formal" / (name + ".cfg")),
            "--evidence",
            str(out / name),
            "--timeout",
            str(TIMEOUTS.get(name, 120)),
        ]
        result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
        (out / (name + ".runner.txt")).write_text(result.stdout + result.stderr)
        metadata_path = out / name / "result.json"
        metadata = json.loads(metadata_path.read_text()) if metadata_path.exists() else {}
        stages = metadata.get("stages", [])
        log_path = out / name / "tlc.log"
        log = log_path.read_text() if log_path.exists() else ""
        inputs_stable = metadata.get("module_sha256") == sha(
            ROOT / "formal" / (module + ".tla")
        ) and metadata.get("config_sha256") == sha(ROOT / "formal" / (name + ".cfg"))
        if expected:
            passed = (
                result.returncode == 1
                and len(stages) == 2
                and stages[0]["passed"]
                and stages[1]["returncode"] == 12
                and f"Invariant {expected} is violated." in log
                and inputs_stable
            )
        else:
            passed = result.returncode == 0 and metadata.get("passed") is True and inputs_stable
        counts = re.search(r"([\d,]+) states generated, ([\d,]+) distinct states found", log)
        entry = {
            "case": name,
            "module": "formal/" + module + ".tla",
            "config": "formal/" + name + ".cfg",
            "passed": bool(passed),
            "expected": "counterexample:" + expected if expected else "no violation",
            "runner_exit": result.returncode,
            "module_sha256": metadata.get("module_sha256"),
            "config_sha256": metadata.get("config_sha256"),
            "generated": int(counts[1].replace(",", "")) if counts else None,
            "distinct": int(counts[2].replace(",", "")) if counts else None,
            "log": name + "/tlc.log",
        }
        suite["cases"].append(entry)
        print(
            f"{'PASS' if passed else 'FAIL'} {name}: {entry['expected']}; "
            f"{entry['distinct']} distinct states",
            flush=True,
        )
        (out / "suite.json").write_text(json.dumps(suite, indent=2) + "\n")
    suite["passed"] = all(case["passed"] for case in suite["cases"])
    (out / "suite.json").write_text(json.dumps(suite, indent=2) + "\n")
    print(
        f"{len(suite['cases'])} configurations; suite "
        f"{'passed' if suite['passed'] else 'FAILED'}. Evidence: {out}"
    )
    return 0 if suite["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
