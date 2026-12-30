#!/usr/bin/env python3
"""B-01 real-code replay: every (COMMIT.A, COMMIT.B) pair the Bend2 model predicts is
materialised in a real store and checked with the real rural-grove-fsck and rural_grove_open_v1.

Usage: python3 -I replay_real.py --bend <bend> --cand <prefix> --scratch <absent dir>
<prefix> = zig build -Dgrove-abi=true -Dgrove-v1=true build-grove-fsck install --prefix <it>

Slot alphabet -> bytes: absent = no file; torn = 0 bytes AND (second image) the slot size in zeros;
valid1 / valid2 = the real generation-1 / generation-2 slot of the same store; garbage = the
generation-2 slot with one byte flipped in the middle.
Compared classes (the model abstracts the log tail, so only these are claimed):
  kernel: selected slots open successfully, other images return RURAL_GROVE_CORRUPT.
  fsck:   a completed checker reports corruption exactly when the model does.
Exit 0 when every row agrees; mismatches are printed as MISMATCH rows (see spec/README.md).
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
from itertools import product

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
SLOTS = ("absent", "torn", "valid1", "valid2", "garbage")
SELECTIONS = {"none", "corrupt", "sel1", "sel2"}
FSCK_EXIT = {"clean": 0, "unacknowledged": 6, "corrupt": 6}


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def prediction_rows(result):
    if result.returncode != 0:
        raise ValueError(f"Bend exited {result.returncode}: {result.stderr[:300]}")
    text = result.stdout.strip()
    if text.startswith('"'):
        text = json.loads(text)
    rows = []
    remaining = set(product(SLOTS, repeat=2))
    for line in text.splitlines():
        row = line.split()
        if len(row) != 5 or row[0] != "V":
            raise ValueError(f"invalid row: {line!r}")
        _, sa, sb, selection, verdict = row
        if (sa, sb) not in remaining:
            raise ValueError(f"unknown or duplicate slot pair: {sa} {sb}")
        if selection not in SELECTIONS or verdict not in FSCK_EXIT:
            raise ValueError(f"invalid outcome: {line!r}")
        remaining.remove((sa, sb))
        rows.append((sa, sb, selection, verdict))
    if remaining:
        raise ValueError(f"missing slot pairs: {sorted(remaining)}")
    return rows


def fsck_verdict(result):
    try:
        report = json.loads(result.stdout)
    except ValueError:
        return None
    verdict = report.get("verdict") if isinstance(report, dict) else None
    if isinstance(verdict, str) and FSCK_EXIT.get(verdict) == result.returncode:
        return verdict
    return None


def open_rc(result):
    # h01 returns 1 for an ABI failure. This fixture expects only CORRUPT (10).
    reply = result.stdout.strip()
    if reply == "open_v1 rc=0" and result.returncode == 0:
        return "0"
    if reply == "open_v1 rc=10" and result.returncode == 1:
        return "10"
    return None


def invalid_reply(result):
    return (
        f"invalid(exit={result.returncode}, stdout={result.stdout[:120]!r}, "
        f"stderr={result.stderr[:120]!r})"
    )


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bend", required=True)
    ap.add_argument("--cand", required=True)
    ap.add_argument("--scratch", required=True)
    a = ap.parse_args()
    if os.path.exists(a.scratch):
        sys.exit("scratch exists: " + a.scratch)
    os.makedirs(a.scratch)
    tool = os.path.join(a.scratch, "h01")
    r = run(
        [
            "zsh",
            os.path.join(REPO, "scripts/zig.sh"),
            "cc",
            "-std=c11",
            "-O2",
            "-I" + os.path.join(REPO, "include"),
            os.path.join(REPO, "spec/tla/commit/repro/h01_genesis.c"),
            os.path.join(a.cand, "lib/librural_grove.a"),
            "-lc",
            "-o",
            tool,
        ],
        cwd=REPO,
    )
    if r.returncode:
        sys.exit("cc failed: " + r.stderr[-400:])
    fsck = os.path.join(a.cand, "bin/rural-grove-fsck")

    pred = run([a.bend, os.path.join(HERE, "Vectors.bend")], cwd=HERE)
    try:
        rows = prediction_rows(pred)
    except ValueError as exc:
        sys.exit(f"bad prediction table: {exc}")

    base = os.path.join(a.scratch, "base")
    r = run([tool, "make", base])  # creation (generation 1 in COMMIT.A) + one append (generation 2)
    if r.returncode:
        sys.exit("make failed: " + r.stdout)
    node = os.path.join(base, "log/local")
    raw = {n: open(os.path.join(node, n), "rb").read() for n in ("COMMIT.A", "COMMIT.B")}
    gen = {"valid1": raw["COMMIT.A"], "valid2": raw["COMMIT.B"]}
    mid = len(gen["valid2"]) // 2
    gen["garbage"] = (
        gen["valid2"][:mid] + bytes([gen["valid2"][mid] ^ 0x5A]) + gen["valid2"][mid + 1 :]
    )
    size = len(gen["valid2"])

    def realise(kind, zero):
        if kind == "absent":
            return None
        if kind == "torn":
            return bytes(size) if zero else b""
        return gen[kind]

    bad = 0
    n = 0
    for sa, sb, msel, mfsck in rows:
        for zero in (False, True) if "torn" in (sa, sb) else (False,):
            n += 1
            img = os.path.join(a.scratch, "img-%d" % n)
            shutil.copytree(base, img, symlinks=True)
            for name, kind in (("COMMIT.A", sa), ("COMMIT.B", sb)):
                path = os.path.join(img, "log/local", name)
                os.unlink(path)
                data = realise(kind, zero)
                if data is not None:
                    with open(path, "wb") as f:
                        f.write(data)
            fr = run([fsck, "--store", img, "--check", "--json"])
            verdict = fsck_verdict(fr)
            opened = run([tool, "open", img])
            orc = open_rc(opened)
            ok_k = orc == ("0" if msel.startswith("sel") else "10")
            ok_f = verdict is not None and (mfsck == "corrupt") == (verdict == "corrupt")
            tag = "ok      " if ok_k and ok_f else "MISMATCH"
            bad += not (ok_k and ok_f)
            print(
                "%s A=%-7s B=%-7s%s model=%s/%s real=open_rc:%s/fsck:%s"
                % (
                    tag,
                    sa,
                    sb,
                    " (zero)" if zero else "",
                    msel,
                    mfsck,
                    orc if orc is not None else invalid_reply(opened),
                    verdict if verdict is not None else invalid_reply(fr),
                )
            )
            shutil.rmtree(img)
    print("rows=%d mismatches=%d" % (n, bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
