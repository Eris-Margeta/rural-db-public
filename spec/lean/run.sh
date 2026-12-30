#!/bin/zsh
# RURAL trinity Lean gate: check each model for sorry and disallowed axioms.
# Usage: zsh spec/lean/run.sh [file.lean ...] (LEAN overrides lean on PATH).
# Pin: lean-toolchain. Uses Lean core and the bundled Lean libraries.
set -eu
here=${0:A:h}
lean=${LEAN:-lean}
pin=$(<"$here/lean-toolchain")
if ! version=$("$lean" --version 2>&1) || [[ $version != "Lean (version ${pin##*:v},"* ]]; then
  print -ru2 -- "Expected $pin, found $version"
  exit 2
fi

files=("$@")
if ((${#files} == 0)); then
  files=("$here"/**/*.lean(-.N))
fi
if ((${#files} == 0)); then
  print -u2 "FAIL Lean: no proof files found"
  exit 1
fi

tmp=$(mktemp -d "${TMPDIR:-/tmp}/rural-lean.XXXXXX")
trap 'rm -rf -- "$tmp"' EXIT

# Audit the compiled constants, including private and generated declarations. Count source
# theorems using Lean's declaration ranges and exclude generated structure projections.
cat >"$tmp/Audit.lean" <<'EOF'
import Lean

open Lean

def main : IO Unit := do
  let env ← importModules #[{ module := `RuralProof }] {}
  let some proofModule := env.getModuleIdx? `RuralProof
    | throw (IO.userError "could not load proof module")
  let allowed := #[(`Classical.choice, `Init.Prelude), (`Quot.sound, `Init.Core),
                   (`propext, `Init.Core)]
  let mut count := 0
  let mut state : CollectAxioms.State := {}
  for (name, _) in env.constants.toList do
    if env.getModuleIdxFor? name == some proofModule then
      if wasOriginallyTheorem env name && !env.isProjectionFn name &&
          (declRangeExt.find? (level := .server) env name).isSome then
        count := count + 1
      state := ((CollectAxioms.collect name).run env).run state |>.2
  let bad := state.axioms.filter fun name =>
    let origin := (env.getModuleIdxFor? name).bind fun idx => env.header.moduleNames[idx.toNat]?
    !allowed.any fun (axiomName, moduleName) => name == axiomName && origin == some moduleName
  unless bad.isEmpty do
    let names := bad.toList.map Name.toString |>.mergeSort (· ≤ ·)
    throw (IO.userError ("disallowed axioms: " ++ String.intercalate " " names))
  let names := (allowed.toList.map Prod.fst).filter state.axioms.contains |>.map Name.toString
  IO.println s!"theorems={count} axioms={String.intercalate " " names}"
EOF

fail=0
for f in "${files[@]}"; do
  label=${f#"$here/"}
  proof=${f:A}
  proof_dir=$(mktemp -d "$tmp/proof.XXXXXX")
  if ! out=$("$lean" --root="${proof:h}" -E hasSorry -o "$proof_dir/RuralProof.olean" "$proof" 2>&1); then
    print -r -- "FAIL $label"
    print -r -- "$out" | head -20
    fail=1
    continue
  fi
  if [[ ! -s "$proof_dir/RuralProof.olean" ]]; then
    print -r -- "FAIL $label: Lean produced no compiled proof"
    fail=1
    continue
  fi
  if ! out=$(LEAN_PATH="$proof_dir${LEAN_PATH:+:$LEAN_PATH}" "$lean" --run "$tmp/Audit.lean" 2>&1); then
    print -r -- "FAIL $label: ${out#uncaught exception: }"
    fail=1
    continue
  fi
  if [[ $out != theorems=<->\ axioms=* ]]; then
    print -r -- "FAIL $label: unexpected axiom audit output"
    print -r -- "$out"
    fail=1
    continue
  fi
  if (( $# == 0 )) && [[ $out == theorems=0\ * ]]; then
    print -u2 -- "FAIL $label: no source theorems"
    fail=1
    continue
  fi
  print -r -- "ok   $label $out"
done
exit "$fail"
