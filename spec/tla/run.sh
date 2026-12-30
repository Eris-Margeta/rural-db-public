#!/bin/zsh
# RURAL trinity TLA+ gate. Runs every row of spec/tla/expected.tsv with TLC and compares the
# outcome to the expected one: green = no error, cex:<Invariant> = that invariant is violated.
# TLC is verified against the digest in tools/formal/toolchain.json.
# Usage: TLA_TOOLS=/path/to/tla2tools.jar zsh spec/tla/run.sh [out-dir]
set -eu
here=${0:A:h}
python3 -BI "$here/check_cases.py"
tlc=$here/../../tools/formal/tlc.sh
zsh $tlc || exit 2 # pinned jar (sha256) or refuse; prints the TLC version line
(( $# <= 1 )) || { print -ru2 -- "usage: zsh spec/tla/run.sh [out-dir]"; exit 2; }
if [[ -n ${1:-} ]]; then
  out=${1:A}
  mkdir -p -- "$out"
else
  out=$(mktemp -d "${TMPDIR:-/tmp}/rural-tla.XXXXXX")
  print -r -- "TLC logs: $out"
fi
fail=0
while IFS=$'\t' read -r module cfg expect; do
  [[ -z $module || $module == \#* ]] && continue
  log=$out/${cfg:t:r}.log
  rc=0
  zsh $tlc -workers 2 -metadir $out/meta-${cfg:t:r} \
    -config $here/$cfg $here/$module >$log 2>&1 || rc=$?
  if (( rc == 0 )) && grep -q "^Model checking completed. No error has been found." $log; then
    got=green
  elif
    inv=$(grep -o "Invariant [A-Za-z0-9_]* is violated" $log | head -1)
    [[ $rc == 12 && -n $inv ]]
  then
    got=cex:${${inv#Invariant }% is violated}
  else got=error; fi
  states=$(grep -o "[0-9,]* distinct states found" $log | tail -1)
  if [[ $got == $expect ]]; then print "ok   ${cfg:t:r} $got ($states)"; else
    print "FAIL ${cfg:t:r} expected=$expect got=$got exit=$rc log=$log"
    fail=1
  fi
done <$here/expected.tsv
exit $fail
