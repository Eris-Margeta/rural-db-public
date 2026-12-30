#!/bin/zsh
# tlc.sh: the one way to run the pinned TLC (tools/formal/toolchain.json: url + sha256).
# Usage: tlc.sh            -> verify the jar, print its TLC version line
#        tlc.sh <tlc args> -> verify, then exec `java ... tlc2.TLC <tlc args>`
# Set TLA_TOOLS to the pinned release jar. A missing jar or digest mismatch exits with status 2.
set -eu
here=${0:A:h}
tc=$here/toolchain.json
want=$(python3 -I -c 'import json,sys;print(json.load(open(sys.argv[1]))["sha256"])' $tc)
jar=${TLA_TOOLS:-}
url=$(python3 -I -c 'import json,sys;print(json.load(open(sys.argv[1]))["url"])' $tc)
if [[ ! -f $jar ]]; then
  print -ru2 -- "tlc: set TLA_TOOLS to the jar from $url (SHA-256 $want)"
  exit 2
fi
got=$(python3 -I -c 'import hashlib, pathlib, sys
print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())' "$jar")
if [[ $got != $want ]]; then
  print -u2 "tlc: sha256 mismatch: $jar has $got, pinned $want (get $url)"
  exit 2
fi
if ! command -v java >/dev/null; then
  print -ru2 -- "tlc: Java is required on PATH"
  exit 2
fi
if (($# == 0)); then
  java -cp $jar tlc2.TLC 2>&1 | head -1
  exit 0
fi
exec java -XX:+UseParallelGC -Xmx2g -cp $jar tlc2.TLC "$@"
