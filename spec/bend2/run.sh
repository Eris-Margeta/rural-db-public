#!/bin/zsh
# Check all laws and the prediction tables consumed by the Zig regression suites.
# A candidate prefix also runs the disk-image comparison against native fsck and open_v1.
set -eu
setopt pipefail
here=${0:A:h}
(( $# <= 1 )) || { print -u2 'usage: spec/bend2/run.sh [candidate-prefix]'; exit 2; }
bend=${BEND:-bend}
version=$("$bend" version)
[[ $version == "bend 2.0.40" ]] || { print -u2 "Expected bend 2.0.40, found $version"; exit 2; }
python3 -BI "$here/check_vectors.py" "$bend"

if [[ -n ${1:-} ]]; then
  scratch=$(mktemp -d "${TMPDIR:-/tmp}/rural-bend.XXXXXX")
  trap 'rm -rf -- "$scratch"' EXIT
  python3 -BI "$here/powerloss/replay_real.py" --bend "$bend" --cand "$1" --scratch "$scratch/images"
  print "ok   powerloss real-code replay"
fi
