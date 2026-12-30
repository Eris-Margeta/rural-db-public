#!/bin/zsh
# H-01 repro driver. Usage: zsh spec/tla/commit/repro/h01_genesis.sh <candidate-prefix> <absent-scratch-dir>
# Build the candidate with: zsh scripts/zig.sh build --prefix <candidate-prefix>
# open_v1 on an empty directory: LOCK, FORMAT.next (+fsync), arena/, log/heads.bin, log/local/COMMIT.A
# (+fsync file and dirs), then rename(FORMAT.next, FORMAT) + fsync(root) = creation commit point.
# A power cut before that rename is durable leaves the "pre-rename" image below.
set -eu
cand=${1:?candidate prefix}
out=${2:?scratch dir}
[[ ! -e $out ]] || {
  print -u2 "scratch exists: $out"; exit 2
}
repo=${0:A:h:h:h:h:h}
mkdir -p $out
zsh $repo/scripts/zig.sh cc -std=c11 -Wall -Wextra -Werror -O2 -I$repo/include \
  $repo/spec/tla/commit/repro/h01_genesis.c $cand/lib/librural_grove.a -lc -o $out/h01
fsck=$cand/bin/rural-grove-fsck
verdict() { $fsck --store $1 --check --json 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin).get("verdict"))' || true; }

$out/h01 open $out/base >/dev/null # one creation, nothing else
print "control: $(print $out/base/*(:t)) fsck=$(verdict $out/base)"

# Every byte of the creation durable, only the FORMAT rename lost (durable-only image at the
# fsync boundary before renameat).
cp -a $out/base $out/pre-rename
mv $out/pre-rename/FORMAT $out/pre-rename/FORMAT.next
print "pre-rename: $(print $out/pre-rename/*(:t)) fsck=$(verdict $out/pre-rename) $($out/h01 open $out/pre-rename | head -1)"
# The fixed reader reports the interrupted creation as unacknowledged. Both opens succeed.
print "pre-rename retry: $($out/h01 open $out/pre-rename | head -1)"
