#!/bin/bash
# Build an experimental shared library for the Python examples. No release artifacts.
set -euo pipefail
cd "$(dirname "$0")/../.."
test "$(zig version)" = 0.16.0
output="${1:?pass an absolute, new output directory}"
[[ "$output" == /* ]]
mkdir -m 700 "$output"
printf 'pub const grove_v1: bool = true;\n' > "$output/grove_build.zig"
case "$(uname -s)" in
  Darwin) suffix=dylib ;;
  Linux) suffix=so ;;
  *) echo "Unsupported local target" >&2; exit 2 ;;
esac
zig build-lib -dynamic -OReleaseSafe -fPIC -fstrip -lc --name rural --dep grove_build \
  -Mroot=src/grove_abi.zig -Mgrove_build="$output/grove_build.zig" \
  -femit-bin="$output/librural.$suffix"
printf '%s\n' "$output/librural.$suffix"
