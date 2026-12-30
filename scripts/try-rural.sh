#!/bin/sh
set -eu

cd "$(dirname "$0")/.."
version=$(cat .zig-version)
zig_executable=${RURAL_ZIG:-zig}
if ! command -v "$zig_executable" >/dev/null 2>&1 || [ "$("$zig_executable" version)" != "$version" ]; then
    printf 'Install Zig %s and put it on PATH or set RURAL_ZIG.\n' "$version" >&2
    exit 1
fi

umask 077
scratch=$(mktemp -d "${TMPDIR:-/tmp}/rural-quickstart.XXXXXXXX")
trap 'rm -rf -- "$scratch"' 0
trap 'exit 1' HUP INT TERM
mkdir "$scratch/store"
"$zig_executable" build example --prefix "$scratch/build"
(cd "$scratch" && build/bin/rural-hello store)
