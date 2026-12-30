#!/bin/zsh
# Isolated process-loss and public C checks. No external service or repository.
set -eu
cd "${0:A:h:h}"
scratch=$(mktemp -d "${TMPDIR:-/tmp}/rural-transactions.XXXXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
scratch=${scratch:A}
zsh scripts/zig.sh build test-transaction-process -j1 --summary all
zsh scripts/zig.sh build test-transaction-socket -j1 --summary all
zsh scripts/zig.sh build test-transaction-kit -Doptimize=ReleaseSafe -j1 --prefix "$scratch/kit"
cmp "$scratch/kit/lib/librural.a" "$scratch/kit/lib/librural_grove.a"
zsh scripts/zig.sh cc -std=c11 -Wall -Wextra -Werror -I"$scratch/kit/include" \
    tests/transactions/client.c "$scratch/kit/lib/librural.a" -o "$scratch/client"
"$scratch/client" "$scratch/domain"
