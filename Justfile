set shell := ["zsh", "-fcu"]

default:
    @just --list

# Build the database, C library, headers and offline checker.
build:
    python3 scripts/build_guard.py -- zsh scripts/zig.sh build -Doptimize=ReleaseSafe -j1

# Run the default Zig tests.
test:
    python3 scripts/build_guard.py -- zsh scripts/zig.sh build test -j1 --summary all

# Try the public database example.
smoke:
    sh scripts/try-rural.sh

# Run the model checkers and compare predictions with the native fixtures.
trinity-models candidate="":
    zsh spec/tla/run.sh
    zsh spec/lean/run.sh
    python3 -BI spec/lean/test_controls.py
    zsh spec/bend2/run.sh {{quote(candidate)}}

# Run the transaction crash cuts, socket tests and C kit.
test-transactions:
    python3 scripts/build_guard.py -- zsh scripts/test_transactions.zsh

# Run the native regressions and the Zig consumers of the Bend 2 predictions.
trinity-native: test-transactions
    python3 scripts/build_guard.py -- zsh scripts/zig.sh build test-trinity-abi16 -Doptimize=Debug -j1 --summary all
    python3 scripts/build_guard.py -- zsh scripts/zig.sh build test-trinity-abi17 -Doptimize=Debug -j1 --summary all
    python3 scripts/build_guard.py -- zsh scripts/zig.sh build test-trinity-rs08 -Doptimize=Debug -j1 --summary all
    python3 scripts/build_guard.py -- zsh scripts/zig.sh build test-trinity-native -Doptimize=Debug -j1 --summary all

# An optional installation prefix adds the native disk-image replay.
trinity candidate="": (trinity-models candidate) trinity-native

# Run the public test sequence with Holy Trinity testing.
check-strict: test smoke trinity

# Check the native model suite's case shards.
test-model-shards:
    python3 scripts/build_guard.py -- zsh scripts/zig.sh test -lc -O ReleaseSafe src/transaction_model_fixture_test.zig --test-filter 'RLO1 model fixture'

# Exercise real H.264 frames through pinned ranges. Requires FFmpeg and ffprobe.
test-media-frames:
    python3 scripts/build_guard.py -- zsh scripts/zig.sh build test-media-frames -Doptimize=ReleaseSafe -j1 --summary all

# Exercise independent HTTP clients. Full writes distinct bytes across the 4 GiB boundary.
test-media-http mode="smoke":
    python3 scripts/build_guard.py -- python3 -BI tools/streams/test_native.py {{ if mode == "smoke" { "" } else if mode == "full" { "--full" } else { error("use smoke or full") } }}
