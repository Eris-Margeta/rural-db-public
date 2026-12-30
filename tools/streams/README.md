# Streaming larger files through Rural

Experimental Python 3.11+ code using the existing native Rural 1.9 C API. Use a disposable store dedicated to this test. Never enable collection on these stores. The native collector cannot yet follow the RLO1 graph. Support for authenticated remote peers, key custody and production crash-safe publication is still required.

From the repository root with Zig 0.16.0 installed, create a private scratch directory.

```sh
set -eu
scratch="$(mktemp -d)"
scratch="$(cd "$scratch" && pwd -P)"
RURAL_LIBRARY="$(bash tools/streams/build-local.sh "$scratch/build")"
export RURAL_LIBRARY PYTHONDONTWRITEBYTECODE=1
cd tools/streams
python3 -m unittest -v
```

For the optional video fixture set `RURAL_MEDIA_FILE` to an existing small local encoded clip between 32 KiB and 32 MiB. For a virtual 4 GiB plus 37 bytes of repeated content set `RURAL_LARGE_TEST=1`. Run the tests again. Repeated content checks offsets and deduplication. Use different incompressible bytes for physical throughput measurements.

### Checking authorization, ranges and playback

Run these commands at the repository root with FFmpeg, ffprobe and Zig on the path. Full mode requires 6 GiB free in the temporary directory.

```sh
just test-media-http
just test-media-http full
just test-media-frames
just test-model-shards
```

The HTTP test generates a silent MPEG-4 clip and waits for three concurrent loopback clients. It compares decoded frames with independent local seeks. Full mode also ingests 4 GiB plus 23 bytes of distinct data. It checks a partial response spanning the 32-bit boundary, a request past EOF and a complete response with a stale validator. Pass an existing test library to `python3 -BI tools/streams/test_native.py LIBRARY --full` to skip the build.

Use `media.authorized_response` with a trusted `MediaBinding` and a host callback that checks the current store, tenant, domain, generation, root and permission. A refused GET or HEAD returns 403 without the object's metadata. If access changes after the headers, terminate the response on `MediaDenied`. Hold the reader pin through the last socket write and close a partially consumed iterator. Check authorization at the actual write boundary as well.

The ABI 1.9 fixture rechecks a persistent compare-and-swap head in a private store with collection disabled. The head records the chosen generation and root. It cannot protect the object from a collector. The separate transaction fixtures use typed pins and verify real video frames and three model shards under a retained generation. Neither fixture authorizes a public HTTP listener.

```sh
root="$(python3 stream_cli.py --store "$scratch/video" --node media put "$RURAL_MEDIA_FILE")"
python3 stream_cli.py --store "$scratch/video" --node media get "$root" --start 4094 --end 4110 > "$scratch/part"
python3 stream_cli.py --store "$scratch/viewer" --node viewer pull "$root" \
  --source "$scratch/video" --source-node media --credit 67108864 --visits 1000
python3 stream_cli.py --store "$scratch/viewer" --node viewer verify "$root"
python3 stream_cli.py --store "$scratch/viewer" --node viewer get "$root" > "$scratch/copy"
cmp "$RURAL_MEDIA_FILE" "$scratch/copy"
```

`stream_cli.py` returns the immutable root. Keep the root with its type. Ingest builds a bounded tree of pages. Range reads only visit intersecting paths. A whole-file consumer should iterate chunks. `media.response` exposes a single byte range, validators, HEAD and range errors to an already authorized application. It has no network listener. `transfer.send` and `transfer.receive` operate across a trusted ordered byte stream. The fixture uses independent processes connected by a local socket pair. The two sides independently check the expected root and child order. No peer can select an arbitrary address at the sender. Both sides enforce payload and visit limits. A restarted transfer walks the manifest again and reuses verified local parts. Existing bytes still incur verification reads. Count the framing and acknowledgments separately for link budgets.

The example never sends a user file to a remote service. It does not record access grants, track incomplete uploads for cleanup, pin manifests against collection, isolate tenants, sign custody statements or qualify real power loss. A failed transfer can leave unreferenced data. Verification of one object does not establish an independent replica location.

## A bounded admission experiment

`grant_log.py` exercises the smallest useful local transaction on the same library. Each immutable row names its predecessor and contains a fixed epoch and policy, event identity, phase and tick. A single conditional head update publishes that evidence, the resource debit derived from it and the idempotent reply together. Recovery walks at most 65,536 frames and validates the chain before acknowledging another request. A stale or uncertain handle must reopen. The tests terminate the writer process immediately before publication and immediately after successful publication but before returning the reply. A replay returns the original address. A repeated receipt must never authorize a second execution.

Use a new private store per test, one serialized writer, one fixed offline epoch and an externally verified policy. The fixture accepts trusted monotonic ticks and synthetic events. There is no general transaction service, signature verification, clock, revocation feed, cross-epoch balance, garbage collector, process control or authorization to perform any real work. A production child may fail between admission and its first action. A general ledger must support a terminal refusal or abort with no action and settle the unused reservation exactly once. The fixed three-event test deliberately covers successful children only.

With `RURAL_LARGE_TEST=1`, the distinct-payload test also writes and reopens 257 MiB plus 23 bytes of reproducible pseudorandom input. Allow at least 1 GiB of free scratch space.

With FFmpeg on the path, set `RURAL_PLAYBACK_TEST=1` to include a playback test. It synthesizes a five-second silent test pattern, opens a temporary loopback HTTP server on an ephemeral port and compares decoded frames and timestamps with the original. It tests full playback, a seek to 3.2 seconds and a seek to one second. A player can request the container index before closing its first range. The test allows four concurrent range responses and joins its handlers before closing Rural. It serves only a temporary generated fixture and does not provide production access control.
