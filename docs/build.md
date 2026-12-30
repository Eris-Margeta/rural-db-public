# Build Rural from source

Install [Zig 0.16.0](https://ziglang.org/download/#release-0.16.0) and put `zig`
on `PATH`. CI runs on Linux x86_64 and macOS arm64.

## Run the C example

From the repository root, run `sh scripts/try-rural.sh`. The script builds the
library and [C example](../examples/hello.c). It uses a temporary store and
removes it on exit. Set `RURAL_ZIG` if Zig is outside `PATH`.

```text
Reopened value: hello, rural
C ABI: 1.9
```

## Build and test

```sh
zig build
zig build test -j2 --summary all
```

The build installs `rural` and `rural-grove-fsck` under `zig-out/bin`. The headers
are under `zig-out/include`. `librural.a` and `librural_grove.a` are identical
archives under `zig-out/lib`. Use a header and archive from the same build.

`zig build test` runs the public native suite. Run a focused suite by name.

| Target | Coverage |
| --- | --- |
| `test-abi` | C API, durable receipts and compatibility |
| `test-core` | Key-value storage and vector search |
| `test-storage` | Transaction recovery and abrupt writer exits |
| `test-service` | Documents, queries, branches and service admission |
| `test-distributed` | Supervised majority decisions and verified peer transfers |
| `test-streaming` | Multipart uploads, pinned ranges and streamed recovery |

Linux also runs the streamed checkpoint compaction and restore test. Zig 0.16.0
on macOS lacks the directory rename operation that test requires.

Run `zig build test-media-frames` to compare concurrent range reads against a
generated local video fixture. It needs Python 3, FFmpeg with `libx264` and HTTP
support, and `ffprobe` on `PATH`.
