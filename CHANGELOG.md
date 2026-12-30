# Changelog

## 0.0.44 · 30 December 2026

This public source edition includes the embedded library, local database
service, public headers, example clients and verification tools. The database
version and the embedded C interface version advance independently.

### Storage and recovery

- Fixed a crash during growth of the map that tracks node state. The earlier
  Root 2.5 build was withdrawn. The [regression test](src/storage/log_map_move_test.zig)
  exercises a move of the backing allocation.
- Added three operations in C ABI 1.9 for deferred append, waiting for a
  durability point and reading the current durable position. The
  [header](include/rural.h) documents each call.
- Added crash and retry checks around transaction publication, recovery
  and replay of previously recorded replies.

### Large objects and distributed experiments

- Added multipart uploads, range reads and pinned versions. The
  [streaming examples](tools/streams/README.md) cover video playback and model data.
- Added validation of received objects, checkpoint recovery and supervised
  tests of majority decisions. Production transport and unattended failover
  remain outside the supported scope.

### Verification

- Added [Holy Trinity testing](spec/README.md) with TLA+, Lean 4 and Bend 2,
  coupled to native regression checks.
- Added [a standalone example](examples/hello.c) that writes a value and
  retrieves it through a new read-only handle.

This edition is for development and evaluation. It carries no guarantee of
physical power-loss durability or production cluster readiness.
