<p align="center">
  <a href="https://www.rural.internet.technology/"><img src="assets/hero.svg" width="100%" alt="Rural — an embedded database written in Zig. Visit the Rural website."></a>
</p>

<p align="center">
  <a href="https://www.rural.internet.technology/"><strong>Website</strong></a> &nbsp;·&nbsp;
  <a href="https://www.rural.internet.technology/docs/"><strong>Documentation</strong></a> &nbsp;·&nbsp;
  <a href="#quick-start"><strong>Quick start</strong></a> &nbsp;·&nbsp;
  <a href="#watch-rural"><strong>Videos</strong></a> &nbsp;·&nbsp;
  <a href="CHANGELOG.md"><strong>Changelog</strong></a>
</p>

<p align="center">
  <a href="https://github.com/Eris-Margeta/rural-db-public/actions/workflows/ci.yml"><img alt="Native builds and tests" src="https://github.com/Eris-Margeta/rural-db-public/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href=".zig-version"><img alt="Zig 0.16.0" src="https://img.shields.io/badge/Zig-0.16.0-f0ae57"></a>
  <a href="include/rural.h"><img alt="C ABI 1.9" src="https://img.shields.io/badge/C_ABI-1.9-24715b"></a>
  <a href="LICENSE"><img alt="Apache License 2.0" src="https://img.shields.io/badge/License-Apache_2.0-346558"></a>
</p>

# Rural

Rural lets your application save data locally, keep earlier versions and check what survived a crash.

Imagine editing a video while someone watches it. A reader can stay on the original
version while the writer publishes the next one. Both versions share unchanged
pieces. The reader can seek to a particular scene without loading the entire file.

You can embed Rural through its [C API](include/rural.h) or explore the
[local database service](src/service/). The embedded library runs inside your
application. It needs no separate server or cloud account.
Use the [source documentation](docs/README.md) to follow a write through the code.

## Quick start

From a checkout, run one command to store a greeting, close the database and
read the greeting back from disk.

```sh
sh scripts/try-rural.sh
```

```text
Reopened value: hello, rural
C ABI: 1.9
```

The [script](scripts/try-rural.sh) compiles the [C example](examples/hello.c),
uses a temporary store and removes it on exit. The [build guide](docs/build.md)
explains how to keep the library and run the test suites.

## What you need

Use **Linux x86_64** or **macOS on Apple silicon** with a POSIX shell and
[Zig 0.16.0](https://ziglang.org/download/#release-0.16.0) on your path.
The example needs write access to the build cache and temporary directory.
It runs as your normal user.

## Watch Rural

| [![Rural for non-technical people](https://i.ytimg.com/vi/3hM9VlWyFtE/mqdefault.jpg)](https://youtu.be/3hM9VlWyFtE) | [![Technical introduction, part one](https://i.ytimg.com/vi/2oho_BzPcTc/mqdefault.jpg)](https://youtu.be/2oho_BzPcTc) | [![Technical introduction, part two](https://i.ytimg.com/vi/ix4skLRwFIQ/mqdefault.jpg)](https://youtu.be/ix4skLRwFIQ) |
| :--- | :--- | :--- |
| **[Rural in plain language](https://youtu.be/3hM9VlWyFtE)** · 1:02 | **[Technical introduction 1](https://youtu.be/2oho_BzPcTc)** · 12:36 | **[Technical introduction 2](https://youtu.be/ix4skLRwFIQ)** · 12:04 |
| How history and sharing fit together. | Transactions, queries and branches. | Permissions, agents and selective exchange. |

The two technical talks show the October 2026 prototype. The current source
and its limits are described below.

## What works today

| Capability | Try it or inspect the code |
| --- | --- |
| Store bytes by content, share unchanged branches between versions and update a key only when its previous value matches. | [Storage guide](docs/storage.md) · [C example](examples/hello.c) |
| Track writes with linked receipts. Ask which append has reached durable storage before acknowledging a batch. | [C interface](include/rural.h) · [Receipt log](src/storage/receipt_log.zig) |
| Commit related changes together and recover an earlier reply after a retry. | [Transaction implementation](src/storage/transaction_commit.zig) · [Crash tests](src/transaction_process_test.zig) |
| Stream large objects, resume an upload and pin a version for range reads. | [Media and model examples](tools/streams/README.md) · [Range tests](src/storage/large_range_test.zig) |
| Exercise verified object transfers and majority decisions in supervised tests. | [Transfer implementation](src/service/peer_objects.zig) · [Test targets](docs/build.md) |

## Current limits

- **Use disposable evaluation data.** The recovery checks exercise process
  crashes. Physical power loss across devices and filesystems still needs qualification.
- **Keep experiments isolated.** Production network transport, unattended
  replicated failover and general multi-machine recovery remain unqualified.
- **Choose the right interface.** The service, transaction experiments and the
  embedded C ABI have different compatibility guarantees. Start with the
  [interface guide](docs/c-interface.md) before choosing one.

## Holy Trinity testing

What if a writer stops immediately after saving a change but before answering
the caller? **TLA+** explores possible event orders. **Lean 4** proves rules for
selecting a valid commit. **Bend 2** predicts recovery results for concrete
examples. Native tests compare those predictions with the running implementation.

Install the [pinned verification tools](spec/README.md) and run `just trinity`.
The guide explains which failures are deliberate controls and which indicate a defect.

## Dependencies

Rural uses [Zig](https://ziglang.org/), its standard library and operating system
interfaces. The [package manifest](build.zig.zon) declares no external Zig
packages. The [Python streaming examples](tools/streams/README.md) use Python
3.11 or newer. Video playback tests also require [FFmpeg](https://ffmpeg.org/).

## Reporting a bug

**We accept reproducible bug reports only.** Test the problem on your own
machine, repeat it and [open the bug report form](https://github.com/Eris-Margeta/rural-db-public/issues/new?template=bug_report.yml).
Include your exact version, environment, commands and observed output.
[Report security issues privately](SECURITY.md).

Rural does not accept external changes or pull requests. The
[contribution policy](CONTRIBUTING.md) explains how to report a defect.

## License

[Apache License 2.0](LICENSE) · [Notice](NOTICE) · [Third-party notices](THIRD_PARTY.md)

Copyright 2026 Eris Margeta Kurdali · [eris.margeta@gmail.com](mailto:eris.margeta@gmail.com)
