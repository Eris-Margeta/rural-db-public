# Design models

These finite TLA+ models explore abstract protocols for storage, permissions,
receipts, replication and writer ownership. Their constants and bounds are
in the checked-in configurations. The [Holy Trinity suite](../spec/README.md)
connects a separate set of code-level models to native tests.

Run the design-model inventory and suite from the repository root. The suite
checks the pinned TLA+ jar and writes each run's outcomes, logs and tool
information to a new directory. The larger writer-history configurations
explore millions of states and can take tens of minutes.

```sh
python3 -BI tools/formal/test_suite_list.py
python3 -BI tools/formal/suite.py --evidence /path/to/new/design-results
```

The [single-case runner](../tools/formal/check.py) accepts a model and configuration
with `--config`. Use `--evidence` to select a new output directory. It can obtain
the pinned jar from the upstream URL in [toolchain.json](../tools/formal/toolchain.json)
on its first run. For an offline run, use `--cache` with that verified jar saved as
`tla2tools-1.7.4.jar` in the selected directory.
