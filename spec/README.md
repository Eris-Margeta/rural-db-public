# Holy Trinity testing

Rural checks the same storage and recovery rules at several levels.
TLA+ explores the order of modeled events. Lean 4 proves properties of
the modeled rules. Bend 2 computes expected answers for concrete
scenarios. Zig tests compare those predictions with the implementation,
including process crashes and retries.

## Run the checks

Use Python 3.11 or later, zsh, Java, `just`, a C compiler and the Zig version in
[.zig-version](../.zig-version). Install TLC 1.7.4 from the URL in
[toolchain.json](../tools/formal/toolchain.json), Lean 4.22.0 as pinned in
[lean-toolchain](lean/lean-toolchain), and Bend 2.0.40. The TLC launcher verifies
the jar against the pinned SHA-256. Set `TLA_TOOLS` to the jar's absolute path.
Use `LEAN`, `BEND` and `RURAL_ZIG` to select tools outside `PATH`.

Run from the repository root.

| Command | Checks |
| --- | --- |
| `just trinity-models` | All registered TLC cases, Lean proofs and proof-audit controls, Bend laws and the prediction tables consumed by the Zig tests |
| `just trinity-native` | ABI 1.6 and 1.7 regressions, open reports, the Bend prediction consumers, and the transaction process, socket and C client suites |
| `just trinity` | The model and native checks in order |
| `just trinity /absolute/candidate/prefix` | The same checks plus Bend disk-image replay on an installed build |
| `just check-strict` | The public test and smoke checks followed by Holy Trinity testing |

The installed prefix for disk-image replay needs `bin/rural-grove-fsck` and
`lib/librural_grove.a` built for the host from the same revision as the
checked-out C headers. The replay creates disposable stores in a temporary
directory. Record the source revision, tool versions, target and commands when
reporting a result.

Run `zsh spec/tla/run.sh /path/to/new/log-directory` to set the TLC log directory.
The [case inventory](tla/expected.tsv) lists all models and configurations for this
gate. A `green` row requires a completed search with no error. A
`cex:Name` row requires a violation of the named invariant. These rows include
deliberate faults, historical faults, and reachability witnesses for deliberately
false invariants. A crash in TLC or a different violation fails the gate.

The [Lean runner](lean/run.sh) audits compiled declarations, including local and
generated declarations. It rejects unfinished proofs and dependencies on axioms
outside Lean's permitted core set. The [Bend runner](bend2/check_vectors.py)
checks the model inventory and the exact predictions stored in the native sources.
The [design models](../formal/README.md) cover additional, separately run examples.
Use `python3 -BI spec/test_gate.py` to check that the Justfile stops at a failed
stage and schedules each Trinity stage once under `check-strict`.

## Recovery cases

- [Commit publication](tla/commit/RuralCommitCrash.tla),
  [slot selection](lean/RuralSlots/SlotRule.lean) and
  [disk images](bend2/powerloss/PowerLoss.bend) cover synchronization and which
  slot a reader can select after a crash.
- [Projection recovery](tla/projectionfloor/RuralProjectionFloor.tla),
  [the projection proof](lean/ProjectionFloor.lean) and
  [the keeper retirement model](bend2/projection/Retirement.bend) cover cases
  where the control generation changes at the same log index. The
  [process test](../src/transaction_process_test.zig) stops the worker at each
  publication step and checks recovery and retries.
- [Voter repair](tla/voterrepair/RuralVoterRepair.tla),
  [the repair proof](lean/VoterRepair.lean) and
  [repair predictions](bend2/voterlog/Repair.bend) distinguish copying history
  from having voted for it. A repaired voter needs a new election and an accepted
  barrier before it can help authorize a read.
- [Prepared decisions](tla/prepared/RuralPrepared.tla),
  [the preparation proof](lean/PreparedVote.lean) and
  [decision predictions](bend2/voterlog/Prepared.bend) distinguish no votes, a
  minority and a confirmed majority when a client loses its reply.
- [Checkpoint reuse](tla/reuse/RuralReuse.tla),
  [the reuse proof](lean/ReplayReuse.lean) and
  [reuse predictions](bend2/keeper/Reuse.bend) cover the opt-in table for already
  verified objects and the conditions for matching a successful fresh read.

The cases exercise bounded models and specified recovery paths. The process
tests leave the operating system running. Independent election, physical power
loss and other release qualifications require separate evidence.

## What the models found

| Case | Failure exercised |
| --- | --- |
| [H-01](tla/commit/repro/h01_genesis.sh) | A crash during first creation could leave a store unable to reopen. |
| H-02 | After a failed sync, a reader could treat a memory-only slot as durable. |
| H-03 | A torn slot can violate the sector-atomicity assumption of the checker. |
| H-04 | A reader could report corruption while the writer folded the key journal. |
| H-05 | A reader could see a key value before its sync returned. |
| H-06 | A failed notification was neither counted nor retried. |
| H-07 | A torn key journal was missed at open. |
| H-08 | The open report could miss a torn log tail. |
| H-09 | A streamed write could finish after one of its pieces failed. |
| H-10 | Reclamation could remove a blob reintroduced after the plan was made. |
| H-11 | A removal could be lost with its directory entry. |
