---------------------------- MODULE RuralReclaim ----------------------------
(***************************************************************************)
(* RS-05 space reclamation, code level.                   *)
(* Code: ABI 1.7, src/grove_abi.zig:                                       *)
(*   rural_grove_reclaim_plan  -> buildPlan, liveSet; request kept in RAM  *)
(*   rural_grove_reclaim_apply -> reclaimApply: rebuild plan, compare hash,*)
(*     COLLECTED createFile (now a NEW one gets fsync(root)),              *)
(*     per object: record pwrite,                                          *)
(*     fsync(COLLECTED), unlink arena/xx/<hex>, fsync(arena/xx);           *)
(*     fsync(root) once after the loop.                                    *)
(*   rural_grove_arena_put -> Arena.put: an existing current object is an  *)
(*     idempotent success, nothing is written (content dedup).            *)
(*     Since the H-10 fix, arena_put / sealed put /         *)
(*     stream finish of an address the pending request names drop it     *)
(*     (reclaimRevoke) = PutRevokes; cfg RuralReclaim_Code* = the code.   *)
(*   rural_grove_arena_collected -> arena.has ? 0 : ledgerHas.            *)
(* Snapshot exclusion (e.snapshots) is in spec/tla/snapshot.               *)
(*                                                                         *)
(* One arena address A, one engine (the writer mutex serialises every ABI  *)
(* call; apply is one call, but its file-system steps are separate so a    *)
(* crash can fall between them). The embedder's put/CAS calls interleave   *)
(* only BETWEEN plan and apply (they are separate ABI calls).             *)
(*                                                                         *)
(* Environment switches:                                                   *)
(*   DirEntryWithFile  fsync(file) also makes a NEW file's directory entry *)
(*                     durable (ext4 data=ordered in practice). FALSE =    *)
(*                     POSIX: only fsync(dir) does.                        *)
(* Code switches:                                                          *)
(*   Embedder      the embedder may put A (dedup) and CAS A between calls. *)
(*   PutRevokes    H-10 fix: a put of a planned                            *)
(*                 address drops the pending plan (apply: CAS_MISMATCH).   *)
(*   SyncLedgerDir H-11 fix: fsync(root) after                             *)
(*                 creating a NEW COLLECTED, before the first unlink.      *)
(*   SyncLedgerAlways H-11 follow-up: the fsync(root)      *)
(*                 runs on EVERY apply, not only for a NEW ledger.         *)
(*   BrokenOrder   negative control: unlink before the record is synced.   *)
(*   ApplyFails    environment: an apply step can fail with an error (EIO  *)
(*                 from fsync etc.) without a power loss: the call returns, *)
(*                 RAM state (ledMem, the pending request) stays.          *)
(***************************************************************************)
EXTENDS Naturals

CONSTANTS DirEntryWithFile, Embedder, PutRevokes, SyncLedgerDir, SyncLedgerAlways,
          BrokenOrder, ApplyFails, Crash, MaxPuts, MaxApplies

VARIABLES
  objMem, objDur,       \* arena/xx/A: namespace now / durable namespace
  live,                 \* some CAS key names A (heads data, durable at ack)
  ledMem, ledDur,       \* COLLECTED directory entry exists: now / durable
  recMem, recDur,       \* collection record for A in COLLECTED: written / synced (data)
  plan,                 \* pending plan request in RAM: "none" | "listsA" | "empty"
  pc,                   \* apply step
  ackAfterPlan,         \* an arena_put of A was acknowledged after the pending plan was built
  lostAck,              \* apply unlinked A while ackAfterPlan (H-10 witness)
  collected,            \* A was removed by apply and not stored again since
  puts, applies, crashed

vars == <<objMem, objDur, live, ledMem, ledDur, recMem, recDur, plan, pc,
          ackAfterPlan, lostAck, collected, puts, applies, crashed>>

Init ==
  /\ objMem = TRUE /\ objDur = TRUE        \* A was stored and acknowledged earlier
  /\ live = FALSE                          \* ... and is dead (no CAS key names it)
  /\ ledMem = FALSE /\ ledDur = FALSE      \* first apply ever: no COLLECTED yet
  /\ recMem = FALSE /\ recDur = FALSE
  /\ plan = "none" /\ pc = "idle"
  /\ ackAfterPlan = FALSE /\ lostAck = FALSE /\ collected = FALSE
  /\ puts = 0 /\ applies = 0 /\ crashed = FALSE

\* buildPlan: A is listed for removal iff present, plain and not kernel-live.
Listed == objMem /\ ~live

Plan ==
  /\ pc = "idle" /\ applies < MaxApplies
  /\ plan' = IF Listed THEN "listsA" ELSE "empty"
  /\ ackAfterPlan' = FALSE
  /\ UNCHANGED <<objMem, objDur, live, ledMem, ledDur, recMem, recDur, pc,
                 lostAck, collected, puts, applies, crashed>>

\* reclaimApply entry: requires a request; rebuilds the plan and compares hashes.
ApplyStart ==
  /\ pc = "idle" /\ plan # "none" /\ applies < MaxApplies   \* bound (a failed apply keeps its request)
  /\ applies' = applies + 1
  /\ IF (plan = "listsA") = Listed
       THEN pc' = IF plan = "listsA" THEN (IF BrokenOrder THEN "unlink" ELSE "create") ELSE "idle"
       ELSE pc' = "idle"                    \* CAS_MISMATCH, nothing done
  /\ plan' = IF (plan = "listsA") = Listed /\ plan = "listsA" THEN plan ELSE "none"
  /\ UNCHANGED <<objMem, objDur, live, ledMem, ledDur, recMem, recDur,
                 ackAfterPlan, lostAck, collected, puts, crashed>>

Create ==   \* createFile(COLLECTED, truncate=false): entry in the namespace, not durable
  /\ pc = "create"
  /\ ledMem' = TRUE
  /\ pc' = IF SyncLedgerDir /\ (SyncLedgerAlways \/ ~ledMem) THEN "rootsync0" ELSE "record"
           \* exclusive create, only a NEW ledger; follow-up: always
  /\ UNCHANGED <<objMem, objDur, live, ledDur, recMem, recDur, plan, ackAfterPlan,
                 lostAck, collected, puts, applies, crashed>>

RootSync0 == \* fix shape: fsync(root) before the first unlink
  /\ pc = "rootsync0"
  /\ ledDur' = ledMem
  /\ pc' = "record"
  /\ UNCHANGED <<objMem, objDur, live, ledMem, recMem, recDur, plan, ackAfterPlan,
                 lostAck, collected, puts, applies, crashed>>

Record ==   \* writePositionalAll(record)
  /\ pc = "record"
  /\ recMem' = TRUE
  /\ pc' = "recsync"
  /\ UNCHANGED <<objMem, objDur, live, ledMem, ledDur, recDur, plan, ackAfterPlan,
                 lostAck, collected, puts, applies, crashed>>

RecSync ==  \* ledger.sync: file data durable; the entry only if DirEntryWithFile
  /\ pc = "recsync"
  /\ recDur' = recMem
  /\ ledDur' = IF DirEntryWithFile THEN ledMem ELSE ledDur
  /\ pc' = IF BrokenOrder THEN "rootsync" ELSE "unlink"
  /\ UNCHANGED <<objMem, objDur, live, ledMem, recMem, plan, ackAfterPlan,
                 lostAck, collected, puts, applies, crashed>>

Unlink ==
  /\ pc = "unlink"
  /\ objMem' = FALSE
  /\ collected' = TRUE
  /\ lostAck' = (lostAck \/ ackAfterPlan)
  /\ pc' = "shardsync"
  /\ UNCHANGED <<objDur, live, ledMem, ledDur, recMem, recDur, plan, ackAfterPlan,
                 puts, applies, crashed>>

ShardSync ==
  /\ pc = "shardsync"
  /\ objDur' = objMem
  /\ pc' = IF BrokenOrder THEN "create" ELSE "rootsync"
  /\ UNCHANGED <<objMem, live, ledMem, ledDur, recMem, recDur, plan, ackAfterPlan,
                 lostAck, collected, puts, applies, crashed>>

RootSync == \* fsync(root) after the loop, then reclaimForget
  /\ pc = "rootsync"
  /\ ledDur' = ledMem
  /\ pc' = "idle" /\ plan' = "none"
  /\ UNCHANGED <<objMem, objDur, live, ledMem, recMem, recDur, ackAfterPlan,
                 lostAck, collected, puts, applies, crashed>>

\* Embedder, between ABI calls: arena_put of A's bytes. Present -> dedup ack, nothing written.
Put ==
  /\ Embedder /\ pc = "idle" /\ puts < MaxPuts
  /\ puts' = puts + 1
  /\ objMem' = TRUE /\ objDur' = TRUE      \* absent -> write, fsync, rename, dir sync
  /\ collected' = FALSE
  /\ ackAfterPlan' = (plan = "listsA")
  /\ plan' = IF PutRevokes /\ plan = "listsA" THEN "none" ELSE plan
  /\ UNCHANGED <<live, ledMem, ledDur, recMem, recDur, pc, lostAck, applies, crashed>>

\* Embedder names A in a CAS key (only after it holds an ack for A).
Link ==
  /\ Embedder /\ pc = "idle" /\ objMem /\ ~live
  /\ live' = TRUE
  /\ UNCHANGED <<objMem, objDur, ledMem, ledDur, recMem, recDur, plan, pc,
                 ackAfterPlan, lostAck, collected, puts, applies, crashed>>

\* An apply step fails with an error (no power loss): reclaimApply returns before reclaimForget,
\* so the pending request stays; what is in the namespace (ledMem) stays. H-11 follow-up.
FailStep ==
  /\ ApplyFails /\ pc \notin {"idle", "create"}
  /\ pc' = "idle"
  /\ UNCHANGED <<objMem, objDur, live, ledMem, ledDur, recMem, recDur, plan, ackAfterPlan,
                 lostAck, collected, puts, applies, crashed>>

\* Power loss: the namespace and files fall back to their durable state; RAM is gone.
CrashStep ==
  /\ Crash /\ ~crashed
  /\ crashed' = TRUE
  /\ objMem' = objDur /\ ledMem' = ledDur /\ recMem' = recDur
  /\ plan' = "none" /\ pc' = "idle"
  /\ collected' = (collected /\ ~objDur)
  /\ UNCHANGED <<objDur, live, ledDur, recDur, ackAfterPlan, lostAck, puts, applies>>

Next == Plan \/ ApplyStart \/ Create \/ RootSync0 \/ Record \/ RecSync \/ Unlink
        \/ ShardSync \/ RootSync \/ Put \/ Link \/ FailStep \/ CrashStep
        \/ UNCHANGED vars   \* bounded run ends: not a deadlock

Spec == Init /\ [][Next]_vars

\* arena_collected(A) after a restart = ~present /\ record readable from the durable ledger.
\* RS-05 rule: "Each removal appends a collection record ... before the unlink, so ...
\* arena_collected returns 1". Checked on the durable image (what any crash would leave).
CollectedAnswered == (collected /\ ~objDur) => (ledDur /\ recDur)

\* An acknowledged arena_put is never undone by an apply whose plan predates the ack.
AckedNeverCollected == ~lostAck

\* SR-1: a kernel-live object is never removed.
LiveNeverRemoved == live => objMem

TypeOK == pc \in {"idle","create","rootsync0","record","recsync","unlink","shardsync","rootsync"}
=============================================================================
