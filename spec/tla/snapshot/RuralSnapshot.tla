---------------------------- MODULE RuralSnapshot ----------------------------
(***************************************************************************)
(* RS-06 online snapshot vs RS-05 reclamation and crash.                    *)
(* Code: src/grove_abi.zig snapshot():                                      *)
(*   step 1 under e.mutex: barrier, read FORMAT, copy.tree(metadata) at the *)
(*     point, e.snapshots += 1;  unlock                                     *)
(*   step 3 no mutex: copy.tree(arena), copy.tree(.embedder), syncDir      *)
(*   LOCK, FORMAT (exclusive create + fsync), syncDir(dest),                *)
(*   MANIFEST.next + fsync, rename -> MANIFEST, syncDir(dest);             *)
(*   defer: e.snapshots -= 1 under e.mutex.                                 *)
(* reclaimApply (one call under e.mutex): SnapshotInProgress if            *)
(*   e.snapshots > 0, else removes listed objects that are not kernel-live. *)
(* Every copied file is fsynced and every copied directory is fsynced      *)
(* after its contents (SnapshotCopy.tree), so "copied" = durable here.      *)
(*                                                                          *)
(* One object A, live at the start (a CAS key names it). After the point    *)
(* the embedder may move the key away (A becomes kernel-dead) and plan +    *)
(* apply a reclamation of A while the arena copy has not reached it yet.   *)
(*   BrokenCounter  negative control: e.snapshots is raised after the      *)
(*                  unlock (a window between point and counter).           *)
(*   BrokenManifest negative control: MANIFEST published before the arena  *)
(*                  copy.                                                   *)
(***************************************************************************)
EXTENDS Naturals

CONSTANTS BrokenCounter, BrokenManifest, Crash

VARIABLES objA, live, snapshots, pc, pointRefA, copiedA, formatOut, manifest, crashed

vars == <<objA, live, snapshots, pc, pointRefA, copiedA, formatOut, manifest, crashed>>

Init ==
  /\ objA = TRUE /\ live = TRUE
  /\ snapshots = 0 /\ pc = "start"
  /\ pointRefA = FALSE /\ copiedA = FALSE /\ formatOut = FALSE /\ manifest = FALSE
  /\ crashed = FALSE

Point ==       \* step 1, writer excluded
  /\ pc = "start"
  /\ pointRefA' = live
  /\ snapshots' = IF BrokenCounter THEN snapshots ELSE snapshots + 1
  /\ pc' = IF BrokenCounter THEN "count" ELSE (IF BrokenManifest THEN "manifest" ELSE "arena")
  /\ UNCHANGED <<objA, live, copiedA, formatOut, manifest, crashed>>

Count ==       \* BrokenCounter only: the counter after the unlock
  /\ pc = "count"
  /\ snapshots' = snapshots + 1
  /\ pc' = "arena"
  /\ UNCHANGED <<objA, live, pointRefA, copiedA, formatOut, manifest, crashed>>

CopyArena ==   \* no mutex: copies what is there now
  /\ pc = "arena"
  /\ copiedA' = objA
  /\ pc' = IF BrokenManifest THEN "end" ELSE "format"
  /\ UNCHANGED <<objA, live, snapshots, pointRefA, formatOut, manifest, crashed>>

Format ==
  /\ pc = "format"
  /\ formatOut' = TRUE
  /\ pc' = "manifest"
  /\ UNCHANGED <<objA, live, snapshots, pointRefA, copiedA, manifest, crashed>>

Manifest ==
  /\ pc = "manifest"
  /\ manifest' = TRUE
  /\ pc' = IF BrokenManifest THEN "arena" ELSE "end"
  /\ UNCHANGED <<objA, live, snapshots, pointRefA, copiedA, formatOut, crashed>>

End ==         \* defer: counter back down under the mutex
  /\ pc = "end"
  /\ snapshots' = snapshots - 1
  /\ pc' = "done"
  /\ UNCHANGED <<objA, live, pointRefA, copiedA, formatOut, manifest, crashed>>

Unlink ==      \* embedder CAS moves the key away from A (between ABI calls)
  /\ pc # "start" /\ live
  /\ live' = FALSE
  /\ UNCHANGED <<objA, snapshots, pc, pointRefA, copiedA, formatOut, manifest, crashed>>

Reclaim ==     \* plan + apply of [A]; apply is one call under the mutex
  /\ objA /\ ~live /\ snapshots = 0
  /\ objA' = FALSE
  /\ UNCHANGED <<live, snapshots, pc, pointRefA, copiedA, formatOut, manifest, crashed>>

CrashStep ==   \* process dies: the source keeps its durable state, the copy stops
  /\ Crash /\ ~crashed /\ pc \notin {"done"}
  /\ crashed' = TRUE /\ pc' = "done" /\ snapshots' = 0
  /\ UNCHANGED <<objA, live, pointRefA, copiedA, formatOut, manifest>>

Next == Point \/ Count \/ CopyArena \/ Format \/ Manifest \/ End \/ Unlink \/ Reclaim
        \/ CrashStep \/ UNCHANGED vars

Spec == Init /\ [][Next]_vars

\* SN-2: every object reachable at the point from kernel-visible roots is in a published snapshot.
\* SN-4: a published manifest means a complete destination.
SnapshotComplete == manifest => (formatOut /\ (pointRefA => copiedA))
TypeOK == snapshots \in 0..2
=============================================================================
