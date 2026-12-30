--------------------------- MODULE RuralUpgradeCopy ---------------------------
(***************************************************************************)
(* RS-09 upgrade-copy vs a writer process and crash.                        *)
(* Code: src/storage/grove_upgrade.zig Codec.copy:                           *)
(*   flock(src/LOCK, exclusive, nonblocking) else LockUnavailable (busy);   *)
(*   read FORMAT; fsck check (must be clean); create dst + fsync(parent);   *)
(*   Walk.dir: every file copied + fsync, every directory fsynced after its *)
(*   contents; LOCK (exclusive create); FORMAT.upgrade write + fsync;       *)
(*   fsync(dst); rename FORMAT.upgrade -> FORMAT; fsync(dst).               *)
(* Writer = rural_grove_open_v1 in another process: holds flock(LOCK) for   *)
(* its lifetime and commits (two data files change together).              *)
(*                                                                          *)
(* POSIX directory semantics: a rename may reach the disk at ANY later      *)
(* moment (environment step), not only at the next fsync(dir); file data   *)
(* is durable only after its fsync.                                         *)
(*   BrokenNoLock       negative control: copy without the source LOCK.     *)
(*   BrokenFormatFirst  negative control: FORMAT published before the walk. *)
(***************************************************************************)
EXTENDS Naturals

CONSTANTS BrokenNoLock, BrokenFormatFirst, Crash, MaxGen

VARIABLES gen, writer, copyLock, pc, d1, d2, dataDur, upDur, fmtMem, fmtDur, crashed

vars == <<gen, writer, copyLock, pc, d1, d2, dataDur, upDur, fmtMem, fmtDur, crashed>>

None == 99

Init ==
  /\ gen = 0 /\ writer = "closed" /\ copyLock = FALSE /\ pc = "start"
  /\ d1 = None /\ d2 = None /\ dataDur = FALSE /\ upDur = FALSE
  /\ fmtMem = FALSE /\ fmtDur = FALSE /\ crashed = FALSE

LockFree == writer = "closed" /\ ~copyLock

WriterOpen ==
  /\ writer = "closed" /\ ~copyLock
  /\ writer' = "open"
  /\ UNCHANGED <<gen, copyLock, pc, d1, d2, dataDur, upDur, fmtMem, fmtDur, crashed>>

WriterCommit ==       \* both source files move to the next generation in one commit
  /\ writer = "open" /\ gen < MaxGen
  /\ gen' = gen + 1
  /\ UNCHANGED <<writer, copyLock, pc, d1, d2, dataDur, upDur, fmtMem, fmtDur, crashed>>

WriterClose ==
  /\ writer = "open"
  /\ writer' = "closed"
  /\ UNCHANGED <<gen, copyLock, pc, d1, d2, dataDur, upDur, fmtMem, fmtDur, crashed>>

Start ==              \* flock(LOCK) or busy; FORMAT/fsck read
  /\ pc = "start"
  /\ IF BrokenNoLock \/ LockFree
       THEN /\ copyLock' = ~BrokenNoLock
            /\ pc' = IF BrokenFormatFirst THEN "lock" ELSE "copy1"
       ELSE /\ pc' = "busy" /\ UNCHANGED copyLock
  /\ UNCHANGED <<gen, writer, d1, d2, dataDur, upDur, fmtMem, fmtDur, crashed>>

Copy1 ==
  /\ pc = "copy1"
  /\ d1' = gen /\ pc' = "copy2"
  /\ UNCHANGED <<gen, writer, copyLock, d2, dataDur, upDur, fmtMem, fmtDur, crashed>>

Copy2 ==              \* second file, then file + directory fsyncs of the walk
  /\ pc = "copy2"
  /\ d2' = gen /\ dataDur' = TRUE
  /\ pc' = IF BrokenFormatFirst THEN "end" ELSE "lock"
  /\ UNCHANGED <<gen, writer, copyLock, d1, upDur, fmtMem, fmtDur, crashed>>

LockAndNext ==        \* LOCK, FORMAT.upgrade write + fsync, fsync(dst)
  /\ pc = "lock"
  /\ upDur' = TRUE /\ pc' = "rename"
  /\ UNCHANGED <<gen, writer, copyLock, d1, d2, dataDur, fmtMem, fmtDur, crashed>>

Rename ==
  /\ pc = "rename"
  /\ fmtMem' = TRUE
  /\ pc' = IF BrokenFormatFirst THEN "copy1" ELSE "end"
  /\ UNCHANGED <<gen, writer, copyLock, d1, d2, dataDur, upDur, fmtDur, crashed>>

RenameReachesDisk ==  \* environment: the rename persists at any moment after it ran
  /\ fmtMem /\ ~fmtDur /\ ~crashed
  /\ fmtDur' = TRUE
  /\ UNCHANGED <<gen, writer, copyLock, pc, d1, d2, dataDur, upDur, fmtMem, crashed>>

End ==                \* final fsync(dst), unlock
  /\ pc = "end"
  /\ fmtDur' = fmtMem /\ copyLock' = FALSE /\ pc' = "done"
  /\ UNCHANGED <<gen, writer, d1, d2, dataDur, upDur, fmtMem, crashed>>

CrashStep ==          \* the copying process dies; the kernel drops its flock
  /\ Crash /\ ~crashed /\ pc \notin {"done", "busy"}
  /\ crashed' = TRUE /\ copyLock' = FALSE /\ pc' = "done"
  /\ fmtMem' = fmtDur
  /\ UNCHANGED <<gen, writer, d1, d2, dataDur, upDur, fmtDur>>

Next == WriterOpen \/ WriterCommit \/ WriterClose \/ Start \/ Copy1 \/ Copy2 \/ LockAndNext
        \/ Rename \/ RenameReachesDisk \/ End \/ CrashStep \/ UNCHANGED vars

Spec == Init /\ [][Next]_vars

\* UC-6 / RS-09 "a killed copy leaves a destination that refuses to open": the destination
\* opens (durable FORMAT) only when every copied file is durable and from ONE source state.
OpensOnlyComplete == fmtDur => (dataDur /\ upDur /\ d1 = d2 /\ d1 # None)

TypeOK == pc \in {"start","busy","copy1","copy2","lock","rename","end","done"}
=============================================================================
