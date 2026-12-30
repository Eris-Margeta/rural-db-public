--------------------------- MODULE RuralCommitCrash ---------------------------
(***************************************************************************)
(* RURAL store commit + crash/recovery at FILE level (T-01).               *)
(*                                                                         *)
(* Code it abstracts:                                                      *)
(*   src/storage/grove_commit.zig  publishFault / openSlot / select /      *)
(*                                  confirm   (A/B in-place slot overwrite) *)
(*   src/storage/grove_fsck.zig    inspectSlots + "no valid COMMIT slot"   *)
(*   src/storage/receipt_log.zig   loadState (select, confirm unless tail) *)
(*                                                                         *)
(* Unlike formal/RuralSlots.tla (which STARTS from a valid generation-0    *)
(* slot), this model starts from an empty node directory, models file      *)
(* creation as a namespace op that is durable only after fsync(dir), size  *)
(* extension that can persist without data (zero-filled slot), process     *)
(* kill without power loss (page cache survives), and optional Linux       *)
(* fsync-error semantics (failed writeback pages are marked clean).        *)
(*                                                                         *)
(* Crash model = RS-01 (design note RS-01): unsynced file data   *)
(* takes any version since the last fsync, per 512-byte sector; a slot is *)
(* <= 247 bytes, so one sector: it is the old OR the new content, never a *)
(* mix, unless SubSectorTear (weaker devices) is enabled.                  *)
(***************************************************************************)
EXTENDS Integers, FiniteSets

CONSTANTS
  MaxGen,          \* generations the writer may publish
  MaxCrashes,      \* bound on power losses (state space)
  GenesisDurable,  \* TRUE = start from a durable generation-1 slot (RuralSlots' assumption)
  FsyncLies,       \* TRUE = a failed fsync marks pages clean (Linux "fsyncgate")
  SubSectorTear,   \* TRUE = a torn slot overwrite can mix old and new bytes
  BrokenOrder,     \* negative control: publish the slot before syncing frames/pages
  ConfirmRewrite,  \* TRUE = H-02 fix: confirm() rewrites the selected slot bytes before fsync
  ResumeCreation   \* TRUE = H-01 fix: open_v1 on FORMAT.next completes the creation

VARIABLES
  mem,     \* page-cache view of each slot file  (what a live open() reads)
  disk,    \* durable content of each slot file
  nsDur,   \* is the slot's directory entry durable (fsync(dir) done)?
  dirty,   \* does the slot have unwritten-back data?
  dmem,    \* data (frames/index pages) of generation g written
  ddisk,   \* data of generation g durable
  pc,      \* writer / opener program counter
  cur,     \* generation the live process believes is current
  acked,   \* highest generation acknowledged to a client
  served,  \* highest generation a recovered process confirmed and served
  rec,     \* observation recorded by the last Recover step
  tgt,     \* slot file the in-flight publication overwrites
  fmt,     \* store marker: none | next (FORMAT.next only) | renamed (rename not durable) | final
  crashes

vars == <<mem, disk, nsDur, dirty, dmem, ddisk, pc, cur, acked, served, rec, tgt, fmt, crashes>>

Files == {"A", "B"}
Gens == 1..MaxGen
Kinds == {"absent", "empty", "zero", "valid", "garbage"}
S(k, g) == [k |-> k, g |-> g]
Absent == S("absent", 0)
Corrupt == -1
Other(f) == IF f = "A" THEN "B" ELSE "A"
Max(a, b) == IF a >= b THEN a ELSE b

\* grove_commit.zig select(): skip undecodable slots; equal valid generations
\* are Corrupt; something present but nothing valid is Corrupt; both absent
\* is the first publication (null -> generation 0 in loadState).
Valid(v) == {f \in Files : v[f].k = "valid"}
Select(v) ==
  LET vs == Valid(v) IN
  IF \E f, h \in vs : f # h /\ v[f].g = v[h].g THEN Corrupt
  ELSE IF vs = {} THEN (IF \E f \in Files : v[f].k # "absent" THEN Corrupt ELSE 0)
  ELSE CHOOSE g \in {v[f].g : f \in vs} : \A f \in vs : v[f].g <= g
SelFile(v) == CHOOSE f \in Valid(v) : \A h \in Valid(v) : v[h].g <= v[f].g

\* grove_fsck.zig inspectSlots + selection annotation. "fresh" = no slot at
\* all (real fsck says "no valid COMMIT slot" only when the node directory
\* exists; see spec/README.md H-01 note).
Fsck(v) ==
  LET torn == \E f \in Files : v[f].k \in {"empty", "zero"}
      invalid == \E f \in Files : v[f].k = "garbage"
      valid == Valid(v) # {}
  IN IF invalid \/ (torn /\ ~valid) \/ Select(v) = Corrupt THEN "corrupt"
     ELSE IF ~valid THEN "fresh"
     ELSE IF torn THEN "unacknowledged" ELSE "clean"

Init0 == [f \in Files |-> IF GenesisDurable /\ f = "A" THEN S("valid", 1) ELSE Absent]
Init ==
  /\ mem = Init0
  /\ disk = Init0
  /\ nsDur = [f \in Files |-> TRUE]
  /\ dirty = [f \in Files |-> FALSE]
  /\ dmem = [g \in Gens |-> GenesisDurable /\ g = 1]
  /\ ddisk = [g \in Gens |-> GenesisDurable /\ g = 1]
  /\ pc = "idle"
  /\ cur = IF GenesisDurable THEN 1 ELSE 0
  /\ acked = 0
  /\ served = 0
  /\ rec = [sel |-> 0, fsck |-> "none", acked |-> 0, served |-> 0, data |-> TRUE]
  /\ tgt = "A"
  /\ fmt = IF GenesisDurable THEN "final" ELSE "none"
  /\ crashes = 0

Target == IF Select(mem) = 0 THEN "A" ELSE Other(SelFile(mem))

\* Format2.persistBatch: write frames/pages of the next generation.
\* open_v1 on an empty directory: LOCK, FORMAT.next written + fsynced, root
\* fsynced; generation 1 is then published; FORMAT.next -> FORMAT is the
\* creation commit point (strace of open_v1).
CreateStore ==
  /\ pc = "idle" /\ fmt = "none"
  /\ fmt' = "next"
  /\ UNCHANGED <<mem, disk, nsDur, dirty, dmem, ddisk, pc, cur, acked, served, rec, tgt, crashes>>

WriteData ==
  /\ pc = "idle" /\ cur < MaxGen /\ fmt # "none"
  /\ dmem' = [dmem EXCEPT ![cur + 1] = TRUE]
  /\ pc' = IF BrokenOrder THEN "open" ELSE "datasync"
  /\ UNCHANGED <<mem, disk, nsDur, dirty, ddisk, cur, acked, served, rec, tgt, fmt, crashes>>

\* "Caller syncs frames/pages first" (grove_commit.zig publish doc comment).
SyncData ==
  /\ pc = "datasync"
  /\ ddisk' = [g \in Gens |-> ddisk[g] \/ dmem[g]]
  /\ pc' = "open"
  /\ UNCHANGED <<mem, disk, nsDur, dirty, dmem, cur, acked, served, rec, tgt, fmt, crashes>>

\* publishFault: select under the fence, generation check, openSlot. A missing
\* target is created (O_CREAT|O_EXCL): a namespace op, durable after fsync(dir).
OpenSlot ==
  /\ pc = "open"
  /\ IF Select(mem) # cur
       THEN /\ pc' = "poisoned"           \* StaleCheckpoint / Corrupt: handle poisoned
            /\ UNCHANGED <<mem, disk, nsDur, tgt>>
       ELSE /\ pc' = "write"
            /\ tgt' = Target
            /\ IF mem[Target].k = "absent"
                 THEN /\ mem' = [mem EXCEPT ![Target] = S("empty", 0)]
                      /\ disk' = [disk EXCEPT ![Target] = S("empty", 0)]
                      /\ nsDur' = [nsDur EXCEPT ![Target] = FALSE]
                 ELSE UNCHANGED <<mem, disk, nsDur>>
  /\ UNCHANGED <<dirty, dmem, ddisk, cur, acked, served, rec, fmt, crashes>>

\* pwrite(slot bytes, offset 0): in place, no truncate.
WriteSlot ==
  /\ pc = "write"
  /\ mem' = [mem EXCEPT ![tgt] = S("valid", cur + 1)]
  /\ dirty' = [dirty EXCEPT ![tgt] = TRUE]
  /\ pc' = "slotsync"
  /\ UNCHANGED <<disk, nsDur, dmem, ddisk, cur, acked, served, rec, tgt, fmt, crashes>>

\* fsync(slot). Success makes it durable. Failure poisons the handle; with
\* FsyncLies the kernel also drops the dirty state (pages marked clean).
SyncSlot ==
  /\ pc = "slotsync"
  /\ \/ /\ disk' = [f \in Files |-> IF dirty[f] THEN mem[f] ELSE disk[f]]
        /\ dirty' = [f \in Files |-> FALSE]
        /\ pc' = "dirsync"
     \/ /\ pc' = "poisoned"
        /\ UNCHANGED disk
        /\ dirty' = IF FsyncLies THEN [f \in Files |-> FALSE] ELSE dirty
  /\ UNCHANGED <<mem, nsDur, dmem, ddisk, cur, acked, served, rec, tgt, fmt, crashes>>

SyncDir ==
  /\ pc = "dirsync"
  /\ nsDur' = [f \in Files |-> TRUE]
  /\ pc' = "ack"
  /\ UNCHANGED <<mem, disk, dirty, dmem, ddisk, cur, acked, served, rec, tgt, fmt, crashes>>

Ack ==
  /\ pc = "ack" /\ fmt # "next"
  /\ acked' = cur + 1
  /\ cur' = cur + 1
  /\ pc' = "idle"
  /\ UNCHANGED <<mem, disk, nsDur, dirty, dmem, ddisk, served, rec, tgt, fmt, crashes>>

\* Creation: the first publication is acknowledged (open_v1 returns) only
\* after rename(FORMAT.next, FORMAT) + fsync(root).
RenameFormat ==
  /\ pc = "ack" /\ fmt = "next"
  /\ fmt' = "renamed" /\ pc' = "rootsync"
  /\ UNCHANGED <<mem, disk, nsDur, dirty, dmem, ddisk, cur, acked, served, rec, tgt, crashes>>

SyncRoot ==
  /\ pc = "rootsync"
  /\ fmt' = "final" /\ acked' = cur + 1 /\ cur' = cur + 1 /\ pc' = "idle"
  /\ UNCHANGED <<mem, disk, nsDur, dirty, dmem, ddisk, served, rec, tgt, crashes>>

\* Power loss. Per file: unsynced data = old or new (or zero-filled extension
\* of an empty file; or a mix with SubSectorTear); an entry whose create is not
\* yet durable may vanish.
Contents(f) ==
  IF ~dirty[f] THEN {disk[f]}
  ELSE {disk[f], mem[f]}
       \cup (IF disk[f].k = "empty" THEN {S("zero", 0)} ELSE {})
       \cup (IF SubSectorTear /\ disk[f].k = "valid" THEN {S("garbage", 0)} ELSE {})
Images(f) == IF nsDur[f] THEN Contents(f) ELSE Contents(f) \cup {Absent}

Crash ==
  /\ pc \notin {"stuck", "recover"} /\ crashes < MaxCrashes
  /\ \E img \in [Files -> UNION {Images(f) : f \in Files}] :
       /\ \A f \in Files : img[f] \in Images(f)
       /\ disk' = img /\ mem' = img
  /\ \E keep \in SUBSET {g \in Gens : dmem[g] /\ ~ddisk[g]} :
       /\ ddisk' = [g \in Gens |-> ddisk[g] \/ g \in keep]
       /\ dmem' = [g \in Gens |-> ddisk[g] \/ g \in keep]
  /\ nsDur' = [f \in Files |-> TRUE]
  /\ dirty' = [f \in Files |-> FALSE]
  /\ fmt' \in IF fmt = "renamed" THEN {"next", "final"} ELSE {fmt}
  /\ pc' = "recover"
  /\ crashes' = crashes + 1
  /\ UNCHANGED <<cur, acked, served, rec, tgt>>

\* Process dies (SIGKILL / poisoned handle closed); page cache survives.
Kill ==
  /\ pc \notin {"stuck", "recover"}
  /\ pc' = "recover"
  /\ UNCHANGED <<mem, disk, nsDur, dirty, dmem, ddisk, cur, acked, served, rec, tgt, fmt, crashes>>

\* With FsyncLies a clean-but-never-written page can be evicted and re-read.
Evict ==
  /\ FsyncLies
  /\ \E f \in Files :
       /\ ~dirty[f] /\ mem[f] # disk[f] /\ nsDur[f]
       /\ mem' = [mem EXCEPT ![f] = disk[f]]
  /\ UNCHANGED <<disk, nsDur, dirty, dmem, ddisk, pc, cur, acked, served, rec, tgt, fmt, crashes>>

\* loadState: select; Corrupt needs operator repair (rebuildFromFrames requires
\* rebuild_confirmation); otherwise confirm() = fsync(selected) + fsync(dir).
\* FORMAT.next without FORMAT (creation before its commit point). H-01 fix
\*: open_v1 re-runs initialize(): bootstrapShape admits only
\* creation artefacts (+ READERS/NOTIFY and the empty-tree blob), so B is absent
\* and A holds at most generation 1; COMMIT.A is (created and) rewritten as
\* generation 1, whose head is empty (no frames: its data is trivially durable),
\* then rename(FORMAT.next, FORMAT) + fsync(root) acknowledge the store. fsck
\* reports the image "unacknowledged" (interrupted creation) only when it runs
\* the same CreationOnly shape check (grove_bootstrap.zig);
\* acknowledged data beside FORMAT.next is "corrupt" (FsckNeverCorrupt guards it).
\* ResumeCreation = FALSE keeps the first observation (open CORRUPT 10, fsck
\* "unmarked") as a negative control. An empty directory -> creation starts again.
\* bootstrapShape: only creation artefacts; COMMIT.B or a generation > 1 means
\* acknowledged data, which is never adopted as a fresh creation (stays stuck).
CreationOnly(v) == v["B"].k = "absent" /\ (v["A"].k # "valid" \/ v["A"].g = 1)
OpenUncommitted ==
  /\ pc = "recover" /\ fmt \in {"none", "next"}
  /\ rec' = [sel |-> IF fmt = "next" /\ ~(ResumeCreation /\ CreationOnly(mem)) THEN Corrupt ELSE 0,
             fsck |-> IF fmt = "none" THEN "fresh"
                      ELSE IF ~ResumeCreation THEN "unmarked"
                      ELSE IF CreationOnly(mem) THEN "unacknowledged" ELSE "corrupt",
             acked |-> acked, served |-> served, data |-> TRUE]
  /\ IF fmt = "next" /\ ResumeCreation /\ CreationOnly(mem)
       THEN /\ pc' = "write" /\ cur' = 0 /\ tgt' = "A"
            /\ dmem' = [g \in Gens |-> dmem[g] \/ g = 1]
            /\ ddisk' = [g \in Gens |-> ddisk[g] \/ g = 1]
            /\ IF mem["A"].k = "absent"
                 THEN /\ mem' = [mem EXCEPT !["A"] = S("empty", 0)]
                      /\ disk' = [disk EXCEPT !["A"] = S("empty", 0)]
                      /\ nsDur' = [nsDur EXCEPT !["A"] = FALSE]
                 ELSE UNCHANGED <<mem, disk, nsDur>>
       ELSE /\ pc' = IF fmt = "next" THEN "stuck" ELSE "idle"
            /\ UNCHANGED <<mem, disk, nsDur, cur, tgt, dmem, ddisk>>
  /\ UNCHANGED <<dirty, acked, served, fmt, crashes>>

Recover ==
  /\ pc = "recover" /\ fmt \in {"renamed", "final"}
  /\ LET s == Select(mem) IN
     /\ rec' = [sel |-> s, fsck |-> Fsck(mem), acked |-> acked,
                served |-> served, data |-> (s <= 0 \/ ddisk[s])]
     /\ IF s = Corrupt
          THEN /\ pc' = "stuck"
               /\ UNCHANGED <<disk, dirty, nsDur, cur, served, fmt>>
          ELSE /\ pc' = "idle"
               \* open_v1 fsyncs the store root before serving (H-01 fix): a
               \* FORMAT rename that only the page cache held becomes durable.
               /\ fmt' = "final"
               /\ cur' = s
               /\ served' = Max(served, s)
               /\ IF s > 0
                    \* confirm(). Old code: fsync only, which writes nothing when the
                    \* kernel marked a failed writeback clean (FsyncLies). H-02 fix
                    \*: re-read, rewrite the selected bytes (dirty),
                    \* fsync file + dir. If that fsync fails the open fails and
                    \* nothing is served (a stutter: pc stays "recover").
                    THEN /\ disk' = [disk EXCEPT ![SelFile(mem)] = IF dirty[SelFile(mem)] \/ ConfirmRewrite THEN mem[SelFile(mem)] ELSE disk[SelFile(mem)]]
                         /\ dirty' = [dirty EXCEPT ![SelFile(mem)] = FALSE]
                         /\ nsDur' = [f \in Files |-> TRUE]
                    ELSE UNCHANGED <<disk, dirty, nsDur>>
  /\ UNCHANGED <<mem, dmem, ddisk, acked, tgt, crashes>>

Next == CreateStore \/ RenameFormat \/ SyncRoot \/ OpenUncommitted \/ WriteData \/ SyncData \/ OpenSlot \/ WriteSlot \/ SyncSlot \/ SyncDir \/ Ack
        \/ Crash \/ Kill \/ Evict \/ Recover

Spec == Init /\ [][Next]_vars

TypeOK ==
  /\ \A f \in Files : mem[f].k \in Kinds /\ disk[f].k \in Kinds
  /\ cur \in 0..MaxGen /\ acked \in 0..MaxGen /\ served \in 0..MaxGen
  /\ pc \in {"idle", "datasync", "open", "write", "slotsync", "dirsync", "ack",
             "poisoned", "recover", "stuck", "rootsync"}
  /\ fmt \in {"none", "next", "renamed", "final"}

\* PL-3: every crash/kill image opens without manual repair.
OpensWithoutRepair == pc # "stuck"
\* PL-1: an acknowledged generation is never lost.
AckedRecovered == rec.sel = Corrupt \/ rec.sel >= rec.acked
\* PL-4: fsck on a crash image never says corrupt (RS-01 exempts images whose
\* open_v1 was never acknowledged: "unmarked" is not checked here).
FsckNeverCorrupt == rec.fsck # "corrupt"
\* The generation a recovered process serves has durable frames/pages.
SelectedDataDurable == rec.data
\* A generation a recovered process confirmed and served is never taken back.
ServedNeverLost == rec.sel = Corrupt \/ rec.sel >= rec.served
=============================================================================
