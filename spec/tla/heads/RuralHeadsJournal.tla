---------------------------- MODULE RuralHeadsJournal ----------------------------
(***************************************************************************)
(* T-06/T-07: RS-02 heads journal (append, fold, torn tail,                *)
(* crash) + RS-03 read-only open vs a live writer + RS-04 change notify.   *)
(*                                                                         *)
(* Code (ABI 1.6):                                                         *)
(*  - src/storage/receipt_log.zig journalAppend (truncate torn tail, pwrite *)
(*    at journal_end, fsync, then in-memory update), unwindAppend          *)
(*    (setLength + fsync, else poisoned), fold (base tmp write+fsync,      *)
(*    rename, dir sync, then journal tmp + rename + dir sync), loadKeys     *)
(*    (heads.bin read, THEN heads.journal read: two separate reads),        *)
(*    loadJournal (torn tail recorded, not truncated at open).             *)
(*  - src/storage/heads_journal.zig replay: gen = 0 or gen > base gen =>   *)
(*    Corrupt; gen < base gen => stale (ignored); seq must be last+1; a bad *)
(*    record is a torn tail only when it is the final one.                 *)
(*  - src/grove_abi.zig mutate()/notifyBump (8-byte pwrite to NOTIFY after  *)
(*    the storage call returns, before the ABI returns; failures counted   *)
(*    in notify_failures and dropped), openRead/refresh (read NOTIFY, then  *)
(*    full reload; no lock, no retry: any inconsistency => Corrupt (10)),   *)
(*    notify_drain (drain inotify, then read NOTIFY).                       *)
(*                                                                         *)
(* Abstraction: one key space, each CAS attempt has a unique id; a store    *)
(* value is the sequence of applied ids (base hist ++ journal records).     *)
(* Page cache c-vars vs durable d-vars per file content and per name.    *)
(* A crash drops the page cache; the writer reopens from durable state.    *)
(* The reader is another process: it reads the page cache and survives a   *)
(* writer crash (power loss for the writer = process kill + lost cache).    *)
(***************************************************************************)
EXTENDS Naturals, Sequences, FiniteSets, TLC

CONSTANTS
    MaxIds,            \* number of CAS attempts
    FoldRecs,          \* fold before an append that would exceed this many records
    MaxGen,            \* highest base generation (bounds folds)
    Checkpoint,        \* writer may fold at rural_grove_checkpoint
    Crash,             \* writer crash / power loss at any step
    SyncFail,          \* fsync of an append may fail (EIO)
    ShortWrite,        \* the record write may be short (torn bytes, error)
    Reader,            \* a read-only handle refreshes concurrently
    ReaderRetry,       \* H-04 FIX: on Corrupt, reader re-reads the pair when heads.bin changed since it was read
    BumpRetry,         \* H-06 FIX: a failed NOTIFY bump is owed and retried (next bump or close)
    ReaderLimit,       \* H-05 FIX: reader replays the journal only up to the committed end the writer published in NOTIFY
    BrokenFoldOrder,   \* control: journal of gen g+1 published before the base
    BrokenNotifyOrder, \* control: NOTIFY bumped before the storage call
    BumpFail           \* the NOTIFY pwrite may fail (counted, dropped)

Gens == 1..MaxGen
Rec(s, i, ok) == [seq |-> s, id |-> i, ok |-> ok]
InSeq(x, s) == \E k \in 1..Len(s) : s[k] = x
Sat(n) == IF n > 2 THEN 2 ELSE n   \* NOTIFY value is advisory (NT-1); saturate to keep the state space finite
Min(S) == CHOOSE m \in S : \A n \in S : m <= n

(* heads_journal.zig replay + receipt_log.zig loadKeys/loadJournal *)
Load(b, jg, recs) ==
    IF jg = 0 \/ jg < b.gen
    THEN [ok |-> TRUE, hist |-> b.hist, live |-> FALSE, torn |-> FALSE, n |-> 0]
    ELSE IF jg > b.gen
    THEN [ok |-> FALSE, hist |-> <<>>, live |-> FALSE, torn |-> FALSE, n |-> 0]
    ELSE LET n   == Len(recs)
             bad == {i \in 1..n : ~recs[i].ok \/ recs[i].seq # i}
             k   == IF bad = {} THEN n ELSE Min(bad) - 1
             tl  == bad # {} /\ k = n - 1 /\ ~recs[n].ok
         IN IF bad # {} /\ ~tl
            THEN [ok |-> FALSE, hist |-> <<>>, live |-> FALSE, torn |-> FALSE, n |-> 0]
            ELSE [ok |-> TRUE, hist |-> b.hist \o [i \in 1..k |-> recs[i].id],
                  live |-> TRUE, torn |-> tl, n |-> k]

VARIABLES
    cBase, dBase,      \* heads.bin binding: [gen, hist] in cache / durable
    cJ, dJ,            \* gen of the journal inode bound to heads.journal (0 = none)
    jC, jD,            \* journal inode contents (records) per gen, cache / durable
    pc, cur, ret, nextId, hgen, live, jend, torn, mem, poisoned,
    acked, refused,    \* ghosts: ids acknowledged / refused with a plain error
    notify, ready,     \* NOTIFY value (cache only, never synced) and inotify readiness
    owe,               \* H-06: the last NOTIFY pwrite failed (grove_abi.zig notify_owed)
    mark,              \* H-05: committed journal [g, n] written with the NOTIFY word (after the fsync)
    rpc, rb, rview, rcorrupt, rseen, rmark

disk   == <<cBase, dBase, cJ, dJ, jC, jD>>
writer == <<pc, cur, ret, nextId, hgen, live, jend, torn, mem, poisoned>>
ghost  == <<acked, refused>>
note   == <<notify, ready, mark, owe>>
reader == <<rpc, rb, rview, rcorrupt, rseen, rmark>>
vars   == <<disk, writer, ghost, note, reader>>

DurLoad   == Load(dBase, dJ, IF dJ = 0 THEN <<>> ELSE jD[dJ])
CacheLoad == Load(cBase, cJ, IF cJ = 0 THEN <<>> ELSE jC[cJ])

Init ==
    /\ cBase = [gen |-> 1, hist |-> <<>>] /\ dBase = cBase
    /\ cJ = 1 /\ dJ = 1
    /\ jC = [g \in Gens |-> <<>>] /\ jD = jC
    /\ pc = "idle" /\ cur = 0 /\ ret = "idle" /\ nextId = 1
    /\ hgen = 1 /\ live = TRUE /\ jend = 0 /\ torn = FALSE /\ mem = <<>> /\ poisoned = FALSE
    /\ acked = {} /\ refused = {}
    /\ notify = 1 /\ ready = TRUE /\ mark = [g |-> 1, n |-> 0] /\ owe = FALSE
    /\ rpc = "idle" /\ rb = cBase /\ rview = <<>> /\ rcorrupt = FALSE /\ rseen = {} /\ rmark = mark

NeedFold == ~live \/ jend + 1 > FoldRecs
\* grove_abi.zig headsCommitted: journal_end moves only after the fsync
Mark == [g |-> hgen, n |-> IF live THEN jend ELSE 0]

(* ---------------- writer: CAS ---------------- *)
CasStart ==
    /\ pc = "idle" /\ ~poisoned /\ nextId <= MaxIds
    /\ (NeedFold => hgen < MaxGen)
    /\ cur' = nextId /\ nextId' = nextId + 1
    /\ IF BrokenNotifyOrder
       THEN notify' = Sat(notify + 1) /\ ready' = TRUE /\ mark' = Mark /\ owe' = FALSE
       ELSE UNCHANGED note
    /\ IF NeedFold
       THEN pc' = (IF BrokenFoldOrder THEN "j4" ELSE "f2") /\ ret' = "cas"
       ELSE pc' = (IF torn THEN "trunc" ELSE "write") /\ ret' = ret
    /\ UNCHANGED <<disk, hgen, live, jend, torn, mem, poisoned, ghost, reader>>

CheckpointStart ==
    /\ Checkpoint /\ pc = "idle" /\ ~poisoned /\ live /\ jend > 0 /\ hgen < MaxGen
    /\ cur' = 0 /\ ret' = "bump"
    /\ pc' = IF BrokenFoldOrder THEN "j4" ELSE "f2"
    /\ IF BrokenNotifyOrder THEN notify' = Sat(notify + 1) /\ ready' = TRUE /\ mark' = Mark /\ owe' = FALSE ELSE UNCHANGED note
    /\ UNCHANGED <<disk, nextId, hgen, live, jend, torn, mem, poisoned, ghost, reader>>

Trunc ==      \* journalAppend: setLength(journal_end) + sync before the write
    /\ pc = "trunc"
    /\ jC' = [jC EXCEPT ![hgen] = SubSeq(jC[hgen], 1, jend)] /\ jD' = jC'
    /\ torn' = FALSE /\ pc' = "write"
    /\ UNCHANGED <<cBase, dBase, cJ, dJ, cur, ret, nextId, hgen, live, jend, mem, poisoned, ghost, note, reader>>

Write ==      \* pwrite at journal_end (page cache); short write leaves torn bytes + error
    /\ pc = "write"
    /\ \/ /\ jC' = [jC EXCEPT ![hgen] = Append(SubSeq(jC[hgen], 1, jend), Rec(jend + 1, cur, TRUE))]
          /\ pc' = "sync"
       \/ /\ ShortWrite
          /\ jC' = [jC EXCEPT ![hgen] = Append(SubSeq(jC[hgen], 1, jend), Rec(jend + 1, cur, FALSE))]
          /\ pc' = "unwind"
    /\ UNCHANGED <<cBase, dBase, cJ, dJ, jD, cur, ret, nextId, hgen, live, jend, torn, mem, poisoned, ghost, note, reader>>

Sync ==
    /\ pc = "sync"
    /\ \/ /\ jD' = [jD EXCEPT ![hgen] = jC[hgen]]
          /\ jend' = jend + 1 /\ mem' = Append(mem, cur) /\ pc' = "bump"
       \/ /\ SyncFail       \* EIO: the bytes may or may not have reached the disk
          /\ jD' \in {jD, [jD EXCEPT ![hgen] = jC[hgen]]}
          /\ pc' = "unwind" /\ UNCHANGED <<jend, mem>>
    /\ UNCHANGED <<cBase, dBase, cJ, dJ, jC, cur, ret, nextId, hgen, live, torn, poisoned, ghost, note, reader>>

Unwind ==     \* unwindAppend: setLength(journal_end) + sync; failure poisons
    /\ pc = "unwind"
    /\ \/ /\ jC' = [jC EXCEPT ![hgen] = SubSeq(jC[hgen], 1, jend)] /\ jD' = jC'
          /\ refused' = refused \cup {cur} /\ UNCHANGED poisoned
       \/ /\ poisoned' = TRUE /\ UNCHANGED <<jC, jD, refused>>
    /\ pc' = "bump" /\ cur' = 0
    /\ UNCHANGED <<cBase, dBase, cJ, dJ, ret, nextId, hgen, live, jend, torn, mem, acked, note, reader>>

Bump ==       \* defer notifyBump, then the ABI returns (acknowledgement)
    /\ pc = "bump"
    /\ IF BrokenNotifyOrder THEN UNCHANGED note
       ELSE \/ notify' = Sat(notify + 1) /\ ready' = TRUE /\ mark' = Mark /\ owe' = FALSE
            \/ BumpFail /\ owe' = TRUE /\ UNCHANGED <<notify, ready, mark>>
    /\ acked' = IF cur # 0 THEN acked \cup {cur} ELSE acked
    /\ pc' = "idle" /\ cur' = 0 /\ ret' = "idle"
    /\ UNCHANGED <<disk, nextId, hgen, live, jend, torn, mem, poisoned, refused, reader>>

Retry ==      \* H-06: an owed bump is written again (rural_grove_close, or the next bump; may fail again)
    /\ BumpRetry /\ owe /\ pc = "idle"
    /\ \/ notify' = Sat(notify + 1) /\ ready' = TRUE /\ mark' = Mark /\ owe' = FALSE
       \/ BumpFail /\ UNCHANGED note
    /\ UNCHANGED <<disk, writer, ghost, reader>>

(* ---------------- writer: fold (receipt_log.zig fold) ---------------- *)
F2 == \* heads.bin.tmp written + fsynced, renamed over heads.bin (not yet dir-synced)
    /\ pc = "f2"
    /\ cBase' = [gen |-> hgen + 1, hist |-> mem]
    /\ pc' = IF BrokenFoldOrder THEN "f3b" ELSE "f3"
    /\ UNCHANGED <<dBase, cJ, dJ, jC, jD, cur, ret, nextId, hgen, live, jend, torn, mem, poisoned, ghost, note, reader>>
F3 == \* dir sync, then heads_gen = g+1, journal_live = false
    /\ pc = "f3"
    /\ dBase' = cBase /\ dJ' = cJ
    /\ hgen' = hgen + 1 /\ live' = FALSE /\ pc' = "f4"
    /\ UNCHANGED <<cBase, cJ, jC, jD, cur, ret, nextId, jend, torn, mem, poisoned, ghost, note, reader>>
F4 == \* heads.journal.tmp: header of gen g+1, fsynced
    /\ pc = "f4"
    /\ jC' = [jC EXCEPT ![hgen] = <<>>] /\ jD' = [jD EXCEPT ![hgen] = <<>>]
    /\ pc' = "f5"
    /\ UNCHANGED <<cBase, dBase, cJ, dJ, cur, ret, nextId, hgen, live, jend, torn, mem, poisoned, ghost, note, reader>>
F5 == \* rename heads.journal.tmp -> heads.journal
    /\ pc = "f5" /\ cJ' = hgen /\ pc' = "f6"
    /\ UNCHANGED <<cBase, dBase, dJ, jC, jD, cur, ret, nextId, hgen, live, jend, torn, mem, poisoned, ghost, note, reader>>
F6 == \* dir sync; journal_live, journal_end = header, seq 0
    /\ pc = "f6"
    /\ dBase' = cBase /\ dJ' = cJ
    /\ live' = TRUE /\ jend' = 0 /\ torn' = FALSE
    /\ pc' = IF ret = "cas" THEN "write" ELSE "bump"
    /\ UNCHANGED <<cBase, cJ, jC, jD, cur, ret, nextId, hgen, mem, poisoned, ghost, note, reader>>

(* Control BrokenFoldOrder: journal gen g+1 is created and published first. *)
J4 == /\ pc = "j4"
      /\ jC' = [jC EXCEPT ![hgen + 1] = <<>>] /\ jD' = [jD EXCEPT ![hgen + 1] = <<>>]
      /\ cJ' = hgen + 1 /\ dJ' = hgen + 1 /\ dBase' = cBase
      /\ pc' = "f2"
      /\ UNCHANGED <<cBase, cur, ret, nextId, hgen, live, jend, torn, mem, poisoned, ghost, note, reader>>
F3b == /\ pc = "f3b"
       /\ dBase' = cBase /\ hgen' = hgen + 1 /\ live' = TRUE /\ jend' = 0 /\ torn' = FALSE
       /\ pc' = IF ret = "cas" THEN "write" ELSE "bump"
       /\ UNCHANGED <<cBase, cJ, dJ, jC, jD, cur, ret, nextId, mem, poisoned, ghost, note, reader>>

(* ---------------- environment ---------------- *)
Writeback == \* the kernel writes back page cache on its own (also torn: a prefix of the last record)
    /\ \E g \in Gens :
         /\ jD[g] # jC[g]
         /\ \/ jD' = [jD EXCEPT ![g] = jC[g]]
            \/ /\ Len(jC[g]) = Len(jD[g]) + 1 /\ jC[g][Len(jC[g])].ok
               /\ jD' = [jD EXCEPT ![g] = Append(SubSeq(jC[g], 1, Len(jC[g]) - 1),
                                                 Rec(jC[g][Len(jC[g])].seq, jC[g][Len(jC[g])].id, FALSE))]
    /\ UNCHANGED <<cBase, dBase, cJ, dJ, jC, writer, ghost, note, reader>>

DirWriteback ==
    /\ (dBase # cBase \/ dJ # cJ) /\ dBase' = cBase /\ dJ' = cJ
    /\ UNCHANGED <<cBase, cJ, jC, jD, writer, ghost, note, reader>>

CrashReopen == \* power loss for the writer: cache lost, reopen from durable state, open bumps NOTIFY
    /\ Crash
    /\ LET L == DurLoad IN
       /\ L.ok
       /\ cBase' = dBase /\ cJ' = dJ /\ jC' = jD
       /\ hgen' = dBase.gen /\ live' = L.live /\ jend' = L.n /\ torn' = L.torn /\ mem' = L.hist
       /\ poisoned' = FALSE /\ pc' = "bump" /\ cur' = 0 /\ ret' = "idle"
    /\ UNCHANGED <<dBase, dJ, jD, nextId, ghost, note, reader>>

(* ---------------- reader: rural_grove_refresh / open_read ---------------- *)
RDrain == \* notify_drain: drain inotify, then read NOTIFY; then refresh
    /\ Reader /\ rpc = "idle"
    /\ ready' = FALSE /\ rpc' = "base"
    /\ rmark' = mark   \* readNotifyView: NOTIFY (generation + committed end) is read first
    /\ UNCHANGED <<disk, writer, ghost, notify, mark, owe, rb, rview, rcorrupt, rseen>>
RBase == \* loadKeys: read heads.bin
    /\ rpc = "base" /\ rb' = cBase /\ rpc' = "journal"
    /\ UNCHANGED <<disk, writer, ghost, note, rview, rcorrupt, rseen, rmark>>
RJournal == \* loadJournal: read heads.journal, replay against the base read before
    /\ rpc = "journal"
    /\ LET recs == IF cJ = 0 THEN <<>> ELSE jC[cJ]
           \* heads_journal.zig committedPrefix (H-05)
           lim  == IF ~ReaderLimit THEN recs
                   ELSE IF cJ = rmark.g THEN SubSeq(recs, 1, Min({rmark.n, Len(recs)})) ELSE <<>>
           L    == Load(rb, cJ, lim) IN
       IF L.ok
       THEN /\ rview' = L.hist /\ rpc' = "idle"
            /\ rseen' = rseen \cup {rview'[k] : k \in 1..Len(rview')}
            /\ UNCHANGED rcorrupt
       ELSE IF ReaderRetry /\ cBase.gen # rb.gen   \* receipt_log.zig loadKeys/baseMoved (H-04 FIXED): heads.bin changed since read
            THEN rpc' = "base" /\ UNCHANGED <<rview, rcorrupt, rseen>>
            ELSE rcorrupt' = TRUE /\ rpc' = "idle" /\ UNCHANGED <<rview, rseen>>
    /\ UNCHANGED <<rb, disk, writer, ghost, note, rmark>>

Next ==
    \/ CasStart \/ CheckpointStart \/ Trunc \/ Write \/ Sync \/ Unwind \/ Bump \/ Retry
    \/ F2 \/ F3 \/ F4 \/ F5 \/ F6 \/ J4 \/ F3b
    \/ Writeback \/ DirWriteback \/ CrashReopen
    \/ RDrain \/ RBase \/ RJournal

Spec == Init /\ [][Next]_vars

(* ---------------- invariants ---------------- *)
\* HJ-5/HJ-7: a crash at any moment leaves a store that opens (no Corrupt verdict).
OpensWithoutCorrupt == DurLoad.ok
\* HJ-5: an acknowledged record is never dropped.
AckedNeverLost == DurLoad.ok => \A i \in acked : InSeq(i, DurLoad.hist)
\* receipt_log.zig unwindAppend contract: plain error = nothing published.
RefusedNeverPublished == DurLoad.ok => \A i \in refused : ~InSeq(i, DurLoad.hist)
\* fold correctness: when idle, memory = what a reopen of the cache would read.
MemoryMatchesStore == (pc = "idle" /\ ~poisoned) => (CacheLoad.ok /\ CacheLoad.hist = mem)
\* RS-03 RO-*: a healthy store never answers a read handle with Corrupt.
ReaderNeverCorrupt == ~rcorrupt
\* RS-03 / PLAN row 7: a value a reader was served is never taken back.
ReaderSeesOnlyStable ==
    \A i \in rseen : i \in acked \/ i = cur \/ InSeq(i, CacheLoad.hist)
\* RS-04 NT-2: no pending wake-up => the reader's view holds every acknowledged CAS.
ReaderNotStale ==
    (Reader /\ rpc = "idle" /\ ~ready /\ ~rcorrupt) => \A i \in acked : InSeq(i, rview)
\* H-06 FIXED: NT-3 forbids failing an acknowledged call, so while a bump is owed the reader may
\* lag (ReaderNotStale keeps that gap as a cex); once the owed bump lands NT-2 holds again.
ReaderNotStaleUnlessOwed ==
    (Reader /\ rpc = "idle" /\ ~ready /\ ~rcorrupt /\ ~owe) => \A i \in acked : InSeq(i, rview)
=============================================================================
