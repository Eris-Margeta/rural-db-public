------------------------ MODULE RuralVectorManifest -------------------------
EXTENDS Naturals, Sequences, FiniteSets, TLC

\* Canopy vector storage protocol, master spec chapter 21 section 7 (RF-184,
\* D-R57, D-R50): put, seal, derived publish, size-tiered compaction,
\* snapshots, crash at any step and recovery.
\*
\* Abstraction and assumptions (all stated, none hidden):
\* - One vector space. The kernel commit log is one ordered sequence of
\*   commits; the durable cut is a prefix of it (chapter 05 section 2). A put
\*   is one publication (one log entry); a manifest publish and a catalogue
\*   record are ordinary commits in the same log. Every state of `log` is a
\*   COMMIT boundary, so state invariants are checked at every boundary.
\* - Recovery is the kernel's recovery (the durable prefix survives, every
\*   later commit is lost), then: read the current manifest of that prefix and
\*   replay log rows above its sealed_through into the tail. The tail is
\*   therefore a function of the log and is not separate state. Recovery
\*   writes nothing, so crash and recovery are one step (CrashRecover); a
\*   crash is enabled in every state, i.e. at every step of put, seal, derived
\*   publish, compaction and snapshot. AckedNeverLost additionally evaluates,
\*   in every state, what a crash there would recover.
\* - Acknowledgement is batched: one step acknowledges every waiting put the
\*   durable cut covers. The invariants only quantify over acknowledged rows,
\*   so the largest acknowledged set is the strongest case of every order.
\* - Ids are symmetric (SYMMETRY IdSymmetry): no action or invariant tests a
\*   particular id.
\* - A row is (id, seq) where seq is the log position of its put. A later put
\*   of the same id supersedes the earlier row. Tombstones, the dead bitmap,
\*   partitions and row values are not modelled; a row's identity stands for
\*   its stored f32 bits. A row is "kept" when the view holds the same id at
\*   the same or a later seq.
\* - Blobs are arena blobs: written (volatile until synced), synced (survive a
\*   crash), swept. The sweep follows the arena staging rule: a blob may go
\*   only when no current manifest of the live log or of its durable prefix,
\*   no pinned snapshot and no in-flight step references it. Retention beyond
\*   a pin is not modelled (it only keeps blobs longer).
\* - Seal thresholds (tail_seal_rows/bytes) and compaction tiers are
\*   abstracted as nondeterministic choice: any non-empty tail may be sealed,
\*   any FanIn segments of the current manifest may be merged. This is an
\*   over-approximation of the size-tiered policy.
\* - A derived blob (q8, bits, graph) holds no truth row: its bytes are not
\*   the stored f32 bits. Only truth blobs carry rows.
\* - None and NoBlob are model values (absent step, swept or unwritten blob).
\* - One sealer, one compactor, one derived builder, one open snapshot.
\*
\* Finite bounds (from the configuration): Ids, MaxPuts puts in total,
\* manifest generations up to MaxGeneration, blob addresses 1..MaxBlobs
\* (never reused), compaction fan-in FanIn. Constants bound exploration only,
\* not product limits. TLC model checking is not an unbounded proof.
\*
\* Broken switches (one TRUE per broken configuration):
\* - BrokenLostAck: acknowledge a put before the durable cut covers it.
\* - BrokenTwoCurrent: publish a new manifest and retire the old one in two
\*   commits instead of one.
\* - BrokenDerivedTruth: resolve a segment through the derived catalogue and
\*   read the derived blob in place of the truth segment.
CONSTANTS Ids, MaxPuts, MaxGeneration, MaxBlobs, FanIn, None, NoBlob,
          BrokenLostAck, BrokenTwoCurrent, BrokenDerivedTruth
ASSUME /\ Ids # {} /\ MaxPuts \in Nat \ {0} /\ MaxGeneration \in Nat \ {0}
       /\ MaxBlobs \in Nat \ {0} /\ FanIn \in Nat /\ FanIn >= 2
       /\ BrokenLostAck \in BOOLEAN /\ BrokenTwoCurrent \in BOOLEAN
       /\ BrokenDerivedTruth \in BOOLEAN

VARIABLES
  log,       \* kernel commit log (sequence of entries); live state
  durable,   \* durable cut: log[1..durable] survives a crash
  blobs,     \* arena: address -> blob record or NoBlob
  synced,    \* addresses whose bytes are durable
  nextBlob,  \* next fresh address
  seal,      \* in-flight seal or None
  compact,   \* in-flight compaction or None
  build,     \* in-flight derived build or None
  snap,      \* open snapshot or None
  pending,   \* puts appended and not yet acknowledged (client waiting)
  acked,     \* ghost: every acknowledged row; survives crashes
  nPuts      \* ghost: puts issued, bounds the model
vars == <<log, durable, blobs, synced, nextBlob, seal, compact, build,
          snap, pending, acked, nPuts>>

BlobIds == 1..MaxBlobs
Seqs == 0..(MaxPuts + 2 * MaxGeneration + MaxBlobs + 1)
Row == [id : Ids, seq : Seqs]
Manifest == [gen : 0..MaxGeneration, sealed : Seqs, segs : SUBSET BlobIds]
Blob == [kind : {"truth", "derived"}, rows : SUBSET Row, of : BlobIds \cup {0}]
CatRec == [truth : BlobIds, blob : BlobIds]
NoCat == [truth |-> 1, blob |-> 1]

\* One entry per commit. Unused fields carry fixed fillers so that all
\* entries are records of one shape.
PutE(i) == [kind |-> "put", id |-> i, add |-> {}, retire |-> {}, cat |-> NoCat]
PubE(a, r) == [kind |-> "publish", id |-> None,
               add |-> a, retire |-> r, cat |-> NoCat]
CatE(c) == [kind |-> "catalogue", id |-> None,
            add |-> {}, retire |-> {}, cat |-> c]

M0 == [gen |-> 0, sealed |-> 0, segs |-> {}]

\* ---- Reading committed state from a log (live, or its durable prefix) ----

RECURSIVE CurrentAt(_, _)
CurrentAt(L, n) ==
  IF n = 0 THEN {}
  ELSE IF L[n].kind = "publish"
       THEN (CurrentAt(L, n - 1) \ L[n].retire) \cup L[n].add
       ELSE CurrentAt(L, n - 1)
\* Every manifest record the commit state marks current.
CurrentSet(L) == CurrentAt(L, Len(L))
\* The manifest a reader resolves (highest generation among current ones).
Current(L) ==
  IF CurrentSet(L) = {} THEN M0
  ELSE CHOOSE m \in CurrentSet(L) :
         \A o \in CurrentSet(L) : o.gen <= m.gen
Catalogue(L) == {L[n].cat : n \in {k \in 1..Len(L) : L[k].kind = "catalogue"}}
Puts(L) == {[id |-> L[n].id, seq |-> n] : n \in {k \in 1..Len(L) : L[k].kind = "put"}}
\* Recovery and every reader: log rows above sealed_through form the tail.
TailRows(L) == {r \in Puts(L) : r.seq > Current(L).sealed}
DurableLog == SubSeq(log, 1, durable)

BlobRows(b) == IF blobs[b] = NoBlob THEN {} ELSE blobs[b].rows
SegRows(m) == UNION {BlobRows(s) : s \in m.segs}
\* Rows a reader of manifest m sees, tail cut at log position bound.
ViewOf(m, L, bound) ==
  SegRows(m) \cup {r \in Puts(L) : r.seq > m.sealed /\ r.seq <= bound}
LiveView == ViewOf(Current(log), log, Len(log))
\* What recovery yields after a crash now: the durable current manifest's
\* synced segments plus the replayed durable tail.
RecoveredView ==
  LET m == Current(DurableLog)
  IN UNION {IF s \in synced THEN BlobRows(s) ELSE {} : s \in m.segs}
       \cup TailRows(DurableLog)
Kept(a, V) == \E r \in V : r.id = a.id /\ r.seq >= a.seq
\* Superseded inside a row set: a later row of the same id exists.
Newest(R, Against) == {r \in R : ~\E o \in Against : o.id = r.id /\ o.seq > r.seq}

Referenced ==
  UNION {m.segs : m \in CurrentSet(log) \cup CurrentSet(DurableLog)}
    \cup (IF snap = None THEN {} ELSE snap.m.segs)
InFlight ==
  (IF seal = None THEN {} ELSE {seal.blob})
    \cup (IF compact = None THEN {} ELSE {compact.blob})
    \cup (IF build = None THEN {} ELSE {build.blob, build.truth})

\* A reader resolves a segment address to the blob it reads as truth.
Resolve(s) ==
  IF BrokenDerivedTruth /\ \E c \in Catalogue(log) :
       c.truth = s /\ blobs[c.blob] # NoBlob
  THEN (CHOOSE c \in Catalogue(log) : c.truth = s /\ blobs[c.blob] # NoBlob).blob
  ELSE s

Init ==
  /\ log = <<PubE({M0}, {})>> /\ durable = 1
  /\ blobs = [b \in BlobIds |-> NoBlob] /\ synced = {} /\ nextBlob = 1
  /\ seal = None /\ compact = None /\ build = None
  /\ snap = None /\ pending = {} /\ acked = {} /\ nPuts = 0

\* ---- Put: one publication, acknowledged only after the durable cut ----

Put(i) ==
  /\ nPuts < MaxPuts
  /\ log' = Append(log, PutE(i))
  /\ pending' = pending \cup {[id |-> i, seq |-> Len(log) + 1]}
  /\ nPuts' = nPuts + 1
  /\ UNCHANGED <<durable, blobs, synced, nextBlob, seal, compact, build,
                 snap, acked>>
\* Group sync: the durable cut advances to the end of the log.
Sync ==
  /\ durable < Len(log) /\ durable' = Len(log)
  /\ UNCHANGED <<log, blobs, synced, nextBlob, seal, compact, build,
                 snap, pending, acked, nPuts>>
\* Every waiting put the durable cut covers is acknowledged in one step. The
\* safety invariants only quantify over `acked`, so acknowledging the largest
\* eligible set is the strongest case of every individual acknowledgement order.
Eligible == {p \in pending : BrokenLostAck \/ p.seq <= durable}
Ack ==
  /\ Eligible # {}
  /\ acked' = acked \cup Eligible /\ pending' = pending \ Eligible
  /\ UNCHANGED <<log, durable, blobs, synced, nextBlob, seal, compact,
                 build, snap, nPuts>>

\* ---- Manifest publish (shared by seal and compaction) ----
\* Correct: the new manifest and the retirement of the old one are one commit.
\* BrokenTwoCurrent: the add is one commit, the retirement a later one.
PublishEntries(old, new) ==
  IF BrokenTwoCurrent THEN <<PubE({new}, {})>> ELSE <<PubE({new}, {old})>>
AfterPublish(old) ==
  IF BrokenTwoCurrent THEN [stage |-> "retire", old |-> old] ELSE None

\* ---- Seal: write truth blob, sync, publish generation + 1 in one commit ----

SealWrite ==
  /\ seal = None /\ TailRows(log) # {} /\ nextBlob <= MaxBlobs
  /\ Current(log).gen < MaxGeneration
  /\ LET hi == CHOOSE n \in {r.seq : r \in TailRows(log)} :
                 \A r \in TailRows(log) : r.seq <= n
     IN /\ blobs' = [blobs EXCEPT ![nextBlob] =
                      [kind |-> "truth", rows |-> TailRows(log), of |-> 0]]
        /\ seal' = [stage |-> "written", blob |-> nextBlob, hi |-> hi,
                    old |-> M0]
  /\ nextBlob' = nextBlob + 1
  /\ UNCHANGED <<log, durable, synced, compact, build, snap, pending,
                 acked, nPuts>>
SealSync ==
  /\ seal # None /\ seal.stage = "written"
  /\ synced' = synced \cup {seal.blob}
  /\ seal' = [seal EXCEPT !.stage = "synced"]
  /\ UNCHANGED <<log, durable, blobs, nextBlob, compact, build, snap,
                 pending, acked, nPuts>>
SealPublish ==
  /\ seal # None /\ seal.stage = "synced"
  /\ Current(log).gen < MaxGeneration
  /\ LET old == Current(log)
         new == [gen |-> old.gen + 1, sealed |-> seal.hi,
                 segs |-> old.segs \cup {seal.blob}]
     IN /\ log' = log \o PublishEntries(old, new)
        /\ seal' = IF BrokenTwoCurrent
                   THEN [stage |-> "retire", blob |-> seal.blob, hi |-> seal.hi,
                         old |-> old]
                   ELSE None
  /\ UNCHANGED <<durable, blobs, synced, nextBlob, compact, build, snap,
                 pending, acked, nPuts>>
SealRetire ==
  /\ seal # None /\ seal.stage = "retire"
  /\ log' = Append(log, PubE({}, {seal.old}))
  /\ seal' = None
  /\ UNCHANGED <<durable, blobs, synced, nextBlob, compact, build, snap,
                 pending, acked, nPuts>>

\* ---- Size-tiered compaction: merge FanIn segments, swap in one commit ----

CompactWrite(S) ==
  /\ compact = None /\ nextBlob <= MaxBlobs
  /\ S \subseteq Current(log).segs /\ Cardinality(S) = FanIn
  /\ Current(log).gen < MaxGeneration
  /\ \A s \in S : blobs[s] # NoBlob
  \* Superseded rows (a later row of the id in any segment of this
  \* generation) are dropped; nothing is rewritten in place.
  /\ blobs' = [blobs EXCEPT ![nextBlob] =
       [kind |-> "truth", rows |-> Newest(UNION {BlobRows(s) : s \in S},
                                          SegRows(Current(log))), of |-> 0]]
  /\ compact' = [stage |-> "written", blob |-> nextBlob, inputs |-> S,
                 old |-> M0]
  /\ nextBlob' = nextBlob + 1
  /\ UNCHANGED <<log, durable, synced, seal, build, snap, pending,
                 acked, nPuts>>
CompactSync ==
  /\ compact # None /\ compact.stage = "written"
  /\ synced' = synced \cup {compact.blob}
  /\ compact' = [compact EXCEPT !.stage = "synced"]
  /\ UNCHANGED <<log, durable, blobs, nextBlob, seal, build, snap,
                 pending, acked, nPuts>>
CompactPublish ==
  /\ compact # None /\ compact.stage = "synced"
  /\ compact.inputs \subseteq Current(log).segs
  /\ Current(log).gen < MaxGeneration
  /\ LET old == Current(log)
         new == [gen |-> old.gen + 1, sealed |-> old.sealed,
                 segs |-> (old.segs \ compact.inputs) \cup {compact.blob}]
     IN /\ log' = log \o PublishEntries(old, new)
        /\ compact' = IF BrokenTwoCurrent
                      THEN [compact EXCEPT !.stage = "retire", !.old = old]
                      ELSE None
  /\ UNCHANGED <<durable, blobs, synced, nextBlob, seal, build, snap,
                 pending, acked, nPuts>>
CompactRetire ==
  /\ compact # None /\ compact.stage = "retire"
  /\ log' = Append(log, PubE({}, {compact.old}))
  /\ compact' = None
  /\ UNCHANGED <<durable, blobs, synced, nextBlob, seal, build, snap,
                 pending, acked, nPuts>>
\* The inputs left the current manifest (a concurrent swap): drop the output.
CompactAbandon ==
  /\ compact # None /\ compact.stage = "synced"
  /\ ~(compact.inputs \subseteq Current(log).segs)
  /\ compact' = None
  /\ UNCHANGED <<log, durable, blobs, synced, nextBlob, seal, build,
                 snap, pending, acked, nPuts>>

\* ---- Derived build: off the write path, visible once its record commits --

BuildWrite(t) ==
  /\ build = None /\ nextBlob <= MaxBlobs
  /\ t \in Current(log).segs /\ blobs[t] # NoBlob
  /\ ~\E c \in Catalogue(log) : c.truth = t /\ blobs[c.blob] # NoBlob
  /\ blobs' = [blobs EXCEPT ![nextBlob] =
                 [kind |-> "derived", rows |-> {}, of |-> t]]
  /\ build' = [stage |-> "written", blob |-> nextBlob, truth |-> t]
  /\ nextBlob' = nextBlob + 1
  /\ UNCHANGED <<log, durable, synced, seal, compact, snap, pending,
                 acked, nPuts>>
BuildSync ==
  /\ build # None /\ build.stage = "written"
  /\ synced' = synced \cup {build.blob}
  /\ build' = [build EXCEPT !.stage = "synced"]
  /\ UNCHANGED <<log, durable, blobs, nextBlob, seal, compact, snap,
                 pending, acked, nPuts>>
BuildPublish ==
  /\ build # None /\ build.stage = "synced"
  /\ log' = Append(log, CatE([truth |-> build.truth, blob |-> build.blob]))
  /\ build' = None
  /\ UNCHANGED <<durable, blobs, synced, nextBlob, seal, compact, snap,
                 pending, acked, nPuts>>

\* ---- Snapshot: pin one generation and the tail boundary, read segments ---

Pin ==
  /\ snap = None
  /\ LET m == Current(log)
     IN snap' = [m |-> m, bound |-> Len(log), todo |-> m.segs, read |-> {},
                 rows |-> {r \in Puts(log) : r.seq > m.sealed},
                 expect |-> LiveView]
  /\ UNCHANGED <<log, durable, blobs, synced, nextBlob, seal, compact,
                 build, pending, acked, nPuts>>
ReadSegment(s) ==
  /\ snap # None /\ s \in snap.todo
  /\ LET b == Resolve(s)
     IN snap' = [snap EXCEPT !.todo = @ \ {s}, !.read = @ \cup {b},
                             !.rows = @ \cup BlobRows(b)]
  /\ UNCHANGED <<log, durable, blobs, synced, nextBlob, seal, compact,
                 build, pending, acked, nPuts>>
Release ==
  /\ snap # None /\ snap.todo = {} /\ snap' = None
  /\ UNCHANGED <<log, durable, blobs, synced, nextBlob, seal, compact,
                 build, pending, acked, nPuts>>

\* ---- Arena sweep under the staging rule ----

Sweep(b) ==
  /\ blobs[b] # NoBlob
  /\ b \notin Referenced \cup InFlight
  /\ blobs[b].kind = "derived" => blobs[b].of \notin Referenced \cup InFlight
  /\ blobs' = [blobs EXCEPT ![b] = NoBlob] /\ synced' = synced \ {b}
  /\ UNCHANGED <<log, durable, nextBlob, seal, compact, build, snap,
                 pending, acked, nPuts>>

\* ---- Crash at any step, then recovery ----
\* The durable prefix survives; unsynced blob bytes, in-flight steps, the
\* open snapshot and waiting clients are lost. Ghost history survives.
\* Recovery is the kernel's recovery (the durable prefix), then: read the
\* current manifest of that prefix and replay log rows above sealed_through
\* into the tail (TailRows(log) does exactly that). Recovery writes nothing,
\* so a crash during recovery yields the same state again; crash and
\* recovery are therefore one step. A catalogue record whose blob is missing
\* is ignored by every reader (dropped and rebuilt): Resolve and BuildWrite
\* only use present blobs.
CrashRecover ==
  /\ log' = DurableLog
  /\ blobs' = [b \in BlobIds |-> IF b \in synced THEN blobs[b] ELSE NoBlob]
  /\ seal' = None /\ compact' = None /\ build' = None /\ snap' = None
  /\ pending' = {}
  /\ UNCHANGED <<durable, synced, nextBlob, acked, nPuts>>

Next ==
  \/ \E i \in Ids : Put(i)
  \/ Sync
  \/ Ack
  \/ SealWrite \/ SealSync \/ SealPublish \/ SealRetire
  \/ \E S \in SUBSET Current(log).segs : CompactWrite(S)
  \/ CompactSync \/ CompactPublish \/ CompactRetire \/ CompactAbandon
  \/ \E t \in BlobIds : BuildWrite(t)
  \/ BuildSync \/ BuildPublish
  \/ Pin \/ (\E s \in BlobIds : ReadSegment(s)) \/ Release
  \/ \E b \in BlobIds : Sweep(b)
  \/ CrashRecover
Spec == Init /\ [][Next]_vars
\* Ids are interchangeable names: no action or invariant tests a particular
\* id, so TLC may treat permutations of Ids as one state.
IdSymmetry == Permutations(Ids)

\* ---- Invariants ----

TypeOK ==
  /\ durable \in 1..Len(log)
  /\ \A n \in 1..Len(log) : log[n].kind \in {"put", "publish", "catalogue"}
  /\ blobs \in [BlobIds -> Blob \cup {NoBlob}]
  /\ synced \subseteq BlobIds /\ nextBlob \in 1..(MaxBlobs + 1)
  /\ pending \subseteq Row /\ acked \subseteq Row
  /\ nPuts \in 0..MaxPuts
  /\ CurrentSet(log) \subseteq Manifest
  /\ Catalogue(log) \subseteq CatRec

\* VEC-1 section 16.8 and section 7.1: an acknowledged row is never lost.
\* Checked against the state a crash at this boundary would recover, and
\* against the live view.
AckedNeverLost ==
  /\ \A a \in acked : Kept(a, RecoveredView)
  /\ \A a \in acked : Kept(a, LiveView)

\* VEC-1 section 5.2: exactly one manifest per space is current at a COMMIT
\* boundary, in the live log and in its durable prefix (what recovery reads).
OneCurrentManifest ==
  /\ Cardinality(CurrentSet(log)) = 1
  /\ Cardinality(CurrentSet(DurableLog)) = 1

\* VEC-1 sections 7.5 and 16.1: a snapshot sees one consistent generation.
\* Every segment of the pinned manifest still resolves (the pin holds it),
\* every blob read belongs to the pinned manifest, and the completed result
\* is exactly the pinned generation plus the tail up to the pinned boundary,
\* whatever seals, compactions, builds and sweeps ran meanwhile.
SnapshotConsistent ==
  snap # None =>
    /\ \A s \in snap.m.segs : blobs[s] # NoBlob
    /\ snap.read \subseteq snap.m.segs
    /\ snap.todo = {} => snap.rows = snap.expect

\* VEC-1 sections 5.3, 16.1 and D-R50: no derived byte is ever read as truth.
DerivedNeverTruth ==
  snap # None =>
    \A b \in snap.read : blobs[b] # NoBlob /\ blobs[b].kind = "truth"

\* Every current manifest's segments resolve: live ones are present, the
\* durable one's are synced (recovery can read them).
ManifestResolves ==
  /\ \A s \in Current(log).segs : blobs[s] # NoBlob /\ blobs[s].kind = "truth"
  /\ \A s \in Current(DurableLog).segs : s \in synced /\ blobs[s] # NoBlob
=============================================================================
