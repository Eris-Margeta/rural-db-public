---------------------------- MODULE RuralKernel ----------------------------
EXTENDS Naturals, Sequences, FiniteSets, TLC

\* One store / one receipt scope. Durable media survives process failure.
\* Logical identity is explicitly tagged: NoHash and ZeroHash are different.
CONSTANTS Requests, Values, Hashes, NoHash, ZeroHash, NoReceipt,
          MaxCommits, AllowCrashes, BrokenEarlyAck, BrokenZeroSentinel
ASSUME /\ Requests # {} /\ Values # {} /\ ZeroHash \in Hashes
       /\ NoHash \notin Hashes /\ MaxCommits > 0

VARIABLES durable, visible, receipts, pending, phase, acked, retries
vars == <<durable, visible, receipts, pending, phase, acked, retries>>

Logical == Hashes \cup {NoHash}
Entry == [id : Requests, value : Values, logical : Logical,
          sequence : 1..MaxCommits]
Empty == [id |-> CHOOSE r \in Requests : TRUE,
          value |-> CHOOSE v \in Values : TRUE,
          logical |-> NoHash, sequence |-> 0]
Entries(log) == {log[i] : i \in 1..Len(log)}
Ids(log) == {log[i].id : i \in 1..Len(log)}
Find(log, r) == CHOOSE e \in Entries(log) : e.id = r
CanonicalReceipts(log) ==
  [r \in Requests |-> IF r \in Ids(log) THEN Find(log, r) ELSE NoReceipt]
Decode(e) ==
  IF BrokenZeroSentinel /\ e.logical = ZeroHash
  THEN [e EXCEPT !.logical = NoHash] ELSE e
StoredReceipts(log) ==
  [r \in Requests |-> IF r \in Ids(log) THEN Decode(Find(log, r)) ELSE NoReceipt]

Init ==
  /\ durable = <<>> /\ visible = <<>>
  /\ receipts = CanonicalReceipts(<<>>)
  /\ pending = Empty /\ phase = "idle"
  /\ acked = {} /\ retries = {}

Prepare(r, v, h, expected) ==
  /\ phase = "idle" /\ Len(durable) < MaxCommits
  /\ r \notin Ids(durable) /\ expected = Len(visible)
  /\ pending' = [id |-> r, value |-> v, logical |-> h,
                 sequence |-> Len(durable) + 1]
  /\ phase' = "prepared"
  /\ UNCHANGED <<durable, visible, receipts, acked, retries>>

Abort ==
  /\ phase = "prepared" /\ phase' = "idle" /\ pending' = Empty
  /\ UNCHANGED <<durable, visible, receipts, acked, retries>>

AppendBytes ==
  /\ phase = "prepared" /\ phase' = "written"
  /\ UNCHANGED <<durable, visible, receipts, pending, acked, retries>>

Sync ==
  /\ phase = "written" /\ durable' = Append(durable, pending)
  /\ phase' = "synced"
  /\ UNCHANGED <<visible, receipts, pending, acked, retries>>

\* An uncertain sync may have persisted the complete record or no record.
\* It fences further mutation; already-published reads remain representable.
SyncUnknown(persisted) ==
  /\ phase = "written"
  /\ durable' = IF persisted THEN Append(durable, pending) ELSE durable
  /\ phase' = "recovery"
  /\ UNCHANGED <<visible, receipts, pending, acked, retries>>

Publish ==
  /\ phase = "synced"
  /\ visible' = durable /\ receipts' = StoredReceipts(durable)
  /\ phase' = "published"
  /\ UNCHANGED <<durable, pending, acked, retries>>

Finish(delivered) ==
  /\ phase = "published"
  /\ acked' = IF delivered THEN acked \cup {pending} ELSE acked
  /\ phase' = "idle" /\ pending' = Empty
  /\ UNCHANGED <<durable, visible, receipts, retries>>

Retry(r, h, v, n) ==
  /\ phase = "idle" /\ r \in Ids(visible)
  /\ h = receipts[r].logical
  /\ (h # NoHash \/ (v = receipts[r].value /\ n + 1 = receipts[r].sequence))
  /\ retries' = retries \cup {receipts[r]}
  /\ UNCHANGED <<durable, visible, receipts, pending, phase, acked>>

\* Mismatched identity/head rejection changes no authoritative state.
\* An unchanged step in Spec represents rejected calls and idle waiting.
Crash(persisted) ==
  /\ AllowCrashes /\ phase # "down"
  /\ durable' = IF phase = "written" /\ persisted
                 THEN Append(durable, pending) ELSE durable
  /\ phase' = "down" /\ pending' = Empty
  /\ visible' = <<>> /\ receipts' = CanonicalReceipts(<<>>)
  /\ UNCHANGED <<acked, retries>>

Recover ==
  /\ phase \in {"down", "recovery"}
  /\ visible' = durable /\ receipts' = StoredReceipts(durable)
  /\ phase' = "idle" /\ pending' = Empty
  /\ UNCHANGED <<durable, acked, retries>>

EarlyAck ==
  /\ BrokenEarlyAck /\ phase \in {"prepared", "written"}
  /\ acked' = acked \cup {pending}
  /\ UNCHANGED <<durable, visible, receipts, pending, phase, retries>>

Next ==
  \/ \E r \in Requests, v \in Values, h \in Logical, n \in 0..MaxCommits :
       Prepare(r, v, h, n)
  \/ Abort \/ AppendBytes \/ Sync \/ Publish \/ Recover \/ EarlyAck
  \/ \E persisted \in BOOLEAN : Crash(persisted)
  \/ \E persisted \in BOOLEAN : SyncUnknown(persisted)
  \/ \E delivered \in BOOLEAN : Finish(delivered)
  \/ \E r \in Requests, h \in Logical, v \in Values, n \in 0..MaxCommits :
       Retry(r, h, v, n)

Spec == Init /\ [][Next]_vars
\* Check this only in the configuration with process crashes disabled.
LiveSpec == Spec /\ WF_vars(Publish) /\ WF_vars(Recover)

TypeOK ==
  /\ durable \in Seq(Entry) /\ Len(durable) <= MaxCommits
  /\ visible \in Seq(Entry) /\ Len(visible) <= MaxCommits
  /\ receipts \in [Requests -> Entry \cup {NoReceipt}]
  /\ pending \in Entry \cup {Empty}
  /\ phase \in {"idle", "prepared", "written", "synced", "published", "recovery", "down"}
  /\ acked \subseteq Entry /\ retries \subseteq Entry
AckDurable == acked \subseteq Entries(durable)
PublishedPrefix ==
  \E n \in 0..Len(durable) : visible = SubSeq(durable, 1, n)
ConsecutiveSequence == \A i \in 1..Len(durable) : durable[i].sequence = i
OneCommitPerIdentity == Cardinality(Ids(durable)) = Len(durable)
ExactReceiptIdentity == receipts = CanonicalReceipts(visible)
RetryReturnsOriginal == retries \subseteq Entries(durable)
RecoveredBeforeAdmission == phase = "idle" => visible = durable
DurableProgress ==
  \A n \in 1..MaxCommits : (Len(durable) >= n) ~> (Len(visible) >= n)
=============================================================================
