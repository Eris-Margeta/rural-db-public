-------------------------- MODULE RuralTransactions --------------------------
EXTENDS Naturals, Sequences, FiniteSets

(*
One authenticated writer and scope, two serials, one key, one stream, one pin
reference, and three units in one grant. Commit 1 binds, appends the first
fact, acquires the pin and spends one unit. Commit 2 tombstones, appends the
second fact, releases the same pin and spends one unit. Each represents one
exact request. The changed-byte retry has the same operation key and digest
as its original and must still conflict. Key compare and expected sequence
are represented by the next serial and its check against the visible cut.

A selected cut stands for the winning slot and its authenticated immutable
roots. Its history also records retirements, which may advance the floor by
one or two serials. The staging step has no visible effects. A barrier
success publishes the whole cut. Indeterminate publication can leave either
whole cut selected, fences the live handle and emits no success. Crash drops
volatile state and replies. Reopen validates the selected cut before using
it. Delivered commit acknowledgments survive outside the store. Retire reply
contents, transport, closure traversal and larger storage are outside this
model. Every trace has at most four decisions and only one staged candidate.
*)
CONSTANTS SplitPublication, EarlyAcknowledgment, RepeatedDebit, DigestOnlyReplay

Serials == 1..2
Cuts == 0..4
InitialGrant == 3
None == <<>>
Decision(kind, n) == [kind |-> kind, serial |-> n]
Reply(tag, n, cut, exact) == <<[tag |-> tag, serial |-> n, cut |-> cut, exact |-> exact]>>
DecisionType == [kind : {"commit", "retire"}, serial : Serials]
ReplyType == [tag : {"ok", "absent", "retired", "conflict"},
              serial : Serials, cut : Cuts, exact : BOOLEAN]
Rows == [version : 0..2, key : {"never", "bound", "tombstone"}, facts : 0..2,
         pin : {"unused", "active", "released"}, replay : [Serials -> Cuts],
         floor : 0..2, free : 0..InitialGrant, spent : 0..InitialGrant]

VARIABLES selected, visible, phase, pending, reply, delivered
vars == <<selected, visible, phase, pending, reply, delivered>>

Positions(log, kind) == {i \in 1..Len(log) : log[i].kind = kind}
SerialCut(log, n) ==
    LET found == {i \in Positions(log, "commit") : log[i].serial = n}
    IN IF found = {} THEN 0 ELSE CHOOSE i \in found : TRUE

Last(log) == Cardinality(Positions(log, "commit"))

Expected(log) ==
    LET retired == Positions(log, "retire")
        serial == Last(log)
        floor == IF retired = {} THEN 0
                 ELSE log[CHOOSE i \in retired : \A j \in retired : j <= i].serial
    IN [version |-> serial,
        key |-> CASE serial = 0 -> "never" [] serial = 1 -> "bound" [] OTHER -> "tombstone",
        facts |-> serial,
        pin |-> CASE serial = 0 -> "unused" [] serial = 1 -> "active" [] OTHER -> "released",
        replay |-> [n \in Serials |-> IF n <= floor THEN 0 ELSE SerialCut(log, n)],
        floor |-> floor,
        free |-> InitialGrant - serial,
        spent |-> serial]

Genesis == [log |-> <<>>, rows |-> Expected(<<>>)]

Init ==
    /\ selected = Genesis
    /\ visible = Genesis
    /\ phase = "ready"
    /\ pending = None
    /\ reply = None
    /\ delivered = {}

Stage(d) ==
    /\ phase = "ready"
    /\ reply = None
    /\ pending' = <<d>>
    /\ phase' = "staged"
    /\ UNCHANGED <<selected, visible, reply, delivered>>

StageCommit(n) ==
    /\ n = Last(visible.log) + 1
    /\ visible.rows.version = n - 1
    /\ visible.rows.facts = n - 1
    /\ visible.rows.free >= 1
    /\ Stage(Decision("commit", n))

StageRetire(n) ==
    /\ visible.rows.floor < n /\ n <= Last(visible.log)
    /\ Stage(Decision("retire", n))

Successor(cut, decision) ==
    LET n == decision.serial
        nextLog == Append(cut.log, decision)
        rows == cut.rows
        nextRows == IF decision.kind = "commit"
                    THEN [rows EXCEPT !.version = @ + 1,
                           !.key = IF n = 1 THEN "bound" ELSE "tombstone",
                           !.facts = IF SplitPublication THEN @ ELSE @ + 1,
                           !.pin = IF n = 1 THEN "active" ELSE "released",
                           !.replay[n] = Len(nextLog), !.free = @ - 1, !.spent = @ + 1]
                    ELSE [rows EXCEPT !.floor = n,
                           !.replay = [s \in Serials |-> IF s <= n THEN 0 ELSE rows.replay[s]]]
    IN [log |-> nextLog, rows |-> nextRows]

Publish ==
    /\ phase = "staged"
    /\ LET d == pending[1]
           next == Successor(visible, d)
       IN /\ selected' = next
          /\ visible' = next
          /\ reply' = IF d.kind = "commit" THEN Reply("ok", d.serial, Len(next.log), TRUE) ELSE None
    /\ phase' = "ready"
    /\ pending' = None
    /\ UNCHANGED delivered

Indeterminate ==
    /\ phase = "staged"
    /\ selected' \in {selected, Successor(visible, pending[1])}
    /\ phase' = "fenced"
    /\ pending' = None
    /\ reply' = None
    /\ UNCHANGED <<visible, delivered>>

EarlyReply ==
    /\ EarlyAcknowledgment
    /\ phase = "staged"
    /\ pending[1].kind = "commit"
    /\ reply = None
    /\ reply' = Reply("ok", pending[1].serial, Len(visible.log) + 1, TRUE)
    /\ UNCHANGED <<selected, visible, phase, pending, delivered>>

\* The matching request covers both Commit replay and Resolve by digest.
\* The changed-byte argument represents only Commit replay, which can still
\* compare the original bytes after the digest matches.
RetryOrResolve(n, exact) ==
    /\ phase = "ready"
    /\ reply = None
    /\ LET rows == visible.rows
           tag == CASE n <= rows.floor -> "retired"
                   [] rows.replay[n] = 0 -> "absent"
                   [] exact \/ DigestOnlyReplay -> "ok"
                   [] OTHER -> "conflict"
           debitAgain == tag = "ok" /\ exact /\ RepeatedDebit /\ rows.free > 0
           result == IF debitAgain
                     THEN [visible EXCEPT !.rows.free = @ - 1, !.rows.spent = @ + 1]
                     ELSE visible
       IN /\ reply' = Reply(tag, n, IF tag = "ok" THEN rows.replay[n] ELSE 0, exact)
          /\ visible' = result
          /\ selected' = result
    /\ UNCHANGED <<phase, pending, delivered>>

LoseReply ==
    /\ reply # None
    /\ reply' = None
    /\ UNCHANGED <<selected, visible, phase, pending, delivered>>

Deliver ==
    /\ reply # None
    /\ LET r == reply[1]
       IN delivered' = IF r.tag = "ok" THEN delivered \cup {r} ELSE delivered
    /\ reply' = None
    /\ UNCHANGED <<selected, visible, phase, pending>>

Crash ==
    /\ phase # "down"
    /\ phase' = "down"
    /\ visible' = Genesis
    /\ pending' = None
    /\ reply' = None
    /\ UNCHANGED <<selected, delivered>>

Reopen ==
    /\ phase = "down"
    /\ LET valid == selected.rows = Expected(selected.log)
       IN /\ phase' = IF valid THEN "ready" ELSE "fenced"
          /\ visible' = IF valid THEN selected ELSE Genesis
    /\ UNCHANGED <<selected, pending, reply, delivered>>

Next ==
    \/ \E n \in Serials :
        StageCommit(n) \/ StageRetire(n) \/ RetryOrResolve(n, TRUE) \/ RetryOrResolve(n, FALSE)
    \/ Publish \/ Indeterminate \/ EarlyReply
    \/ LoseReply \/ Deliver \/ Crash \/ Reopen

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ selected \in [log : Seq(DecisionType), rows : Rows]
    /\ visible \in [log : Seq(DecisionType), rows : Rows]
    /\ Len(selected.log) <= 4 /\ Len(visible.log) <= 4
    /\ phase \in {"ready", "staged", "fenced", "down"}
    /\ pending \in {None} \cup [{1} -> DecisionType]
    /\ reply \in {None} \cup [{1} -> ReplyType]
    /\ delivered \subseteq ReplyType

CutIsAtomic ==
    LET e == Expected(selected.log)
    IN /\ selected.rows.key = e.key /\ selected.rows.version = e.version
       /\ selected.rows.facts = e.facts /\ selected.rows.pin = e.pin
       /\ selected.rows.replay = e.replay /\ selected.rows.floor = e.floor

ReadableCutIsSelected == phase \in {"ready", "staged"} => visible = selected
AtMostOneDebit == selected.rows.spent = Last(selected.log)
Conservation == selected.rows.free + selected.rows.spent = InitialGrant

AcknowledgedDurable ==
    \A r \in delivered : r.cut = SerialCut(selected.log, r.serial) /\ r.cut # 0

ExactReplay ==
    /\ \A r \in delivered : r.exact
    /\ IF reply = None THEN TRUE ELSE reply[1].tag = "ok" => reply[1].exact

RetiredNeverReplayed ==
    IF reply = None THEN TRUE ELSE reply[1].tag = "ok" => reply[1].serial > selected.rows.floor

ReplyAtSelectedCut ==
    IF reply = None \/ phase # "ready" THEN TRUE
    ELSE LET r == reply[1]
             cut == SerialCut(selected.log, r.serial)
         IN CASE r.serial <= selected.rows.floor -> r.tag = "retired" /\ r.cut = 0
              [] cut = 0 -> r.tag = "absent" /\ r.cut = 0
              [] r.exact -> r.tag = "ok" /\ r.cut = cut
              [] OTHER -> r.tag = "conflict" /\ r.cut = 0

SerialsAreContiguous ==
    LET commits == Positions(selected.log, "commit")
    IN \A i \in commits : selected.log[i].serial = Cardinality({j \in commits : j <= i})
=============================================================================
