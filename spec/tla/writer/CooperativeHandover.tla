-------------------------- MODULE CooperativeHandover --------------------------
EXTENDS Naturals, Sequences, FiniteSets

CONSTANT Fault

(* One cooperative move between independent copies, with one old and one new
   value publication. The witness assignment, certified decision history and
   each local cut survive crashes. A local cut denotes a verified prefix of
   that history. Signatures and closure verification are abstract guards; the
   aliased seal denotes any independently rejected, same-index predecessor.
   WriterFence.tla separately bounds per-life exclusivity and stale release. *)
Old == 1
Nominee == 2
Nodes == {Old, Nominee}
Ops == {"oldWrite", "seal", "accept", "newWrite"}
Writes == {"oldWrite", "newWrite"}
Slots == 0..4
NoSeal == <<0, "none">>
SealAddresses == {<<i, tag>> : i \in 1..4, tag \in {"exact", "other"}}
Entries == [op: Ops, actor: Nodes, assigned: Nodes, binding: SealAddresses \cup {NoSeal},
            value: 0..2, generation: 1..3, epoch: 1..2]
Replies == [op: Ops, index: 1..4, actor: Nodes]

VARIABLES history, assigned, assignmentCut, local, online, offer, replies
vars == <<history, assigned, assignmentCut, local, online, offer, replies>>

Has(h, op) == \E i \in DOMAIN h : h[i].op = op
Position(h, op) == CHOOSE i \in DOMAIN h : h[i].op = op
Home(h) == IF Has(h, "accept") THEN h[Position(h, "accept")].actor ELSE Old
Sealed(h) == Has(h, "seal") /\ ~Has(h, "accept")
SealOf(h) == <<Position(h, "seal"), "exact">>
Saved(h, op) == [op |-> op, index |-> Position(h, op), actor |-> h[Position(h, op)].actor]
Visible(node) == node \in online /\ node = assigned /\ local[node] = Len(history)
WriteAllowed(node) == Visible(node) /\ node = Home(history)
Before(h, i) == SubSeq(h, 1, i - 1)
Value(h) == IF Len(h) = 0 THEN 0 ELSE h[Len(h)].value
Generation(h) == IF Len(h) = 0 THEN 1 ELSE h[Len(h)].generation
Epoch(h) == IF Len(h) = 0 THEN 1 ELSE h[Len(h)].epoch

Entry(op, node, binding, value) ==
    [op |-> op, actor |-> node, assigned |-> assigned, binding |-> binding, value |-> value,
     generation |-> Generation(history) + (IF op \in Writes THEN 1 ELSE 0),
     epoch |-> Epoch(history) + (IF op = "accept" THEN 1 ELSE 0)]

Init ==
    /\ history = <<>>
    /\ assigned = Old
    /\ assignmentCut = 0
    /\ local = [node \in Nodes |-> 0]
    /\ online = {Old}
    /\ offer = NoSeal
    /\ replies = {}

(* The current witness serializes every durable append. No reply is implied
   by updating this independent cut, even if the caller learns the result. *)
Write(node, op) ==
    /\ op \in Writes /\ ~Has(history, op)
    /\ op = IF node = Old THEN "oldWrite" ELSE "newWrite"
    /\ node \in online
    /\ WriteAllowed(node) \/ Fault = "StaleWriter"
    /\ ~Sealed(history) \/ Fault = "IgnoreSeal"
    /\ history' = Append(history, Entry(op, node, NoSeal, node))
    /\ UNCHANGED <<assigned, assignmentCut, local, online, offer, replies>>

Seal ==
    /\ ~Has(history, "seal")
    /\ WriteAllowed(Old)
    /\ history' = Append(history, Entry("seal", Old, NoSeal, Value(history)))
    /\ UNCHANGED <<assigned, assignmentCut, local, online, offer, replies>>

(* Signing follows both witness certification and installation of the seal.
   The signed offer remains usable after a lost response or source crash. *)
MakeOffer ==
    /\ Sealed(history)
    /\ Visible(Old)
    /\ offer = NoSeal
    /\ offer' = SealOf(history)
    /\ UNCHANGED <<history, assigned, assignmentCut, local, online, replies>>

Install(node) ==
    /\ node \in online /\ node = assigned
    /\ local[node] < Len(history)
    /\ local' = [local EXCEPT ![node] = Len(history)]
    /\ UNCHANGED <<history, assigned, assignmentCut, online, offer, replies>>

CatchUp(node) ==
    /\ node \notin online
    /\ node = assigned \/ (node = Nominee /\ Sealed(history) /\ offer = SealOf(history))
    /\ local[node] < Len(history)
    /\ local' = [local EXCEPT ![node] = Len(history)]
    /\ UNCHANGED <<history, assigned, assignmentCut, online, offer, replies>>

Reassign ==
    /\ assigned = Old
    /\ Sealed(history)
    /\ offer = SealOf(history)
    /\ local[Nominee] = Len(history) \/ Fault = "UncheckedReassign"
    /\ assigned' = Nominee
    /\ assignmentCut' = local[Nominee]
    /\ UNCHANGED <<history, local, online, offer, replies>>

(* While sealed, the newly assigned life may replay existing receipts but
   can only append the exact acceptance. Knowing the witness owner alone
   is insufficient. Here `binding` is the proposed signed offer's seal ID. *)
Accept(node, binding) ==
    /\ Sealed(history)
    /\ offer = SealOf(history)
    /\ Visible(node)
    /\ node = Nominee \/ Fault = "WrongRecipient"
    /\ binding = offer \/ Fault = "WrongPredecessor"
    /\ history' = Append(history, Entry("accept", node, binding, IF Fault = "WrongValue" THEN 2 ELSE Value(history)))
    /\ UNCHANGED <<assigned, assignmentCut, local, online, offer, replies>>

(* Acknowledgment can be lost simply by never taking this action before a
   crash. On retry the selected prefix contains the original receipt. *)
Reply(node, op) ==
    /\ Visible(node)
    /\ Has(history, op)
    /\ replies' = replies \cup {IF Fault = "WrongReplay" /\ op = "oldWrite" /\ Has(history, "accept")
                                 THEN [op |-> op, index |-> Len(history), actor |-> node]
                                 ELSE Saved(history, op)}
    /\ UNCHANGED <<history, assigned, assignmentCut, local, online, offer>>

EarlyReply(node) ==
    /\ Fault = "EarlyReply"
    /\ node \in online /\ node = assigned
    /\ Len(history) > 0 /\ local[node] < Len(history)
    /\ replies' = replies \cup {Saved(history, history[Len(history)].op)}
    /\ UNCHANGED <<history, assigned, assignmentCut, local, online, offer>>

Crash(node) ==
    /\ node \in online
    /\ online' = online \ {node}
    /\ UNCHANGED <<history, assigned, assignmentCut, local, offer, replies>>

Reopen(node) ==
    /\ node \notin online /\ node = assigned
    /\ local[node] = Len(history)
    /\ online' = online \cup {node}
    /\ UNCHANGED <<history, assigned, assignmentCut, local, offer, replies>>

Next ==
    \/ Seal
    \/ MakeOffer
    \/ Reassign
    \/ \E node \in Nodes :
        \/ \E op \in Writes : Write(node, op)
        \/ Install(node)
        \/ CatchUp(node)
        \/ \E binding \in SealAddresses : Accept(node, binding)
        \/ \E op \in Ops : Reply(node, op)
        \/ EarlyReply(node)
        \/ Crash(node)
        \/ Reopen(node)

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ history \in Seq(Entries) /\ Len(history) \in Slots
    /\ assigned \in Nodes
    /\ assignmentCut \in Slots
    /\ local \in [Nodes -> Slots]
    /\ online \subseteq Nodes
    /\ offer \in SealAddresses \cup {NoSeal}
    /\ replies \subseteq Replies

SealIsFinal == \A i \in DOMAIN history :
    (history[i].op = "seal" /\ i < Len(history)) => history[i + 1].op = "accept"
AcceptanceBound == \A i \in DOMAIN history : history[i].op = "accept" =>
    /\ i > 1
    /\ history[i - 1].op = "seal"
    /\ history[i].binding = <<i - 1, "exact">>
    /\ history[i].actor = Nominee
    /\ history[i].assigned = Nominee
ReassignmentVerified == assigned = Nominee =>
    /\ Has(history, "seal")
    /\ assignmentCut = Position(history, "seal")
    /\ offer = SealOf(history)
PreservedCut == \A i \in DOMAIN history : history[i].op \in {"seal", "accept"} =>
    /\ history[i].value = Value(Before(history, i))
    /\ history[i].generation = Generation(Before(history, i))
    /\ history[i].epoch = Epoch(Before(history, i)) + (IF history[i].op = "accept" THEN 1 ELSE 0)
HomeAuthority == \A i \in DOMAIN history : history[i].op \in Writes =>
    /\ history[i].actor = Home(Before(history, i))
    /\ history[i].actor = history[i].assigned
UniqueDecisions == \A op \in Ops : Cardinality({i \in DOMAIN history : history[i].op = op}) <= 1
ExactReplay == \A reply \in replies : Has(history, reply.op) /\ reply = Saved(history, reply.op)
AcknowledgedInstalled == \A reply \in replies : \E node \in Nodes : local[node] >= reply.index
LocalCutsAreCertified == \A node \in Nodes : local[node] <= Len(history)

=============================================================================
