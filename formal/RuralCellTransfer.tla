------------------------- MODULE RuralCellTransfer -------------------------
EXTENDS Naturals, FiniteSets, TLC
CONSTANTS Sources, BrokenFence, BrokenCoverage
VARIABLES sourcePos, receivedPos, messages, active, fences, deleted,
          peers, connected, answer, answered
vars == <<sourcePos, receivedPos, messages, active, fences, deleted,
          peers, connected, answer, answered>>

(* Two independent logical sources, each with one immutable event ID (its
   source ID paired with local ID 1). Revision 1 admits it, revision 2 deletes
   it permanently. Positions and receipts abstract atomic durable storage;
   no crash/fsync, arbitrary content conflict, or network implementation proof.
   A set of retained messages permits arbitrary reordering and repeated
   delivery. Partitions block transport, never source-local writes.
   Peers are sender instances, not logical query membership. Retirement is
   permanent for that instance; bootstrap denotes a fresh reconciled instance.
   Bootstrap atomically drains old-instance messages and installs revision 2.
   This is a required protocol assumption, not a proof of safe physical GC.
   Query membership is the fixed Sources at epoch 1. A terminal query captures
   a required frontier, receiver positions, queried scopes and coverage.
   No global snapshot, event-time completeness or authority/wallet claim. *)
Init ==
    /\ sourcePos = [s \in Sources |-> 0]
    /\ receivedPos = [s \in Sources |-> 0]
    /\ messages = {}
    /\ active = {}
    /\ fences = {}
    /\ deleted = {}
    /\ peers = [s \in Sources |-> "live"]
    /\ connected = Sources
    /\ answered = FALSE
    /\ answer = [epoch |-> 1, membership |-> Sources, scopes |-> Sources,
                  required |-> sourcePos, positions |-> receivedPos,
                  coverage |-> {}, complete |-> FALSE]

LocalWrite(s) ==
    /\ sourcePos[s] < 2
    /\ sourcePos' = [sourcePos EXCEPT ![s] = @ + 1]
    /\ UNCHANGED <<receivedPos, messages, active, fences, deleted,
                   peers, connected, answer, answered>>

Send(s, r) ==
    /\ s \in connected /\ r <= sourcePos[s]
    /\ peers[s] = "live" \/ (peers[s] = "bootstrapped" /\ r = 2)
    /\ messages' = messages \cup {<<s, r>>}
    /\ UNCHANGED <<sourcePos, receivedPos, active, fences, deleted,
                   peers, connected, answer, answered>>

Deliver(s, r) ==
    /\ <<s, r>> \in messages /\ s \in connected
    /\ peers[s] # "retired"
    /\ receivedPos' = [receivedPos EXCEPT ![s] = IF r > @ THEN r ELSE @]
    /\ active' = IF r = 2 THEN active \ {s}
                  ELSE IF s \notin fences THEN active \cup {s} ELSE active
    /\ fences' = IF r = 2 THEN fences \cup {s} ELSE fences
    /\ deleted' = IF r = 2 THEN deleted \cup {s} ELSE deleted
    /\ UNCHANGED <<sourcePos, messages, peers, connected, answer, answered>>

Retire(s) ==
    /\ peers[s] = "live" /\ receivedPos[s] = 2
    /\ peers' = [peers EXCEPT ![s] = "retired"]
    /\ UNCHANGED <<sourcePos, receivedPos, messages, active, fences, deleted,
                   connected, answer, answered>>

CollectFence(s) ==
    /\ s \in fences
    /\ BrokenFence \/ peers[s] = "retired"
    /\ fences' = fences \ {s}
    /\ UNCHANGED <<sourcePos, receivedPos, messages, active, deleted,
                   peers, connected, answer, answered>>

Bootstrap(s) ==
    /\ peers[s] = "retired" /\ s \in connected
    /\ peers' = [peers EXCEPT ![s] = "bootstrapped"]
    /\ messages' = {m \in messages : m[1] # s}
    /\ active' = active \ {s}
    /\ fences' = fences \cup {s}
    /\ UNCHANGED <<sourcePos, receivedPos, deleted, connected, answer, answered>>

ToggleLink(s) ==
    /\ connected' = IF s \in connected THEN connected \ {s}
                     ELSE connected \cup {s}
    /\ UNCHANGED <<sourcePos, receivedPos, messages, active, fences, deleted,
                   peers, answer, answered>>

Query ==
    LET covered == {s \in connected : peers[s] # "retired"}
        enough == covered = Sources /\
                  (\A s \in Sources : receivedPos[s] >= sourcePos[s])
    IN /\ answer' = [epoch |-> 1, membership |-> Sources, scopes |-> Sources,
                       required |-> sourcePos, positions |-> receivedPos,
                       coverage |-> covered,
                       complete |-> BrokenCoverage \/ enough]
       /\ answered' = TRUE
       /\ UNCHANGED <<sourcePos, receivedPos, messages, active, fences,
                      deleted, peers, connected>>

Next == /\ ~answered
        /\ (Query \/ (\E s \in Sources : LocalWrite(s) \/ Retire(s) \/
              CollectFence(s) \/ Bootstrap(s) \/ ToggleLink(s) \/
              (\E r \in 1..2 : Send(s, r) \/ Deliver(s, r))))
Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ sourcePos \in [Sources -> 0..2]
    /\ receivedPos \in [Sources -> 0..2]
    /\ messages \subseteq Sources \X (1..2)
    /\ active \subseteq Sources /\ fences \subseteq Sources
    /\ deleted \subseteq Sources /\ connected \subseteq Sources
    /\ peers \in [Sources -> {"live", "retired", "bootstrapped"}]
    /\ answered \in BOOLEAN
    /\ answer \in [epoch : {1}, membership : {Sources}, scopes : {Sources},
                      required : [Sources -> 0..2],
                      positions : [Sources -> 0..2],
                      coverage : SUBSET Sources, complete : BOOLEAN]
DeletedNeverResurrected == active \intersect deleted = {}
DurablePositions == \A s \in Sources : receivedPos[s] <= sourcePos[s]
StableIdentity == active \subseteq {s \in Sources : receivedPos[s] > 0}
BootstrapReconciles == \A s \in Sources : peers[s] = "bootstrapped" =>
    (receivedPos[s] = 2 /\ s \notin active /\ <<s, 1>> \notin messages)
CompleteRequiresCoverage == answered /\ answer.complete =>
    /\ answer.coverage = answer.membership
    /\ \A s \in answer.membership : answer.positions[s] >= answer.required[s]
=============================================================================
