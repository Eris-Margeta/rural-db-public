---------------------------- MODULE RuralMapMove ----------------------------
EXTENDS Integers, FiniteSets
CONSTANTS Nodes, Imported, FirstRoom, MaxWrites, KeepPointer
ASSUME /\ Imported \subseteq Nodes /\ FirstRoom \in Nat \ {0}
       /\ MaxWrites \in Nat /\ KeepPointer \in BOOLEAN

(* The map of node states in src/storage/receipt_log.zig (Format2.states) and
   the write path stage -> commitItems.

   A write looks its node up, reserves one place, then reads the follower flag
   of the state it found. A map without a free place moves: it takes a new
   block and gives the old one back. An address is therefore good only for
   the block it was taken from.

   KeepPointer = TRUE is root-2.5: the write keeps the address and reads the
   flag through it after the reservation. FALSE is the cure: it copies the
   state before the reservation. *)
VARIABLES
    known,   \* nodes in the map, with their follower flag
    room,    \* places of the current block
    block,   \* number of the current block; every move takes the next one
    pc,      \* idle, found, reserved
    node,    \* the node being written
    held,    \* what the write kept: [has, block, flag]; block 0 = a copy
    late,    \* the block the flag was read from after the reservation; 0 = none
    flagged, \* the flag the write goes on with
    writes
vars == <<known, room, block, pc, node, held, late, flagged, writes>>

Nothing == [has |-> FALSE, block |-> 0, flag |-> FALSE]
Known == {k.n : k \in known}
Flag(n) == \E k \in known : k.n = n /\ k.f

Init ==
    /\ known = {} /\ room = FirstRoom /\ block = 1 /\ pc = "idle"
    /\ node \in Nodes /\ held = Nothing /\ late = 0 /\ flagged = FALSE /\ writes = 0

Find(n) ==
    /\ pc = "idle" /\ writes < MaxWrites
    /\ node' = n /\ pc' = "found" /\ writes' = writes + 1 /\ late' = 0
    /\ held' = IF n \in Known
               THEN [has |-> TRUE, block |-> IF KeepPointer THEN block ELSE 0, flag |-> Flag(n)]
               ELSE Nothing
    /\ UNCHANGED <<known, room, block, flagged>>

(* One place is reserved also for a node that is already there: that is why a
   full map moves under a write that adds nothing. *)
Reserve ==
    /\ pc = "found" /\ pc' = "reserved"
    /\ IF Cardinality(known) = room
       THEN room' = 2 * room /\ block' = block + 1
       ELSE UNCHANGED <<room, block>>
    /\ late' = held.block
    /\ flagged' = (node \in Imported \/ (held.has /\ held.flag))
    /\ UNCHANGED <<known, node, held, writes>>

Publish ==
    /\ pc = "reserved" /\ pc' = "idle"
    /\ known' = {k \in known : k.n /= node} \cup {[n |-> node, f |-> flagged]}
    /\ held' = Nothing /\ late' = 0
    /\ UNCHANGED <<room, block, node, flagged, writes>>

Next == (\E n \in Nodes : Find(n)) \/ Reserve \/ Publish
Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ known \subseteq [n : Nodes, f : BOOLEAN] /\ Cardinality(known) = Cardinality(Known)
    /\ room \in Nat /\ block \in Nat /\ pc \in {"idle", "found", "reserved"}
    /\ node \in Nodes /\ late \in 0..block /\ flagged \in BOOLEAN /\ writes \in 0..MaxWrites
RoomForAll == Cardinality(known) <= room
(* The fault: a read from a block that was given back. *)
NoReadFromOldBlock == late \in {0, block}
FlagsRight == \A k \in known : k.f <=> k.n \in Imported
=============================================================================
