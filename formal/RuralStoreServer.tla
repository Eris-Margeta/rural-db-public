-------------------------- MODULE RuralStoreServer --------------------------
EXTENDS Integers, Sequences, FiniteSets
CONSTANTS Clients, Mortal, Servers, Requests, MaxCrashes, MaxDrops, Break
ASSUME /\ Mortal \subseteq Clients /\ Cardinality(Servers) >= 1
       /\ Requests \in Nat /\ MaxCrashes \in Nat /\ MaxDrops \in Nat
       /\ Break \in {"None", "AnswerBeforeMark", "RetryAppliedTwice",
                     "GreedyClientStarves", "TwoOwners", "OldLineKept", "TurnOfConnection"}

(* One process owns the store, many clients send
   it numbered requests over a socket. Here every request appends one row.

   Break = "None" is the design. Every other value changes one place, marked with
   its name. The log below is only what is durable: how a group becomes durable
   is RuralDurableMark. A row is <<client, number>> so that the properties can
   tell rows apart. The server cannot: two clients may write equal bytes, so it
   finds a row again only by the place its journal line names. *)
VARIABLES
    lock,     \* the servers that hold the store; the kernel frees it at a death
    phase,    \* of the owner: down, fill, journal, commit, publish
    log,      \* the durable rows, in order
    group,    \* rows with a place and no sync; lost in a crash
    lines,    \* the synced request journal: [c, n, pos]
    mark,     \* the durable mark the server has published
    sent,     \* per client: newest request sent on this connection
    taken,    \* per client: newest request the server took from this connection
    got,      \* per client: newest request answered; answers come in order
    linked,   \* clients with a connection
    gone,     \* clients that died and never come back
    round,    \* clients served in this round of the queue
    passed,   \* per client: requests of others taken while its own one waits
    crashes, drops
vars == <<lock, phase, log, group, lines, mark, sent, taken, got, linked, gone,
          round, passed, crashes, drops>>

Range(s) == {s[k] : k \in 1..Len(s)}
Waiting(c) == c \in linked /\ taken[c] < sent[c]
(* The places the server knows: synced lines, and the group it holds in memory. *)
Fresh == {[c |-> group[k][1], n |-> group[k][2], pos |-> Len(log) + k] : k \in 1..Len(group)}
Known == lines \cup (IF phase = "publish" THEN {} ELSE Fresh)
Held(c, n) == {l \in Known : l.c = c /\ l.n = n}

Init ==
    /\ lock = {} /\ phase = "down" /\ log = <<>> /\ group = <<>> /\ lines = {}
    /\ mark = 0
    /\ sent = [c \in Clients |-> 0] /\ taken = [c \in Clients |-> 0]
    /\ got = [c \in Clients |-> 0] /\ linked = {} /\ gone = {}
    /\ round = {} /\ passed = [c \in Clients |-> 0]
    /\ crashes = 0 /\ drops = 0

(* Start: first the lock of the store, then the journal. A line above the head
   names a row that did not land. It is struck out, durably, before any new row can
   take that place. "TwoOwners" trusts something else than the lock. *)
Start(s) ==
    /\ s \notin lock
    /\ lock = {} \/ Break = "TwoOwners"
    /\ lock' = lock \cup {s}
    /\ IF lock = {}
       THEN /\ phase' = "fill" /\ mark' = Len(log)
            /\ lines' = IF Break = "OldLineKept" THEN lines
                        ELSE {l \in lines : l.pos <= Len(log)}
       ELSE UNCHANGED <<phase, mark, lines>>
    /\ UNCHANGED <<log, group, sent, taken, got, linked, gone, round, passed, crashes, drops>>

(* A connection starts behind the last answer the client has. What it sent before
   without an answer has an unknown fate, and it is sent again with its old number. *)
Connect(c) ==
    /\ phase /= "down" /\ c \notin linked \cup gone
    /\ linked' = linked \cup {c}
    /\ sent' = [sent EXCEPT ![c] = got[c]] /\ taken' = [taken EXCEPT ![c] = got[c]]
    /\ passed' = [passed EXCEPT ![c] = 0]
    /\ UNCHANGED <<lock, phase, log, group, lines, mark, got, gone, round, crashes, drops>>

Send(c) ==
    /\ c \in linked /\ sent[c] < Requests
    /\ sent' = [sent EXCEPT ![c] = @ + 1]
    /\ UNCHANGED <<lock, phase, log, group, lines, mark, taken, got, linked, gone,
                   round, passed, crashes, drops>>

(* The fair queue: nobody has a second turn while somebody waits for the first. *)
MayTake(c) ==
    \/ c \notin round
    \/ \A d \in Clients : Waiting(d) => d \in round
    \/ Break = "GreedyClientStarves"

(* Take one request. A number the server knows is not applied again: the request
   waits for the row that is already there. *)
Take(c) ==
    /\ phase = "fill" /\ Waiting(c) /\ MayTake(c)
    /\ LET n == taken[c] + 1
       IN group' = IF Held(c, n) /= {} /\ Break /= "RetryAppliedTwice"
                   THEN group ELSE Append(group, <<c, n>>)
    /\ taken' = [taken EXCEPT ![c] = @ + 1]
    /\ round' = IF c \in round THEN {c} ELSE round \cup {c}
    /\ passed' = [d \in Clients |-> IF d /= c /\ Waiting(d) THEN passed[d] + 1 ELSE 0]
    /\ UNCHANGED <<lock, phase, log, lines, mark, sent, got, linked, gone, crashes, drops>>

(* One group at a time. Its lines are written and synced before any of its rows
   goes into the log. *)
CloseGroup ==
    /\ phase = "fill" /\ group /= <<>> /\ phase' = "journal"
    /\ UNCHANGED <<lock, log, group, lines, mark, sent, taken, got, linked, gone,
                   round, passed, crashes, drops>>
SyncJournal ==
    /\ phase = "journal" /\ lines' = lines \cup Fresh /\ phase' = "commit"
    /\ UNCHANGED <<lock, log, group, mark, sent, taken, got, linked, gone, round,
                   passed, crashes, drops>>
Commit ==
    /\ phase = "commit" /\ log' = log \o group /\ group' = <<>> /\ phase' = "publish"
    /\ UNCHANGED <<lock, lines, mark, sent, taken, got, linked, gone, round, passed,
                   crashes, drops>>
Publish ==
    /\ phase = "publish" /\ mark' = Len(log) /\ phase' = "fill"
    /\ UNCHANGED <<lock, log, group, lines, sent, taken, got, linked, gone, round,
                   passed, crashes, drops>>

(* The answer "your row is safe". *)
Answer(c) ==
    /\ phase /= "down" /\ c \in linked /\ got[c] < taken[c]
    /\ \E l \in Held(c, got[c] + 1) : l.pos <= mark \/ Break = "AnswerBeforeMark"
    /\ got' = [got EXCEPT ![c] = @ + 1]
    /\ UNCHANGED <<lock, phase, log, group, lines, mark, sent, taken, linked, gone,
                   round, passed, crashes, drops>>

(* A connection ends, and perhaps its client too. Nothing of it stays in the
   queue; a row already in the group goes on. The turn belongs to the client: with
   "TurnOfConnection" a client that connects again goes before those who wait. *)
Cut(c) ==
    /\ linked' = linked \ {c}
    /\ sent' = [sent EXCEPT ![c] = got[c]] /\ taken' = [taken EXCEPT ![c] = got[c]]
    /\ passed' = [passed EXCEPT ![c] = 0]
    /\ round' = IF Break = "TurnOfConnection" THEN round \ {c} ELSE round
    /\ UNCHANGED <<lock, phase, log, group, lines, mark, got, crashes>>
Drop(c) == c \in linked /\ drops < MaxDrops /\ drops' = drops + 1 /\ gone' = gone /\ Cut(c)
Die(c) == c \in linked \cap Mortal /\ gone' = gone \cup {c} /\ drops' = drops /\ Cut(c)

(* The server dies, or a sync failed and it ends itself. During the journal sync any
   part of the new lines may be on disk; during the commit the rows go into the log
   in order and the log may commit any first part of them by itself. *)
Crash(kept, landed) ==
    /\ phase /= "down" /\ crashes < MaxCrashes /\ crashes' = crashes + 1
    /\ kept \subseteq Fresh /\ (phase /= "journal" => kept = {})
    /\ landed <= Len(group) /\ (phase /= "commit" => landed = 0)
    /\ lines' = lines \cup kept
    /\ log' = log \o SubSeq(group, 1, landed)
    /\ group' = <<>> /\ phase' = "down" /\ lock' = {} /\ mark' = 0
    /\ linked' = {} /\ sent' = got /\ taken' = got
    /\ round' = {} /\ passed' = [c \in Clients |-> 0]
    /\ UNCHANGED <<got, gone, drops>>

ServerStep == CloseGroup \/ SyncJournal \/ Commit \/ Publish
Next ==
    \/ ServerStep
    \/ \E s \in Servers : Start(s)
    \/ \E c \in Clients : Connect(c) \/ Send(c) \/ Take(c) \/ Answer(c) \/ Drop(c) \/ Die(c)
    \/ \E kept \in SUBSET Fresh, landed \in 0..Len(group) : Crash(kept, landed)
Spec == Init /\ [][Next]_vars

(* Nothing is assumed of a client but that a living one connects and sends. *)
Live == Spec /\ WF_vars(ServerStep) /\ WF_vars(\E s \in Servers : Start(s))
             /\ \A c \in Clients : /\ WF_vars(Connect(c)) /\ WF_vars(Send(c))
                                   /\ WF_vars(Take(c)) /\ WF_vars(Answer(c))

TypeOK ==
    /\ lock \subseteq Servers /\ phase \in {"down", "fill", "journal", "commit", "publish"}
    /\ (phase = "down") = (lock = {}) /\ mark <= Len(log)
    /\ linked \cap gone = {} /\ (phase = "down" => linked = {} /\ group = <<>>)
    /\ \A c \in Clients : got[c] <= taken[c] /\ taken[c] <= sent[c] /\ sent[c] <= Requests

(* Whoever was told "safe" has a row on disk, through every crash. *)
NoAnswerBeforeMark == \A c \in Clients : \A n \in 1..got[c] : <<c, n>> \in Range(log)

(* However often a request is sent, it has at most one row. *)
AppliedOnce ==
    LET all == log \o group
    IN \A i, j \in 1..Len(all) : all[i] = all[j] => i = j

(* Two turns of every other client are the longest wait for a turn. *)
NoClientStarves == \A c \in Clients : passed[c] <= 2 * (Cardinality(Clients) - 1)

OneOwner == Cardinality(lock) <= 1

(* With Live: every request of a client that lives is answered in the end. *)
AllAnswered == \A c \in Clients : <>(c \in gone \/ got[c] = Requests)
=============================================================================
