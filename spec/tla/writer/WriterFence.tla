----------------------------- MODULE WriterFence -----------------------------
EXTENDS Naturals, Sequences, FiniteSets

CONSTANT Fault

(* Two independent directories start as raw clones of genesis. Each gets
   at most one fresh writer life. Two client serials, with the payload fixed
   per serial, each cost one unit on certification. Each slot is modeled as
   its ordered history, including the predecessor and replay answer position.
   A usable closure is an explicit action, not inferred from the local slot.
   The witness models a linearizable durable authority, not its transport,
   replication, reconfiguration, or physical storage implementation. *)
Lives == {1, 2}
Serials == {1, 2}
NoOwner == 0
NoDraft == [base |-> <<>>, serial |-> 0]
Live == {"serving", "staged", "certified", "installed"}
Phases == Live \cup {"raw", "checked", "stale", "dead"}
Histories == UNION { [1..n -> Serials] : n \in 0..2 }

VARIABLES certified, owner, local, phase, draft, acknowledged, unsafe
vars == <<certified, owner, local, phase, draft, acknowledged, unsafe>>

Prefix(p, h) == Len(p) <= Len(h) /\ p = SubSeq(h, 1, Len(p))
Members(h) == {h[i] : i \in DOMAIN h}
Charge(h, serial) == Cardinality({i \in DOMAIN h : h[i] = serial})
Receipt(h, serial) == CHOOSE r \in Histories :
    /\ Prefix(r, h)
    /\ Len(r) > 0
    /\ r[Len(r)] = serial
    /\ serial \notin Members(SubSeq(r, 1, Len(r) - 1))

Init ==
    /\ certified = <<>>
    /\ owner = NoOwner
    /\ local = [life \in Lives |-> <<>>]
    /\ phase = [life \in Lives |-> "raw"]
    /\ draft = [life \in Lives |-> NoDraft]
    /\ acknowledged = {}
    /\ unsafe = [boot |-> FALSE, mutation |-> FALSE]

Verify(life) ==
    /\ phase[life] \in {"raw", "checked"}
    /\ Prefix(local[life], certified)
    /\ local' = [local EXCEPT ![life] = certified]
    /\ phase' = [phase EXCEPT ![life] = "checked"]
    /\ UNCHANGED <<certified, owner, draft, acknowledged, unsafe>>

BootReady(life) == phase[life] = "checked" /\ local[life] = certified

Boot(life) ==
    /\ owner = NoOwner
    /\ phase[life] \in {"raw", "checked"}
    /\ \/ BootReady(life)
       \/ Fault = "UncheckedBoot"
       \/ Fault = "StaleBoot" /\ phase[life] = "checked"
    /\ owner' = life
    /\ phase' = [phase EXCEPT ![life] = "serving"]
    /\ unsafe' = [unsafe EXCEPT !.boot = @ \/ ~BootReady(life)]
    /\ UNCHANGED <<certified, local, draft, acknowledged>>

Allowed(life) == owner = life /\ local[life] = certified

(* A stale predecessor can reach the CAS as an already assembled proposal.
   The modeled gate rejects it independently of knowing the caller's life. *)
Stage(life, serial, base) ==
    /\ phase[life] = "serving" \/ (Fault = "StaleMutation" /\ phase[life] = "stale")
    /\ Allowed(life) \/ Fault = "StaleMutation"
    /\ Prefix(base, local[life])
    /\ Len(base) < 2
    /\ Len(certified) < 2
    /\ serial \notin Members(certified) \/ Fault = "RepeatedDebit"
    /\ phase' = [phase EXCEPT ![life] = "staged"]
    /\ draft' = [draft EXCEPT ![life] = [base |-> base, serial |-> serial]]
    /\ unsafe' = [unsafe EXCEPT !.mutation = @ \/ ~Allowed(life)]
    /\ UNCHANGED <<certified, owner, local, acknowledged>>

Decide(life) ==
    /\ phase[life] = "staged"
    /\ Allowed(life)
    /\ draft[life].base = certified \/ Fault = "NoPredecessor"
    /\ certified' = Append(draft[life].base, draft[life].serial)
    /\ phase' = [phase EXCEPT ![life] = "certified"]
    /\ UNCHANGED <<owner, local, draft, acknowledged, unsafe>>

Install(life) ==
    /\ phase[life] = "certified"
    /\ owner = life
    /\ certified = Append(draft[life].base, draft[life].serial)
    /\ local' = [local EXCEPT ![life] = certified]
    /\ phase' = [phase EXCEPT ![life] = "installed"]
    /\ UNCHANGED <<certified, owner, draft, acknowledged, unsafe>>

Ack(life) ==
    /\ phase[life] = "installed"
    /\ Allowed(life)
    /\ acknowledged' = acknowledged \cup {Receipt(local[life], draft[life].serial)}
    /\ phase' = [phase EXCEPT ![life] = "serving"]
    /\ draft' = [draft EXCEPT ![life] = NoDraft]
    /\ UNCHANGED <<certified, owner, local, unsafe>>

EarlyAck(life) ==
    /\ Fault = "EarlyAck"
    /\ phase[life] = "staged"
    /\ Allowed(life)
    /\ acknowledged' = acknowledged \cup {Append(draft[life].base, draft[life].serial)}
    /\ UNCHANGED <<certified, owner, local, phase, draft, unsafe>>

(* A lost hard reply leaves either no certified serial or the exact saved
   receipt. Retrying a certified serial cannot create a fresh charge. *)
Retry(life, serial) ==
    /\ phase[life] = "serving"
    /\ Allowed(life)
    /\ serial \in Members(local[life])
    /\ acknowledged' = acknowledged \cup {Receipt(local[life], serial)}
    /\ UNCHANGED <<certified, owner, local, phase, draft, unsafe>>

(* Crash is enabled before Decide, between Decide and Install, or between
   Install and Ack. It loses the volatile draft, not the selected witness
   or the local slot. Revocation is an independent authority action. *)
Crash(life) ==
    /\ phase[life] \in Live
    /\ phase' = [phase EXCEPT ![life] = "dead"]
    /\ draft' = [draft EXCEPT ![life] = NoDraft]
    /\ UNCHANGED <<certified, owner, local, acknowledged, unsafe>>

Revoke(life) ==
    /\ owner = life
    /\ phase[life] \in Live \cup {"dead"}
    /\ owner' = NoOwner
    /\ phase' = [phase EXCEPT ![life] = IF @ = "dead" THEN @ ELSE "stale"]
    /\ draft' = [draft EXCEPT ![life] = NoDraft]
    /\ UNCHANGED <<certified, local, acknowledged, unsafe>>

Release(life) ==
    /\ phase[life] \in Live \cup {"stale", "dead"}
    /\ owner' = IF owner = life \/ Fault = "StaleRelease" THEN NoOwner ELSE owner
    /\ phase' = [phase EXCEPT ![life] = "dead"]
    /\ draft' = [draft EXCEPT ![life] = NoDraft]
    /\ UNCHANGED <<certified, local, acknowledged, unsafe>>

Next == \E life \in Lives :
    \/ Verify(life)
    \/ Boot(life)
    \/ \E serial \in Serials, base \in Histories : Stage(life, serial, base)
    \/ Decide(life)
    \/ Install(life)
    \/ Ack(life)
    \/ EarlyAck(life)
    \/ \E serial \in Serials : Retry(life, serial)
    \/ Crash(life)
    \/ Revoke(life)
    \/ Release(life)

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ certified \in Histories
    /\ owner \in Lives \cup {NoOwner}
    /\ local \in [Lives -> Histories]
    /\ phase \in [Lives -> Phases]
    /\ draft \in [Lives -> [base: Histories, serial: Serials \cup {0}]]
    /\ acknowledged \in SUBSET Histories
    /\ unsafe \in [boot: BOOLEAN, mutation: BOOLEAN]

(* Prefixes of one certified history agree at every acknowledged position. *)
AcknowledgedHistory == \A h \in acknowledged : Prefix(h, certified)
LocalCutsArePrefixes == \A life \in Lives : Prefix(local[life], certified)
OneChargePerSerial ==
    /\ \A s \in Serials : Charge(certified, s) <= 1
    /\ \A h \in acknowledged : Charge(certified, h[Len(h)]) = 1
VerifiedActivation == ~unsafe.boot
CurrentLifeMutation == ~unsafe.mutation
LiveOwner == \A life \in Lives : phase[life] \in Live => owner = life

=============================================================================
