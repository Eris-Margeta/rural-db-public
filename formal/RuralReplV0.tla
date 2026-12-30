------------------------------ MODULE RuralReplV0 ------------------------------
(* Rural replication v0: pull-based shipping of ONE receipt log (one node id N).
   Abstraction: a log is a sequence of record values. A record's hash chains over its
   whole prefix, so "same hash at seq k" == "same prefix of length k". The model never
   compares who authored a record (the real chain does not either, SPEC 4 importSegment).
   Stores: Writers append locally; the others only receive (bootstrap by snapshot, then
   catch-up by log_import of a fetched segment).
   Constants switch on the failure modes:
     Writers   one writer = the intended contract; two = the intended counterexample
     MaxRestore > 0 lets a writer be restored from an older backup and keep appending
                (the realistic way a second writer on one node id appears). *)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS Stores, Writers, Values, MaxLen, MaxCrash, MaxRestore
ASSUME Writers \subseteq Stores /\ Writers # {} /\ Values # {}
Followers == Stores \ Writers
None == [pre |-> <<>>, seg |-> <<>>, none |-> TRUE]

VARIABLES log,        \* log[s]: the receipt log of node N on store s
          booted,     \* booted[f]: follower was opened from a snapshot
          pending,    \* pending[f]: fetched but not yet imported segment, or None
          conflict,   \* conflict[f]: a log_import returned CHAIN_BROKEN on f
          acked,      \* acked[f]: highest head returned by a successful import (ghost)
          crashes, restores
vars == <<log, booted, pending, conflict, acked, crashes, restores>>

Sub(q, a, b) == IF b < a THEN <<>> ELSE [i \in 1..(b - a + 1) |-> q[a + i - 1]]
Min2(a, b) == IF a <= b THEN a ELSE b
Pre(s, n) == Sub(log[s], 1, Min2(n, Len(log[s])))
IsPrefix(a, b) == Len(a) <= Len(b) /\ Sub(b, 1, Len(a)) = a
Comparable(a, b) == IsPrefix(a, b) \/ IsPrefix(b, a)
Max2(a, b) == IF a >= b THEN a ELSE b

Init == /\ log = [s \in Stores |-> <<>>]
        /\ booted = [f \in Stores |-> FALSE]
        /\ pending = [s \in Stores |-> None]
        /\ conflict = [s \in Stores |-> FALSE]
        /\ acked = [s \in Stores |-> 0]
        /\ crashes = 0 /\ restores = 0

\* log_append on the writer's own store
WAppend(w, v) == /\ w \in Writers /\ Len(log[w]) < MaxLen
                /\ log' = [log EXCEPT ![w] = Append(@, v)]
                /\ UNCHANGED <<booted, pending, conflict, acked, crashes, restores>>

\* snapshot (RS-06) of a source taken at one consistent point, installed on an empty follower
Bootstrap(f, s) == /\ f \in Followers /\ ~booted[f] /\ log[f] = <<>> /\ s # f
                   /\ log' = [log EXCEPT ![f] = log[s]]
                   /\ booted' = [booted EXCEPT ![f] = TRUE]
                   /\ acked' = [acked EXCEPT ![f] = Len(log[s])]
                   /\ UNCHANGED <<pending, conflict, crashes, restores>>

\* log_head(f) then log_read(s, from = head+1): segment plus the prefix it chains from
Fetch(f, s) == /\ f \in Followers /\ s # f /\ pending[f].none
               /\ pending' = [pending EXCEPT ![f] =
                    [pre |-> Pre(s, Len(log[f])), seg |-> Sub(log[s], Len(log[f]) + 1, Len(log[s])), none |-> FALSE]]
               /\ UNCHANGED <<log, booted, conflict, acked, crashes, restores>>

\* log_import: only the chain is checked. Overlap must equal byte for byte, the rest must
\* extend the head, a gap or a different prefix is CHAIN_BROKEN and nothing is appended.
Import(f) == /\ ~pending[f].none
             /\ LET p == pending[f]
                    m == p.pre \o p.seg
                    ok == IsPrefix(p.pre, log[f]) /\ Comparable(m, log[f])
                IN IF ok
                   THEN /\ log' = [log EXCEPT ![f] = IF Len(m) > Len(@) THEN m ELSE @]
                        /\ acked' = [acked EXCEPT ![f] = Max2(@, Len(IF Len(m) > Len(log[f]) THEN m ELSE log[f]))]
                        /\ UNCHANGED conflict
                   ELSE /\ conflict' = [conflict EXCEPT ![f] = TRUE]
                        /\ UNCHANGED <<log, acked>>
             /\ pending' = [pending EXCEPT ![f] = None]
             /\ UNCHANGED <<booted, crashes, restores>>

\* process crash on a follower: only the in-memory fetch is lost, the log is durable
Crash(f) == /\ f \in Followers /\ crashes < MaxCrash /\ ~pending[f].none
            /\ pending' = [pending EXCEPT ![f] = None]
            /\ crashes' = crashes + 1
            /\ UNCHANGED <<log, booted, conflict, acked, restores>>

\* writer restored from an older backup (loses a suffix followers may already hold)
Restore(w) == /\ w \in Writers /\ restores < MaxRestore /\ Len(log[w]) > 0
              /\ \E n \in 0..(Len(log[w]) - 1) : log' = [log EXCEPT ![w] = Sub(@, 1, n)]
              /\ restores' = restores + 1
              /\ UNCHANGED <<booted, pending, conflict, acked, crashes>>

Next == \/ \E w \in Writers, v \in Values : WAppend(w, v)
        \/ \E f \in Followers, s \in Stores : Bootstrap(f, s) \/ Fetch(f, s)
        \/ \E f \in Followers : Import(f) \/ Crash(f)
        \/ \E w \in Writers : Restore(w)

Spec == Init /\ [][Next]_vars
LiveSpec == /\ Spec
            /\ \A g \in Followers : WF_vars(Import(g))
            /\ \A h \in Followers, t \in Stores : SF_vars(Fetch(h, t))

TypeOK == /\ \A s \in Stores : Len(log[s]) <= MaxLen /\ log[s] \in Seq(Values)
          /\ \A s \in Stores : conflict[s] \in BOOLEAN /\ acked[s] \in 0..MaxLen

\* SAFETY. No two stores ever hold different records at the same seq of node N.
SingleHistory == \A s, t \in Stores : Comparable(log[s], log[t])
\* What readers see: no two followers ever hold different records at one seq.
FollowersAgree == \A f, g \in Followers : Comparable(log[f], log[g])
\* Single writer, no restore: a follower is always a prefix of the writer (never ahead).
FollowerIsPrefix == \A f \in Followers, w \in Writers : IsPrefix(log[f], log[w])
\* Single writer, no restore: the chain check never fires falsely.
NoFalseConflict == \A s \in Stores : ~conflict[s]
\* read-your-imports: whatever import acknowledged is readable at the follower.
ReadYourImports == \A f \in Followers : acked[f] <= Len(log[f])
\* heads only move forward on a follower; its log never shrinks or rewrites.
FollowerMonotone == [][\A f \in Followers : IsPrefix(log[f], log'[f])]_vars

\* LIVENESS (writer stops at MaxLen; fair fetch/import; bounded crashes): followers converge.
Converges == <>[](\A f \in Followers, w \in Writers : log[f] = log[w])
================================================================================
