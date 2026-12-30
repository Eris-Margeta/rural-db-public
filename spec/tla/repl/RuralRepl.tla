------------------------------- MODULE RuralRepl -------------------------------
(* Rural replication (REPL-0) with the ABI 1.8 follower guard and rebind.
   Base: formal/RuralReplV0.tla (kept as history, unchanged). Spec: docs/c-interface.md
   (follower guard and rebind); design note REPL-0 sections 8 and 9.

   Abstraction (as V0): a log is a sequence of record values of the one replicated node id N.
   A record hash chains over its whole prefix, so "same hash at seq k" == "same prefix of
   length k". The record carries no author; import checks only the chain.

   Roles:
     Owner      the store that created N and appends it (the intended single writer).
     Writers    stores that call log_append(N). Owner \in Writers. A second writer is a store
                that holds records of N it did not write (it got them by bootstrap or import)
                and then appends N: the REPL-0 case 4 misconfiguration / rule R-B breach.
     Followers  Stores \ Writers: pure readers.
   Not in the threat model (stays deployment rule R-A, see REPL-0 section 9): a store created
   fresh under the same node id label, and a copy of the owner opened under the owner's own
   identity (snapshot without rebind, or a restored backup). Neither ever imported N, so no
   mark exists and no store-local guard can see them; the Restore config shows the latter.

   Constants:
     Guard     TRUE = ABI 1.8 kernel (G1-G5, B3): a non-empty log_import of N and a rebind
               mark N on the store; log_append(N) on a marked store is refused (11, nothing
               written). Bootstrap = snapshot then rebind (the 1.8 follower path, B3), so a
               non-empty copy is marked; the snapshot also copies a source's mark (G4).
               FALSE = ABI 1.7 kernel: no mark, no rebind, the copy opens as the same identity.
     RebindOn  enables the explicit Rebind action of a running puller (B1-B4) and appends
               under the store's own new node id (a separate log, own[s], at most MaxOwn
               records: one is enough to show the rebound store writes its own node).
     MaxRestore > 0: the owner is restored from an older backup and may keep appending. *)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS Stores, Writers, Owner, Values, MaxLen, MaxCrash, MaxRestore, Guard, RebindOn, MaxOwn
ASSUME /\ Owner \in Writers /\ Writers \subseteq Stores /\ Values # {}
       /\ Guard \in BOOLEAN /\ RebindOn \in BOOLEAN /\ MaxOwn \in Nat
Followers == Stores \ Writers
Pullers == Stores \ {Owner}           \* every store but the owner may bootstrap/fetch/import N
None == [pre |-> <<>>, seg |-> <<>>, none |-> TRUE]

VARIABLES log,        \* log[s]: the receipt log of node N on store s
          booted,     \* booted[f]: f was opened from a snapshot
          pending,    \* pending[f]: fetched but not yet imported segment, or None
          conflict,   \* conflict[f]: a log_import returned CHAIN_BROKEN on f
          acked,      \* acked[f]: highest head returned by a successful import (ghost)
          crashes, restores,
          mark,       \* mark[s]: log/N/IMPORTED exists on s (G5); never cleared (G3)
          rebound,    \* rebound[s]: s runs under its own new node id and store id (B2)
          own         \* own[s]: the log of s's own new node id (exists only after rebind)
vars == <<log, booted, pending, conflict, acked, crashes, restores, mark, rebound, own>>

Sub(q, a, b) == IF b < a THEN <<>> ELSE [i \in 1..(b - a + 1) |-> q[a + i - 1]]
Min2(a, b) == IF a <= b THEN a ELSE b
Max2(a, b) == IF a >= b THEN a ELSE b
Pre(s, n) == Sub(log[s], 1, Min2(n, Len(log[s])))
IsPrefix(a, b) == Len(a) <= Len(b) /\ Sub(b, 1, Len(a)) = a
Comparable(a, b) == IsPrefix(a, b) \/ IsPrefix(b, a)

Init == /\ log = [s \in Stores |-> <<>>]
        /\ booted = [s \in Stores |-> FALSE]
        /\ pending = [s \in Stores |-> None]
        /\ conflict = [s \in Stores |-> FALSE]
        /\ acked = [s \in Stores |-> 0]
        /\ crashes = 0 /\ restores = 0
        /\ mark = [s \in Stores |-> FALSE]
        /\ rebound = [s \in Stores |-> FALSE]
        /\ own = [s \in Stores |-> <<>>]

\* log_append(N). G2: refused on a marked store (WRONG_NODE, nothing written) = not enabled.
\* A non-owner writer appends only to records of N it holds (see header: fresh label = R-A).
WAppend(w, v) == /\ w \in Writers /\ Len(log[w]) < MaxLen
                 /\ w = Owner \/ Len(log[w]) > 0
                 /\ ~(Guard /\ mark[w])
                 /\ log' = [log EXCEPT ![w] = Append(@, v)]
                 /\ UNCHANGED <<booted, pending, conflict, acked, crashes, restores, mark, rebound, own>>

\* snapshot (RS-06) of s at one consistent point, installed on an empty store f.
\* Guard: the copy keeps s's mark (G4) and is rebound before use (B3 marks a non-empty N).
Bootstrap(f, s) == /\ f \in Pullers /\ ~booted[f] /\ log[f] = <<>> /\ s # f
                   /\ log' = [log EXCEPT ![f] = log[s]]
                   /\ booted' = [booted EXCEPT ![f] = TRUE]
                   /\ acked' = [acked EXCEPT ![f] = Len(log[s])]
                   /\ mark' = [mark EXCEPT ![f] = Guard /\ (mark[s] \/ Len(log[s]) > 0)]
                   /\ rebound' = [rebound EXCEPT ![f] = Guard]
                   /\ UNCHANGED <<pending, conflict, crashes, restores, own>>

\* log_head(f) then log_read(s, from = head+1): segment plus the prefix it chains from
Fetch(f, s) == /\ f \in Pullers /\ s # f /\ pending[f].none
               /\ pending' = [pending EXCEPT ![f] =
                    [pre |-> Pre(s, Len(log[f])), seg |-> Sub(log[s], Len(log[f]) + 1, Len(log[s])), none |-> FALSE]]
               /\ UNCHANGED <<log, booted, conflict, acked, crashes, restores, mark, rebound, own>>

\* log_import: only the chain is checked. Overlap must equal, the rest must extend the head;
\* a gap or a different prefix is CHAIN_BROKEN and nothing is appended.
\* G1: an import that adds at least one record marks N (before it returns OK); one that adds
\* nothing, or fails, does not mark.
Import(f) == /\ ~pending[f].none
             /\ LET p == pending[f]
                    m == p.pre \o p.seg
                    ok == IsPrefix(p.pre, log[f]) /\ Comparable(m, log[f])
                    adds == Len(m) > Len(log[f])
                IN IF ok
                   THEN /\ log' = [log EXCEPT ![f] = IF adds THEN m ELSE @]
                        /\ acked' = [acked EXCEPT ![f] = Max2(@, Len(IF adds THEN m ELSE log[f]))]
                        /\ mark' = [mark EXCEPT ![f] = @ \/ (Guard /\ adds)]
                        /\ UNCHANGED conflict
                   ELSE /\ conflict' = [conflict EXCEPT ![f] = TRUE]
                        /\ UNCHANGED <<log, acked, mark>>
             /\ pending' = [pending EXCEPT ![f] = None]
             /\ UNCHANGED <<booted, crashes, restores, rebound, own>>

\* process crash on a puller: only the in-memory fetch is lost; log and mark are durable (G4)
Crash(f) == /\ f \in Pullers /\ crashes < MaxCrash /\ ~pending[f].none
            /\ pending' = [pending EXCEPT ![f] = None]
            /\ crashes' = crashes + 1
            /\ UNCHANGED <<log, booted, conflict, acked, restores, mark, rebound, own>>

\* owner restored from an older backup (loses a suffix followers may already hold).
\* The owner never imported N, so its backup holds no mark: the guard has nothing to say.
Restore == /\ restores < MaxRestore /\ Len(log[Owner]) > 0
           /\ \E n \in 0..(Len(log[Owner]) - 1) : log' = [log EXCEPT ![Owner] = Sub(@, 1, n)]
           /\ restores' = restores + 1
           /\ UNCHANGED <<booted, pending, conflict, acked, crashes, mark, rebound, own>>

\* rural_rebind on a closed puller (B1: no fetch in flight). New node id and new store id
\* (B2, published atomically: one step); every node with records, here N, is marked (B3).
\* Marks are only set, never cleared (G3). The old identity cannot be opened again (B4).
Rebind(f) == /\ Guard /\ RebindOn /\ f \in Pullers /\ ~rebound[f] /\ pending[f].none
             /\ rebound' = [rebound EXCEPT ![f] = TRUE]
             /\ mark' = [mark EXCEPT ![f] = @ \/ Len(log[f]) > 0]
             /\ UNCHANGED <<log, booted, pending, conflict, acked, crashes, restores, own>>

\* log_append under the store's own new node id: a different node, not affected by N's mark (G2)
OwnAppend(f, v) == /\ RebindOn /\ rebound[f] /\ Len(own[f]) < MaxOwn
                   /\ own' = [own EXCEPT ![f] = Append(@, v)]
                   /\ UNCHANGED <<log, booted, pending, conflict, acked, crashes, restores, mark, rebound>>

Next == \/ \E w \in Writers, v \in Values : WAppend(w, v)
        \/ \E f \in Pullers, s \in Stores : Bootstrap(f, s) \/ Fetch(f, s)
        \/ \E f \in Pullers : Import(f) \/ Crash(f) \/ Rebind(f)
        \/ \E f \in Pullers, v \in Values : OwnAppend(f, v)
        \/ Restore

Spec == Init /\ [][Next]_vars
LiveSpec == /\ Spec
            /\ \A g \in Pullers : WF_vars(Import(g))
            /\ \A h \in Pullers, t \in Stores : SF_vars(Fetch(h, t))

TypeOK == /\ \A s \in Stores : Len(log[s]) <= MaxLen /\ log[s] \in Seq(Values)
          /\ \A s \in Stores : Len(own[s]) <= MaxOwn /\ own[s] \in Seq(Values)
          /\ \A s \in Stores : conflict[s] \in BOOLEAN /\ acked[s] \in 0..MaxLen
          /\ \A s \in Stores : mark[s] \in BOOLEAN /\ rebound[s] \in BOOLEAN

\* SAFETY. No two stores ever hold different records at the same seq of node N.
SingleHistory == \A s, t \in Stores : Comparable(log[s], log[t])
\* What readers see: no two followers ever hold different records at one seq.
FollowersAgree == \A f, g \in Followers : Comparable(log[f], log[g])
\* No restore: a follower is always a prefix of the owner (never ahead).
FollowerIsPrefix == \A f \in Followers : IsPrefix(log[f], log[Owner])
\* No restore: the chain check never fires falsely.
NoFalseConflict == \A s \in Stores : ~conflict[s]
\* read-your-imports: whatever import acknowledged is readable at the follower.
ReadYourImports == \A f \in Followers : acked[f] <= Len(log[f])
\* Guard coverage: under the 1.8 kernel every store but the owner that holds a record of N is
\* marked, i.e. it cannot append N (G1, B3, G4).
GuardCovers == Guard => \A s \in Pullers : Len(log[s]) > 0 => mark[s]
\* the owner is never marked: the guard never blocks the legitimate writer
OwnerFree == ~mark[Owner]
\* heads only move forward on a follower; its log never shrinks or rewrites.
FollowerMonotone == [][\A f \in Followers : IsPrefix(log[f], log'[f])]_vars
\* marks are never cleared (G3)
MarkStays == [][\A s \in Stores : mark[s] => mark'[s]]_vars

\* LIVENESS (owner stops at MaxLen; fair fetch/import; bounded crashes): followers converge.
Converges == <>[](\A f \in Followers : log[f] = log[Owner])
================================================================================
