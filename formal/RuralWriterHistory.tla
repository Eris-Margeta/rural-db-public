------------------------- MODULE RuralWriterHistory -------------------------
EXTENDS Naturals, Sequences, FiniteSets, TLC

\* One history per writer. Every writer is a name with one chain of records.
\* A snapshot opened a second time, or a folder copied by hand, puts two
\* writers under one name. Three rules, each a switch:
\*   RuleHeads   (a) the greeting carries every head a side knows, the hearer's
\*                   own name included; who is shown a longer chain under its
\*                   own name is stale and gives no receipt until it holds it.
\*   RuleSuspect (b) a restored snapshot is born without the pen: no append
\*                   under the old name before it is renamed or reconciled.
\*   RuleFork    (c) two signed heads of one name, equal number, different
\*                   hash, are kept as proof; later records of that name are
\*                   refused by every store that holds the proof.
\* RuleHandOver says what "reconciled" means: the store that has the pen gives
\* its whole chain and lays the pen down in the same exchange. FALSE is the
\* weaker reading "caught up with some peer"; it is shown to be unsafe.
\*
\* Abstraction and assumptions (all stated, none hidden):
\* - A record is a value at a number; the hash of a head is the chain up to it,
\*   so equal hashes mean equal chains. No forged signature, no collision. All
\*   stores follow the protocol; what goes wrong is copies and old images.
\* - `pend` is an appended record that is not durable. It is never shown to a
\*   peer, never in a snapshot or copy, and lost in a crash. The receipt is
\*   given in the step that makes the record durable (Sync), and the three
\*   rules are asked again in that step.
\* - `shown` is the longest head a store was shown under its own name, kept
\*   while it is longer than the chain it holds. Of other names it knows what
\*   it holds. A greeting carries both.
\* - `saw` is a ghost inside the folder: what `shown` must be. The protocol
\*   never reads it; OneReceiptPerNumber does, so a lost mark is noticed.
\* - Marks (shown, proof, pen) are durable before the step that sets them
\*   ends. They are part of the folder: snapshot and raw copy carry them.
\* - Hear is one direction of a greeting; the other may be lost. Heads are read
\*   when they are heard. Two stores have "met" for a side once it has heard.
\* - A shorter head can be compared: a store can show the signed head of a name
\*   at every number it holds, not only at the last.
\* - Restore and RawCopy may overwrite any store; that is also how a store is
\*   lost or rolled back. One snapshot image is kept at a time; one that is
\*   replaced before any restore changes nothing, so it is not modelled.
\* - A new name was never used before (a fresh key).
\* - s1 is born as the writer of x. s2 and s3 are born as followers: no name,
\*   no pen. Any of them may become a writer by restore, copy or new name.
\* Bounds: three stores, two names (z is the one new name), two values,
\* MaxRecords receipts, MaxRestores restores, MaxCopies raw copies in total.
\* Snapshots, crashes, greetings, pulls and hand-overs are NOT counted.
\* TLC is not an unbounded proof.
CONSTANTS s1, s2, s3, x, z, a, b, None, MaxRecords, MaxRestores, MaxCopies,
          RuleHeads, RuleSuspect, RuleFork, RuleHandOver
ASSUME /\ MaxRecords \in Nat \ {0}
       /\ MaxRestores \in Nat /\ MaxCopies \in Nat
       /\ {RuleHeads, RuleSuspect, RuleFork, RuleHandOver} \subseteq BOOLEAN

Stores == {s1, s2, s3}
Names == {x, z}
Values == {a, b}

VARIABLES
  st,      \* store -> its folder (and pend, its memory), or None
  snap,    \* the kept snapshot image, or None
  fresh,   \* names nobody has used
  acc,     \* ghost: name -> longest chains any store ever gave a receipt for
  nRec,    \* ghost: receipts given
  nRest,   \* ghost: restores done
  nCopy,   \* ghost: raw copies made
  copied,  \* ghost: names whose pen was duplicated by a raw copy
  twice,   \* ghost: names with a receipt at a number where its giver had
           \*        already been shown a different record
  unseen   \* ghost: names whose fork was in a greeting and left no proof
vars == <<st, snap, fresh, acc, nRec, nRest, nCopy, copied, twice, unseen>>

Prefix(c, d) == Len(c) <= Len(d) /\ SubSeq(d, 1, Len(c)) = c
Agree(c, d) == Prefix(c, d) \/ Prefix(d, c)
\* What was shown is kept while it is longer than the chain held.
Rest(w, c) == IF Len(w) > Len(c) THEN w ELSE <<>>
\* Two signed heads at the number of the shorter chain.
HeadPair(c, d) == LET m == IF Len(c) < Len(d) THEN Len(c) ELSE Len(d)
                  IN {SubSeq(c, 1, m), SubSeq(d, 1, m)}
Add(S, c) == IF \E d \in S : Prefix(c, d) THEN S
             ELSE {d \in S : ~Prefix(d, c)} \cup {c}

Empty == [n \in Names |-> <<>>]
Born(n) == [name |-> n, held |-> Empty, shown |-> <<>>, saw |-> <<>>,
            proof |-> [m \in Names |-> None], pen |-> n # None, pend |-> None]
Named(s) == st[s].name # None
HasPen(s) == st[s].pen
Own(s) == st[s].held[st[s].name]
Stale(s) == st[s].shown # <<>>
\* The longest head a store knows for a name.
Top(s, n) == IF n = st[s].name /\ Stale(s) THEN st[s].shown ELSE st[s].held[n]
CanWrite(s) == /\ HasPen(s)
               /\ RuleHeads => ~Stale(s)
               /\ RuleFork => st[s].proof[st[s].name] = None

Init ==
  /\ st = (s1 :> Born(x) @@ s2 :> Born(None) @@ s3 :> Born(None))
  /\ snap = None /\ fresh = {z}
  /\ acc = [n \in Names |-> {}] /\ nRec = 0
  /\ nRest = 0 /\ nCopy = 0
  /\ copied = {} /\ twice = {} /\ unseen = {}

\* ---- Writing ----

Append1(s, v) ==
  /\ CanWrite(s) /\ st[s].pend = None /\ nRec < MaxRecords
  /\ st' = [st EXCEPT ![s].pend = v]
  /\ UNCHANGED <<snap, fresh, acc, nRec, nRest, nCopy, copied, twice, unseen>>
Sync(s) ==
  /\ CanWrite(s) /\ st[s].pend # None /\ nRec < MaxRecords
  /\ LET n == st[s].name
         c == Append(Own(s), st[s].pend)
         w == st[s].shown
         g == st[s].saw
     IN /\ st' = [st EXCEPT ![s].held[n] = c, ![s].pend = None,
                  ![s].shown = Rest(w, c), ![s].saw = Rest(g, c)]
        /\ acc' = [acc EXCEPT ![n] = Add(@, c)]
        /\ twice' = IF Len(g) >= Len(c) /\ ~Prefix(c, g)
                    THEN twice \cup {n} ELSE twice
  /\ nRec' = nRec + 1
  /\ UNCHANGED <<snap, fresh, nRest, nCopy, copied, unseen>>
Crash(s) ==
  /\ st[s].pend # None
  /\ st' = [st EXCEPT ![s].pend = None]
  /\ UNCHANGED <<snap, fresh, acc, nRec, nRest, nCopy, copied, twice, unseen>>

\* ---- Snapshot, restore, raw copy ----

Snapshot(s) ==
  /\ Named(s) /\ nRest < MaxRestores /\ snap = None
  /\ snap' = [st[s] EXCEPT !.pend = None]
  /\ UNCHANGED <<st, fresh, acc, nRec, nRest, nCopy, copied, twice, unseen>>
Restore(s) ==
  /\ snap # None /\ nRest < MaxRestores /\ nRest' = nRest + 1
  /\ st' = [st EXCEPT ![s] =
             IF RuleSuspect THEN [snap EXCEPT !.pen = FALSE] ELSE snap]
  \* The image is kept for another restore, or makes place for a new one.
  /\ snap' \in IF nRest' = MaxRestores THEN {None} ELSE {None, snap}
  /\ UNCHANGED <<fresh, acc, nRec, nCopy, copied, twice, unseen>>
\* No mark: the copy cannot know that it is one.
RawCopy(s, t) ==
  /\ s # t /\ Named(s) /\ nCopy < MaxCopies /\ nCopy' = nCopy + 1
  /\ st' = [st EXCEPT ![t] = [st[s] EXCEPT !.pend = None]]
  /\ copied' = IF HasPen(s) THEN copied \cup {st[s].name} ELSE copied
  /\ UNCHANGED <<snap, fresh, acc, nRec, nRest, twice, unseen>>

\* ---- Contact ----

\* s hears t: for every name the longest head t knows, and what t can prove.
Hear(s, t) ==
  /\ s # t
  /\ LET clash == {n \in Names : ~Agree(Top(s, n), Top(t, n))}
         proof == [n \in Names |->
           IF st[s].proof[n] # None \/ ~RuleFork THEN st[s].proof[n]
           ELSE IF n \in clash
                THEN [heads |-> HeadPair(Top(s, n), Top(t, n)),
                      at |-> Len(st[s].held[n])]
           ELSE IF st[t].proof[n] # None
                THEN [heads |-> st[t].proof[n].heads,
                      at |-> Len(st[s].held[n])]
           ELSE None]
         me == st[s].name
         after(w) == IF me = None \/ proof[me] # None THEN <<>>
                     ELSE LET u == Top(t, me)
                          IN Rest(IF Len(u) > Len(w) THEN u ELSE w, Own(s))
     IN /\ st' = [st EXCEPT ![s].proof = proof, ![s].shown = after(@),
                  ![s].saw = after(@)]
        /\ unseen' = unseen \cup {n \in clash : proof[n] = None}
  /\ UNCHANGED <<snap, fresh, acc, nRec, nRest, nCopy, copied, twice>>
\* One verified record; it must link to what s holds and fit what s was shown.
Pull(s, t, n) ==
  /\ s # t
  /\ RuleFork => st[s].proof[n] = None
  /\ Len(st[t].held[n]) > Len(st[s].held[n])
  /\ Prefix(st[s].held[n], st[t].held[n])
  /\ LET c == SubSeq(st[t].held[n], 1, Len(st[s].held[n]) + 1)
         w == st[s].shown
     IN IF n # st[s].name THEN st' = [st EXCEPT ![s].held[n] = c]
        ELSE /\ RuleFork => Agree(c, w)
             /\ st' = [st EXCEPT ![s].held[n] = c, ![s].pend = None,
                       ![s].shown = Rest(w, c), ![s].saw = Rest(@, c)]
  /\ UNCHANGED <<snap, fresh, acc, nRec, nRest, nCopy, copied, twice, unseen>>

\* ---- The two ways to the pen ----

Rename(s) ==
  /\ \E n \in fresh :
       /\ st' = [st EXCEPT ![s].name = n, ![s].pen = TRUE,
                    ![s].pend = None, ![s].shown = <<>>, ![s].saw = <<>>]
       /\ fresh' = fresh \ {n}
  /\ UNCHANGED <<snap, acc, nRec, nRest, nCopy, copied, twice, unseen>>
\* t lays the pen down first, durably; then s takes it. `cut`: the exchange
\* breaks between the two, and nobody has the pen.
HandOver(s, t, cut) ==
  /\ RuleHandOver /\ s # t /\ Named(s)
  /\ st[s].name = st[t].name /\ ~HasPen(s) /\ CanWrite(t)
  /\ st[t].pend = None
  /\ LET n == st[s].name
     IN /\ st[s].proof[n] = None
        /\ Prefix(st[s].held[n], Own(t)) /\ Prefix(st[s].shown, Own(t))
        /\ st' = IF cut THEN [st EXCEPT ![t].pen = FALSE]
                 ELSE [st EXCEPT ![t].pen = FALSE, ![s].pen = TRUE,
                       ![s].held[n] = Own(t), ![s].shown = <<>>, ![s].saw = <<>>]
  /\ UNCHANGED <<snap, fresh, acc, nRec, nRest, nCopy, copied, twice, unseen>>
\* The weaker reading: s holds all that one peer t knows of the name.
CatchUpOnly(s, t) ==
  /\ ~RuleHandOver /\ s # t /\ Named(s) /\ ~HasPen(s)
  /\ LET n == st[s].name
     IN /\ ~Stale(s) /\ st[s].proof[n] = None /\ st[t].proof[n] = None
        /\ Prefix(Top(t, n), Own(s))
  /\ st' = [st EXCEPT ![s].pen = TRUE]
  /\ UNCHANGED <<snap, fresh, acc, nRec, nRest, nCopy, copied, twice, unseen>>

Next ==
  \E s \in Stores :
    \/ \E v \in Values : Append1(s, v)
    \/ Sync(s) \/ Crash(s) \/ Snapshot(s) \/ Restore(s) \/ Rename(s)
    \/ \E t \in Stores :
         \/ RawCopy(s, t) \/ Hear(s, t) \/ CatchUpOnly(s, t)
         \/ \E n \in Names : Pull(s, t, n)
         \/ \E cut \in BOOLEAN : HandOver(s, t, cut)
Spec == Init /\ [][Next]_vars

\* The two values are alike; so are the two born followers.
Symmetry == {p @@ q : p \in Permutations(Values), q \in Permutations({s2, s3})}

\* ---- Invariants ----

Chains == UNION {[1..k -> Values] : k \in 0..MaxRecords}
FolderOK(f) ==
  /\ DOMAIN f = {"name", "held", "shown", "saw", "proof", "pen", "pend"}
  /\ f.name \in (Names \ fresh) \cup {None} /\ f.pend \in Values \cup {None}
  /\ f.pen \in BOOLEAN
  /\ f.name = None => ~f.pen /\ f.shown = <<>>
  /\ f.shown \in Chains /\ f.saw \in Chains
  /\ f.shown # <<>> => Len(f.shown) > Len(f.held[f.name])
  /\ \A n \in Names :
       /\ f.held[n] \in Chains
       /\ f.proof[n] # None => /\ f.proof[n].heads \subseteq Chains
                               /\ f.proof[n].at \in 0..MaxRecords
TypeOK ==
  /\ \A s \in Stores : FolderOK(st[s])
  /\ snap # None => FolderOK(snap) /\ snap.pend = None
  /\ fresh \subseteq {z} /\ nRec \in 0..MaxRecords
  /\ nRest \in 0..MaxRestores /\ nCopy \in 0..MaxCopies
  /\ \A n \in Names : acc[n] \subseteq Chains
  /\ copied \subseteq Names /\ twice \subseteq Names /\ unseen \subseteq Names

\* All receipts ever given under a name, lost stores included, are beginnings
\* of one chain. `acc` keeps only longest chains, so this is "at most one".
OneChain(n) == Cardinality(acc[n]) <= 1
\* Holds for every name whose pen was never duplicated by a raw copy.
OneHistory == \A n \in Names \ copied : OneChain(n)
\* What every store holds or was shown is part of what was receipted.
HeldIsReceipted ==
  \A s \in Stores : \A n \in Names :
    \A c \in {st[s].held[n], Top(s, n)} :
      c # <<>> => \E d \in acc[n] : Prefix(c, d)
\* Raw copies included: no store gives a receipt at a number where it has
\* already been shown another record of its name.
OneReceiptPerNumber == twice = {}
\* Raw copies included: a fork that is in a greeting leaves its proof.
ForkSeenAtContact == unseen = {}
\* From the proof on, the store takes no further record of that name.
ForkRefused ==
  \A s \in Stores : \A n \in Names :
    st[s].proof[n] # None => Len(st[s].held[n]) <= st[s].proof[n].at
\* No false accusation: two different signed heads at one number.
ProofIsReal ==
  \A s \in Stores : \A n \in Names :
    st[s].proof[n] # None =>
      /\ Cardinality(st[s].proof[n].heads) = 2
      /\ \A c, d \in st[s].proof[n].heads : Len(c) = Len(d)
      /\ \A c \in st[s].proof[n].heads : \E d \in acc[n] : Prefix(c, d)

\* ---- Expected to be violated; each violation is a wanted answer ----

\* The limit: with all rules on, a raw copy does fork the name.
RawCopyNeverForks == \A n \in Names : OneChain(n)
\* The rules do not forbid everything: the old name can be written after a
\* hand-over, and a restored store can write under its new name.
\* Without a raw copy, a born follower has the pen of x only by a hand-over;
\* a chain longer than everyone else's then holds a receipt of its own.
ReconciledNeverWrites ==
  ~\E s \in {s2, s3} :
     /\ nCopy = 0 /\ nRest = 1 /\ st[s].name = x /\ HasPen(s)
     /\ \A t \in Stores \ {s} : Len(st[t].held[x]) < Len(Own(s))
RenamedNeverWrites == acc[z] = {}
=============================================================================
