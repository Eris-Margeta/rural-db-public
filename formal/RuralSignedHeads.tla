-------------------------- MODULE RuralSignedHeads --------------------------
EXTENDS Integers, Sequences, FiniteSets
CONSTANTS MaxRows, MaxCrashes, Break
ASSUME /\ MaxRows \in 1..3 /\ MaxCrashes \in 0..2
       /\ Break \in {"None", "ForgedReceiptAccepted", "UnenrolledKeyAccepted",
                     "OneMachineCountsTwice", "HeadAboveDurableMark",
                     "OldTableReplayed"}

(* When does a store accept receipts of
   node N, and which copies does it count?

   One writer N with its log, one receiving store R, three peers that hold
   copies, an administrator who signs tables, and a forger. The forger reads
   everything, repeats every old table and head at any time, sends any rows he
   likes, signs with a key of his own, and gets N's key at the very moment the
   administrator takes it out of the table (rotation or retirement).

   Hashes and signatures are perfect: the hash of a row IS the chain up to it,
   and a head is a pair [key, chain] that exists only if the key's holder made
   it. That a table comes from the administrator is assumed here, not checked.

   Break = "None" is the design. Every other value changes one place, marked
   with its name. *)

FirstKey == "k1"
SecondKey == "k2"
ForgerKey == "kf"
Forged == 9               \* a row N never made
Peers == {"p", "q", "r"}
Machine == [x \in Peers |-> IF x = "r" THEN "m3" ELSE "m2"]   \* p and q share one
Degree == 2               \* machines besides N's own that must hold row 1

VARIABLES
    chain,    \* N's rows in order; a row is the number of crashes before it
    mark,     \* N's durable mark: so many rows outlive a crash
    crashes,
    heads,    \* every head N ever signed; the network never forgets one
    tables,   \* the tables the administrator signed; version = position
    ver,      \* the version R holds; 0 = it only knows the administrator's key
    seen,     \* the highest version R ever held (a fact, R does not use it)
    rlog,     \* the rows of N that R accepted
    last,     \* how R accepted the newest of them (a fact, R does not use it)
    holders,  \* peers whose signed statement says: row 1 is safe on my disk
    counted   \* row 1 was declared safe on Degree other machines
vars == <<chain, mark, crashes, heads, tables, ver, seen, rlog, last, holders, counted>>

IsPrefix(a, b) == Len(a) <= Len(b) /\ SubSeq(b, 1, Len(a)) = a
Durable == SubSeq(chain, 1, mark)
Newest == tables[Len(tables)]
Row == tables[ver]
Active(k) == [key |-> k, active |-> TRUE, close |-> <<>>]
Nothing == [key |-> "none", chain |-> <<>>, ver |-> 0, seen |-> 0]

Rows == (0..MaxCrashes) \cup {Forged}
AnyChain == UNION {[1..n -> Rows] : n \in 1..MaxRows}

(* The versions that took key k out of the table. *)
TakenOut(k) == {v \in 2..Len(tables) :
                  /\ \E u \in 1..(v - 1) : tables[u].key = k
                  /\ tables[v].key /= k \/ ~tables[v].active}
ForgerKeys == {ForgerKey} \cup {k \in {FirstKey, SecondKey} : TakenOut(k) /= {}}
ForgerHeads == [key : ForgerKeys, chain : AnyChain]

Init ==
    /\ chain = <<>> /\ mark = 0 /\ crashes = 0 /\ heads = {}
    /\ tables = <<Active(FirstKey)>>
    /\ ver = 0 /\ seen = 0 /\ rlog = <<>> /\ last = Nothing
    /\ holders = {} /\ counted = FALSE

---------------------------------------------------------------------------
(* Node N. It does not know that it was retired: it goes on. *)
AppendRow ==
    /\ Len(chain) < MaxRows
    /\ chain' = Append(chain, crashes)
    /\ UNCHANGED <<mark, crashes, heads, tables, ver, seen, rlog, last, holders, counted>>

Barrier ==
    /\ mark < Len(chain)
    /\ mark' = Len(chain)
    /\ UNCHANGED <<chain, crashes, heads, tables, ver, seen, rlog, last, holders, counted>>

Crash ==
    /\ crashes < MaxCrashes
    /\ chain' = Durable /\ crashes' = crashes + 1
    /\ UNCHANGED <<mark, heads, tables, ver, seen, rlog, last, holders, counted>>

SignHead ==
    LET upTo == IF Break = "HeadAboveDurableMark" THEN chain ELSE Durable
    IN /\ upTo /= <<>>
       /\ heads' = heads \cup {[key |-> Newest.key, chain |-> upTo]}
       /\ UNCHANGED <<chain, mark, crashes, tables, ver, seen, rlog, last, holders, counted>>

---------------------------------------------------------------------------
(* The administrator. A retired row stays for ever and names the last head. *)
Rotate ==
    /\ Newest = Active(FirstKey)
    /\ tables' = Append(tables, Active(SecondKey))
    /\ UNCHANGED <<chain, mark, crashes, heads, ver, seen, rlog, last, holders, counted>>

Retire ==
    /\ Newest.active
    /\ \E c \in {h.chain : h \in {g \in heads : g.key = Newest.key}} \cup {<<>>} :
         tables' = Append(tables, [key |-> Newest.key, active |-> FALSE, close |-> c])
    /\ UNCHANGED <<chain, mark, crashes, heads, ver, seen, rlog, last, holders, counted>>

---------------------------------------------------------------------------
(* Store R. Any table ever signed may arrive at any time, from anybody. *)
TakeTable(v) ==
    /\ v > ver \/ (Break = "OldTableReplayed" /\ v /= ver)
    /\ ver' = v /\ seen' = IF v > seen THEN v ELSE seen
    /\ UNCHANGED <<chain, mark, crashes, heads, tables, rlog, last, holders, counted>>

Accept(key, rows) ==
    /\ rows /= rlog /\ IsPrefix(rlog, rows)
    /\ rlog' = rows
    /\ last' = [key |-> key, chain |-> rows, ver |-> ver, seen |-> seen]
    /\ UNCHANGED <<chain, mark, crashes, heads, tables, ver, seen, holders, counted>>

(* From N itself, in a session proved with the key of N's row. R sees the key,
   not the person: whoever has the key is N for R. N sends durable rows only. *)
FromSession ==
    /\ ver > 0 /\ Row.active
    /\ \/ /\ Row.key = Newest.key
          /\ \E n \in 1..mark : Accept(Row.key, SubSeq(chain, 1, n))
       \/ /\ Row.key \in ForgerKeys
          /\ \E rows \in AnyChain : Accept(Row.key, rows)

(* From anybody, up to a head. For a retired node the only head is the one in
   its row. The rows must end at the head and have its hash. *)
GoodHeads ==
    IF Row.active
    THEN {h \in heads \cup ForgerHeads :
            h.key = Row.key \/ Break = "UnenrolledKeyAccepted"}
    ELSE {[key |-> Row.key, chain |-> Row.close]}
FromAnybody ==
    /\ ver > 0
    /\ \E h \in GoodHeads :
         IF Break = "ForgedReceiptAccepted"
         THEN \E rows \in AnyChain : Len(rows) = Len(h.chain) /\ Accept(h.key, rows)
         ELSE Accept(h.key, h.chain)

---------------------------------------------------------------------------
(* Copies of row 1. A peer states what is safe on its own disk. *)
Hold(p) ==
    /\ mark >= 1 /\ p \notin holders
    /\ holders' = holders \cup {p}
    /\ UNCHANGED <<chain, mark, crashes, heads, tables, ver, seen, rlog, last, counted>>

Machines(ps) == {Machine[p] : p \in ps}
Count ==
    /\ ~counted
    /\ (IF Break = "OneMachineCountsTwice"
        THEN Cardinality(holders) ELSE Cardinality(Machines(holders))) >= Degree
    /\ counted' = TRUE
    /\ UNCHANGED <<chain, mark, crashes, heads, tables, ver, seen, rlog, last, holders>>

Next ==
    \/ AppendRow \/ Barrier \/ Crash \/ SignHead
    \/ Rotate \/ Retire
    \/ \E v \in 1..Len(tables) : TakeTable(v)
    \/ FromSession \/ FromAnybody
    \/ \E p \in Peers : Hold(p)
    \/ Count
Spec == Init /\ [][Next]_vars

---------------------------------------------------------------------------
TypeOK ==
    /\ chain \in Seq(0..MaxCrashes) /\ Len(chain) <= MaxRows
    /\ mark \in 0..Len(chain) /\ crashes \in 0..MaxCrashes
    /\ \A h \in heads : h.key \in {FirstKey, SecondKey} /\ h.chain \in AnyChain
    /\ Len(tables) \in 1..3
    /\ ver \in 0..Len(tables) /\ seen \in 0..Len(tables)
    /\ rlog = last.chain
    /\ holders \subseteq Peers /\ counted \in BOOLEAN

(* What R accepted are true durable rows of N. The one exception is stated: a
   key already taken out still opens a store that has never held the table that
   took it out. Nothing in this card closes that window; carrying the newest
   table first does (RU-16). *)
AcceptedOnlyFromNode ==
    \/ IsPrefix(last.chain, Durable)
    \/ /\ TakenOut(last.key) /= {}
       /\ \A v \in TakenOut(last.key) : last.seen < v

(* The key that opened the store is the one in the table R held then. *)
OnlyEnrolledKeys == last.ver > 0 => last.key = tables[last.ver].key

(* After a retirement nothing beyond the closing head comes in. *)
ClosedStaysClosed ==
    (last.ver > 0 /\ ~tables[last.ver].active)
        => IsPrefix(last.chain, tables[last.ver].close)

(* What N signed is on N's disk, and stays there. *)
HeadNeverAboveMark == \A h \in heads : IsPrefix(h.chain, Durable)

MachineCountedOnce == counted => Cardinality(Machines(holders)) >= Degree

TableNeverGoesBack == ver = seen
=============================================================================
