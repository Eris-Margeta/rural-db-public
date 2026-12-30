------------------------- MODULE RuralDocuments -------------------------
EXTENDS FiniteSets

CONSTANTS n1, n2, v1, v2, NoValue, BrokenDanglingDelete
Nodes == {n1, n2}
Values == {v1, v2}
Bodies == Values \cup {NoValue}
ASSUME /\ Cardinality(Nodes) = 2
       /\ Cardinality(Values) = 2
       /\ NoValue \notin Values
       /\ BrokenDanglingDelete \in BOOLEAN

\* Two typed scalar bodies abstract documents; this does not model dynamic
\* schemas, migrations, unique indexes, persistence, or allocator ownership.
VARIABLES docs, edges, snapshot, pinned
vars == <<docs, edges, snapshot, pinned>>
EmptyDocs == [n \in Nodes |-> NoValue]
Present(n) == docs[n] # NoValue
Incident(n) == {e \in edges : e[1] = n \/ e[2] = n}

Init ==
    /\ docs = EmptyDocs
    /\ edges = {}
    /\ snapshot = EmptyDocs
    /\ pinned = FALSE

Create(n, v) ==
    /\ ~Present(n)
    /\ docs' = [docs EXCEPT ![n] = v]
    /\ UNCHANGED <<edges, snapshot, pinned>>

Replace(n, v) ==
    /\ Present(n)
    /\ docs' = [docs EXCEPT ![n] = v]
    /\ UNCHANGED <<edges, snapshot, pinned>>

Delete(n) ==
    /\ Present(n)
    /\ BrokenDanglingDelete \/ Incident(n) = {}
    /\ docs' = [docs EXCEPT ![n] = NoValue]
    /\ UNCHANGED <<edges, snapshot, pinned>>

ExplicitCascade(n) ==
    /\ Present(n)
    /\ docs' = [docs EXCEPT ![n] = NoValue]
    /\ edges' = edges \ Incident(n)
    /\ UNCHANGED <<snapshot, pinned>>

Link(a, b) ==
    /\ Present(a) /\ Present(b)
    /\ <<a, b>> \notin edges
    /\ edges' = edges \cup {<<a, b>>}
    /\ UNCHANGED <<docs, snapshot, pinned>>

Unlink(a, b) ==
    /\ <<a, b>> \in edges
    /\ edges' = edges \ {<<a, b>>}
    /\ UNCHANGED <<docs, snapshot, pinned>>

\* The closed transaction publishes both endpoints and their edge together.
CreatePairAndLink(a, b, va, vb) ==
    /\ a # b
    /\ ~Present(a) /\ ~Present(b)
    /\ docs' = [docs EXCEPT ![a] = va, ![b] = vb]
    /\ edges' = edges \cup {<<a, b>>}
    /\ UNCHANGED <<snapshot, pinned>>

\* A pinned snapshot is a copied document map. Every mutation above frames
\* it explicitly; no allocator/root implementation correctness is claimed.
AcquireSnapshot ==
    /\ ~pinned
    /\ snapshot' = docs
    /\ pinned' = TRUE
    /\ UNCHANGED <<docs, edges>>

ReleaseSnapshot ==
    /\ pinned
    /\ snapshot' = EmptyDocs
    /\ pinned' = FALSE
    /\ UNCHANGED <<docs, edges>>

Next ==
    \/ \E n \in Nodes, v \in Values : Create(n, v) \/ Replace(n, v)
    \/ \E n \in Nodes : Delete(n) \/ ExplicitCascade(n)
    \/ \E a, b \in Nodes : Link(a, b) \/ Unlink(a, b)
    \/ \E a, b \in Nodes, va, vb \in Values :
           CreatePairAndLink(a, b, va, vb)
    \/ AcquireSnapshot
    \/ ReleaseSnapshot

TypeOK ==
    /\ docs \in [Nodes -> Bodies]
    /\ edges \subseteq (Nodes \X Nodes)
    /\ snapshot \in [Nodes -> Bodies]
    /\ pinned \in BOOLEAN

ReferentialIntegrity ==
    \A e \in edges : Present(e[1]) /\ Present(e[2])

Spec == Init /\ [][Next]_vars
=============================================================================
