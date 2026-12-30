---------------------------- MODULE RuralWorlds ----------------------------
EXTENDS Naturals, FiniteSets
CONSTANTS Main, Control, Branches, Values, InitialValue, NoRoot,
          MaxRoots, BrokenSharedWrite
ASSUME /\ Main \in Branches /\ Control \in Branches /\ Main # Control
       /\ InitialValue \in Values /\ NoRoot \notin 0..MaxRoots
DataBranches == Branches \ {Control}
VARIABLES live, used, heads, base, baseValue, roots, lastRoot, expected,
          snapRoot, snapValue, reclaimed
vars == <<live, used, heads, base, baseValue, roots, lastRoot, expected,
          snapRoot, snapValue, reclaimed>>
Reachable ==
  {heads[b] : b \in live} \cup {base[b] : b \in live}
  \cup (IF snapRoot = NoRoot THEN {} ELSE {snapRoot})

Init ==
  /\ live = {Main, Control} /\ used = {Main, Control}
  /\ heads = [b \in Branches |-> 0] /\ base = [b \in Branches |-> 0]
  /\ baseValue = [b \in Branches |-> InitialValue]
  /\ roots = [r \in 0..MaxRoots |-> InitialValue] /\ lastRoot = 0
  /\ expected = [b \in Branches |-> InitialValue]
  /\ snapRoot = NoRoot /\ snapValue = InitialValue /\ reclaimed = {}

Fork(source, child) ==
  /\ source \in live \cap DataBranches
  /\ child \in DataBranches \ used
  /\ live' = live \cup {child} /\ used' = used \cup {child}
  /\ heads' = [heads EXCEPT ![child] = heads[source]]
  /\ base' = [base EXCEPT ![child] = heads[source]]
  /\ baseValue' = [baseValue EXCEPT ![child] = expected[source]]
  /\ expected' = [expected EXCEPT ![child] = expected[source]]
  /\ UNCHANGED <<roots, lastRoot, snapRoot, snapValue, reclaimed>>

Write(b, v) ==
  /\ b \in live \cap DataBranches /\ lastRoot < MaxRoots
  /\ lastRoot' = lastRoot + 1
  /\ roots' = IF BrokenSharedWrite
              THEN [roots EXCEPT ![heads[b]] = v, ![lastRoot + 1] = v]
              ELSE [roots EXCEPT ![lastRoot + 1] = v]
  /\ heads' = [heads EXCEPT ![b] = lastRoot + 1]
  /\ expected' = [expected EXCEPT ![b] = v]
  /\ UNCHANGED <<live, used, base, baseValue, snapRoot, snapValue, reclaimed>>

Drop(b) ==
  /\ b \in live \cap DataBranches /\ live' = live \ {b}
  /\ UNCHANGED <<used, heads, base, baseValue, roots, lastRoot, expected,
                 snapRoot, snapValue, reclaimed>>
Acquire(b) ==
  /\ b \in live \cap DataBranches /\ snapRoot = NoRoot
  /\ snapRoot' = heads[b] /\ snapValue' = expected[b]
  /\ UNCHANGED <<live, used, heads, base, baseValue, roots, lastRoot, expected, reclaimed>>
Release ==
  /\ snapRoot # NoRoot /\ snapRoot' = NoRoot /\ snapValue' = InitialValue
  /\ UNCHANGED <<live, used, heads, base, baseValue, roots, lastRoot, expected, reclaimed>>
Reclaim(r) ==
  /\ r \in (0..lastRoot) \ (Reachable \cup reclaimed)
  /\ reclaimed' = reclaimed \cup {r}
  /\ UNCHANGED <<live, used, heads, base, baseValue, roots, lastRoot, expected, snapRoot, snapValue>>
Next ==
  \/ \E source, child \in Branches : Fork(source, child)
  \/ \E b \in Branches, v \in Values : Write(b, v)
  \/ \E b \in Branches : Drop(b) \/ Acquire(b)
  \/ Release
  \/ \E r \in 0..MaxRoots : Reclaim(r)
Spec == Init /\ [][Next]_vars
TypeOK ==
  /\ live \subseteq used /\ used \subseteq Branches
  /\ heads \in [Branches -> 0..MaxRoots] /\ base \in [Branches -> 0..MaxRoots]
  /\ baseValue \in [Branches -> Values]
  /\ roots \in [0..MaxRoots -> Values] /\ lastRoot \in 0..MaxRoots
  /\ expected \in [Branches -> Values]
  /\ snapRoot \in (0..MaxRoots) \cup {NoRoot} /\ snapValue \in Values
  /\ reclaimed \subseteq 0..lastRoot
BranchIsolation == \A b \in live : roots[heads[b]] = expected[b]
SnapshotStable == snapRoot # NoRoot => roots[snapRoot] = snapValue
MergeBaseStable == \A b \in live : roots[base[b]] = baseValue[b]
PinnedRootsSurvive == Reachable \cap reclaimed = {}
ControlProtected == Control \in live /\ roots[heads[Control]] = InitialValue
=============================================================================
