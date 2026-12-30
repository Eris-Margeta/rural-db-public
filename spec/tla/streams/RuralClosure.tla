----------------------------- MODULE RuralClosure -----------------------------
EXTENDS Naturals, FiniteSets
CONSTANTS Early, ReleaseEarly, EarlyAction
Part == {1, 2}
VARIABLES have, published, reader, work, stable, admitted, ack, link
vars == <<have, published, reader, work, stable, admitted, ack, link>>
Init == /\ have = {} /\ published = FALSE /\ reader = FALSE
        /\ work = FALSE /\ stable = FALSE /\ admitted = FALSE
        /\ ack = FALSE /\ link = FALSE
Receive == /\ have # Part /\ \E i \in Part \ have: have' = have \cup {i}
           /\ UNCHANGED <<published,reader,work,stable,admitted,ack,link>>
Publish == /\ ~published /\ (Early \/ have = Part)
           /\ published' = TRUE
           /\ UNCHANGED <<have,reader,work,stable,admitted,ack,link>>
Read == /\ published /\ ~reader /\ reader' = TRUE
        /\ UNCHANGED <<have,published,work,stable,admitted,ack,link>>
Remove == /\ published /\ published' = FALSE
          /\ UNCHANGED <<have,reader,work,stable,admitted,ack,link>>
Collect == /\ ~published /\ (ReleaseEarly \/ ~reader) /\ have # {}
           /\ have' = {}
           /\ UNCHANGED <<published,reader,work,stable,admitted,ack,link>>
Reserve == /\ ~admitted /\ admitted' = TRUE
           /\ UNCHANGED <<have,published,reader,work,stable,ack,link>>
Flush == /\ admitted /\ ~stable /\ stable' = TRUE
         /\ UNCHANGED <<have,published,reader,work,admitted,ack,link>>
Act == /\ ~work /\ admitted /\ (EarlyAction \/ stable) /\ work' = TRUE
       /\ UNCHANGED <<have,published,reader,stable,admitted,ack,link>>
Crash == /\ admitted /\ ~stable /\ admitted' = FALSE
         /\ UNCHANGED <<have,published,reader,work,stable,ack,link>>
Connect == /\ link' = ~link
           /\ UNCHANGED <<have,published,reader,work,stable,admitted,ack>>
Confirm == /\ link /\ stable /\ ~ack /\ ack'= TRUE
           /\ UNCHANGED <<have,published,reader,work,stable,admitted,link>>
Next == Receive \/ Publish \/ Read \/ Remove \/ Collect \/ Reserve \/ Flush \/ Act \/ Crash \/ Connect \/ Confirm
Spec == Init /\ [][Next]_vars
Complete == published => have = Part
Pinned == reader => have = Part
Recorded == work => stable
Known == ack => stable
=============================================================================
