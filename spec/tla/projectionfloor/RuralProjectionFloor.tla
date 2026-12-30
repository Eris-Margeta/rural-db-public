----------------------- MODULE RuralProjectionFloor -----------------------
EXTENDS Naturals, Sequences

CONSTANT Fault

(*
One exclusive follower and one independently enrolled keeper. The provider
already has a certified immutable entry. All transaction publications are
atomic. An interrupted keeper publication can leave either the prior or new
record selected. Only the projection can be restored to an older snapshot.
Generation 1 installs the entry. Generation 2 retires its control reply
without changing the entry or its address. Three session generations bound
the search. Object verification and durable data selection are independent
of keeper publication. Elections and the contents of the transfer are abstracted.
*)

Generations == 0..2
Pins == 0..3
Phases == {"idle", "recovering", "floorStaged", "floorPublished",
           "receiving", "dataStaged", "dataSelected", "serving"}

Entries(generation) == IF generation = 0 THEN <<>> ELSE <<"certifiedEntry">>

HasHistory(control, floor) ==
    LET prefix == Entries(floor) IN
        /\ Len(Entries(control)) >= Len(prefix)
        /\ SubSeq(Entries(control), 1, Len(prefix)) = prefix

VARIABLE s

Init ==
    s = [control |-> 0, floor |-> 0, publications |-> <<0>>,
         phase |-> "idle", pin |-> 0, released |-> 0, reachable |-> TRUE, revoked |-> FALSE,
         data |-> FALSE, handleAuthorized |-> TRUE, staleRead |-> FALSE,
         localGrant |-> TRUE, interruption |-> "none"]

Current == s.phase # "idle" /\ s.reachable /\ ~s.revoked

Open ==
    /\ s.phase = "idle"
    /\ s.pin + 1 \in Pins /\ s.reachable
    /\ HasHistory(s.control, s.floor)
    /\ Fault = "IndexOnly" \/ s.control >= s.floor
    /\ s' = [s EXCEPT !.phase = "recovering", !.pin = @ + 1, !.revoked = FALSE]

AppendProjection ==
    /\ s.phase = "recovering" /\ Current
    /\ s.control = 0
    /\ s' = [s EXCEPT !.control = 1]

RetireReply ==
    /\ s.phase = "recovering" /\ Current
    /\ s.control = 1
    /\ s' = [s EXCEPT !.control = 2]

StageFloor ==
    /\ s.phase = "recovering" /\ Current
    /\ s.control > s.floor
    /\ s' = [s EXCEPT !.phase = "floorStaged", !.localGrant = TRUE]

\* Staging may withdraw local permission while all voter proofs stay live.
WithdrawLocal ==
    /\ s.phase = "floorStaged" /\ s.localGrant
    /\ s' = [s EXCEPT !.localGrant = FALSE]

PublishFloor ==
    /\ s.phase = "floorStaged" /\ Current
    /\ s.localGrant \/ Fault = "StaleLocalGrant"
    /\ s' = [s EXCEPT !.floor = s.control, !.publications = Append(@, s.control),
                      !.phase = "floorPublished"]

ConfirmFloor ==
    /\ s.phase = "floorPublished" /\ Current
    /\ s' = [s EXCEPT !.phase = "recovering"]

Crash ==
    /\ s.phase # "idle"
    /\ s' = [s EXCEPT !.phase = "idle",
                      !.floor = IF Fault = "LostFloor" THEN 0 ELSE @,
                      !.interruption = CASE s.control = 2 /\ s.phase = "floorStaged" -> "beforePublish"
                                         [] s.control = 2 /\ s.phase = "floorPublished" -> "afterPublish"
                                         [] OTHER -> @]

RestoreProjection(earlier) ==
    /\ s.phase = "idle"
    /\ earlier < s.control
    /\ s' = [s EXCEPT !.control = earlier]

BeginTransfer ==
    /\ s.phase = "recovering" /\ Current
    /\ s.control > 0 /\ s.control = s.floor
    /\ s' = [s EXCEPT !.phase = IF s.data THEN "dataSelected" ELSE "receiving"]

StageData ==
    /\ s.phase = "receiving" /\ Current
    /\ s' = [s EXCEPT !.phase = "dataStaged"]

SelectData ==
    /\ s.phase = "dataStaged" /\ Current
    /\ s' = [s EXCEPT !.phase = "dataSelected", !.data = TRUE]

FinishOpen ==
    /\ s.phase = "dataSelected"
    /\ Fault = "UncheckedTransfer" \/ Current
    /\ s' = [s EXCEPT !.phase = "serving", !.handleAuthorized = Current]

Withdraw ==
    /\ s.reachable
    /\ s' = [s EXCEPT !.reachable = FALSE, !.revoked = s.phase # "idle",
                      !.interruption = IF s.phase = "dataStaged" THEN "transfer" ELSE @]

Reconnect ==
    /\ ~s.reachable
    /\ s' = [s EXCEPT !.reachable = TRUE]

Close ==
    /\ s.phase # "idle"
    /\ s.phase = "serving" \/ ~Current
    /\ s' = [s EXCEPT !.phase = "idle",
                      !.released = IF s.phase = "serving" THEN s.pin ELSE @]

\* The owner may be repinned to this same exact committed entry after release.
\* A copied session must still carry the active pin generation.
Read(session) ==
    /\ s.phase = "serving" /\ Current
    /\ session = s.pin \/ session = s.released
    /\ Fault = "StaleSession" \/ session = s.pin
    /\ s' = [s EXCEPT !.staleRead = session # s.pin]

Next ==
    \/ Open \/ AppendProjection \/ RetireReply
    \/ StageFloor \/ WithdrawLocal \/ PublishFloor \/ ConfirmFloor \/ Crash
    \/ \E earlier \in Generations : RestoreProjection(earlier)
    \/ BeginTransfer \/ StageData \/ SelectData \/ FinishOpen
    \/ Withdraw \/ Reconnect \/ Close
    \/ \E session \in 1..s.pin : Read(session)

Spec == Init /\ [][Next]_s

TypeOK ==
    /\ s.control \in Generations /\ s.floor \in Generations
    /\ Len(s.publications) \in 1..3 /\ s.publications[1] = 0
    /\ \A index \in 1..Len(s.publications) : s.publications[index] \in Generations
    /\ s.pin \in Pins /\ s.released \in 0..s.pin /\ s.phase \in Phases
    /\ \A value \in {s.reachable, s.revoked, s.data, s.handleAuthorized, s.staleRead, s.localGrant} : value \in BOOLEAN
    /\ s.interruption \in {"none", "beforePublish", "afterPublish", "transfer"}

KeeperRetainsPublication == s.floor = s.publications[Len(s.publications)]

KeeperHasGrant == s.phase = "floorPublished" => s.localGrant

PublishOnce == \A i \in 1..(Len(s.publications) - 1) : s.publications[i] < s.publications[i + 1]

OpenRequiresFloor == s.phase # "idle" => s.control >= s.floor /\ HasHistory(s.control, s.floor)

HandleNeedsVerifiedData == s.phase = "serving" => s.data /\ s.control = s.floor /\ s.control > 0

HandleUsesLiveFence == s.phase = "serving" => s.handleAuthorized

NoStaleSession == ~s.staleRead

\* These deliberately false invariants witness complete retries under the good rules.
NoRetryBeforePublication == ~(s.phase = "serving" /\ s.control = 2 /\ s.interruption = "beforePublish")
NoRetryAfterPublication == ~(s.phase = "serving" /\ s.control = 2 /\ s.interruption = "afterPublish")
NoRetryAfterTransfer == ~(s.phase = "serving" /\ s.pin > 1 /\ s.interruption = "transfer")

=============================================================================
