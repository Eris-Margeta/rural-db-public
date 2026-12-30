---------------------------- MODULE RuralVoterFlight ----------------------------
EXTENDS Naturals, FiniteSets

CONSTANT Fault
Clients == 1..2
Generations == 1..2
Writers == {"campaign", "replicate", "pin"}
Operations == Writers \cup {"read"}
TipChecks == {"pin", "replicate"}
Replies == {"inflight", "ok", "error"}
ReleaseStages == {"none", "inflight", "handoff"}
Interruptions == {"failed pin", "released pending pin", "released read", "withdrawn permission"}

\* Every pin targets the same candidate tip. Voter contents
\* and quorum decisions are abstracted to the transport reply. Clients model
\* a caller and a reentrant caller during the unlocked portion of a call.
Idle == [kind |-> "idle", generation |-> 0, reply |-> "inflight",
         firstGrant |-> FALSE, ownerRelease |-> "none", withdrawnAtLastReply |-> FALSE]
EmptyReturn == [kind |-> "idle", accepted |-> FALSE, ownerReleased |-> FALSE,
                currentGrant |-> FALSE, samePin |-> FALSE]
EmptyRelease == [before |-> 0, after |-> 0]

VARIABLES reserved, flights, pin, generation, revoked, grant,
          returned, staleRelease, callbackDuringFlight, interrupted, recovered,
          restoredHandoff
vars == <<reserved, flights, pin, generation, revoked, grant,
          returned, staleRelease, callbackDuringFlight, interrupted, recovered,
          restoredHandoff>>

Init ==
    /\ reserved = 0
    /\ flights = [client \in Clients |-> Idle]
    /\ pin = 0
    /\ generation = 0
    /\ revoked = FALSE
    /\ grant = TRUE
    /\ returned = EmptyReturn
    /\ staleRelease = EmptyRelease
    /\ callbackDuringFlight = FALSE
    /\ interrupted = {}
    /\ recovered = {}
    /\ restoredHandoff = FALSE

Outstanding == {client \in Clients : flights[client] # Idle}

Bypass(kind) ==
    \/ /\ Fault = "OverlapCampaign"
       /\ kind = "campaign"
    \/ /\ Fault = "OverlapReplicate"
       /\ kind = "replicate"
    \/ /\ Fault = "OverlapPin"
       /\ kind = "pin"
    \/ /\ Fault = "OverlapRead"
       /\ kind = "read"

Begin(client, kind) ==
    /\ flights[client] = Idle
    /\ reserved = 0 \/ Bypass(kind)
    /\ IF kind = "read" THEN pin # 0 /\ ~revoked /\ grant ELSE pin = 0
    /\ kind = "pin" => generation + 1 \in Generations
    /\ reserved' = client
    /\ flights' = [flights EXCEPT ![client] =
                      [Idle EXCEPT !.kind = kind,
                                   !.generation = IF kind = "pin" THEN generation + 1 ELSE pin]]
    /\ UNCHANGED <<pin, generation, revoked, grant, returned, staleRelease,
                   callbackDuringFlight, interrupted, recovered, restoredHandoff>>

\* A and B validate the same tip in order. A's local grant may change
\* during B's call, while B's permission stays true in this bound.
ObserveFirstGrant(client) ==
    /\ flights[client].kind \in TipChecks
    /\ flights[client].reply = "inflight"
    /\ ~flights[client].firstGrant
    /\ grant
    /\ flights' = [flights EXCEPT ![client].firstGrant = TRUE]
    /\ UNCHANGED <<reserved, pin, generation, revoked, grant, returned, staleRelease,
                   callbackDuringFlight, interrupted, recovered, restoredHandoff>>

\* B's successful reply preserves the earlier observation of A. The
\* reservation stays in place until the mutex is reacquired for handoff.
CompleteIO(client, reply) ==
    LET f == flights[client]
    IN
    /\ f # Idle
    /\ f.reply = "inflight"
    /\ (f.kind \in TipChecks /\ reply = "ok") => f.firstGrant
    /\ flights' = [flights EXCEPT ![client].reply = reply,
                                 ![client].withdrawnAtLastReply =
                                     (f.kind = "pin" /\ reply = "ok" /\ ~grant)]
    /\ UNCHANGED <<reserved, pin, generation, revoked, grant, returned, staleRelease,
                   callbackDuringFlight, interrupted, recovered, restoredHandoff>>

Finish(client) ==
    LET f == flights[client]
        samePin == pin = f.generation /\ ~revoked
        accept ==
            /\ f.reply = "ok"
            /\ CASE f.kind = "pin" ->
                       /\ f.ownerRelease = "none" \/ Fault = "IgnorePendingRelease"
                       /\ IF Fault = "UseCachedGrant" THEN f.firstGrant ELSE grant
                 [] f.kind = "replicate" ->
                       IF Fault = "ReplicateUsesCachedGrant" THEN f.firstGrant ELSE grant
                 [] f.kind = "read" ->
                       /\ samePin \/ Fault = "IgnoreReadRelease"
                       /\ grant
                 [] OTHER -> TRUE
        leak ==
            \/ Fault = "LeakOnError" /\ f.reply = "error"
            \/ Fault = "LeakOnRevocation" /\ f.reply = "ok" /\ ~accept
        interruptions ==
            {reason \in Interruptions :
                \/ reason = "failed pin" /\ f.kind = "pin" /\ f.reply = "error"
                \/ reason = "released pending pin" /\ f.kind = "pin" /\
                       f.ownerRelease = "inflight" /\ f.reply = "ok"
                \/ reason = "released read" /\ f.kind = "read" /\
                       f.ownerRelease = "inflight" /\ f.reply = "ok"
                \/ reason = "withdrawn permission" /\ f.kind = "pin" /\
                       f.withdrawnAtLastReply /\ ~grant /\ f.reply = "ok"}
    IN
    /\ reserved = client
    /\ f # Idle
    /\ f.reply # "inflight"
    /\ flights' = [flights EXCEPT ![client] = Idle]
    /\ reserved' = IF leak THEN client ELSE 0
    /\ pin' = IF accept /\ f.kind = "pin" THEN f.generation ELSE pin
    /\ generation' = IF accept /\ f.kind = "pin" THEN f.generation ELSE generation
    /\ revoked' = IF f.kind = "read" /\ ~accept /\ pin # 0 THEN TRUE ELSE revoked
    /\ returned' = [kind |-> f.kind, accepted |-> accept, ownerReleased |-> f.ownerRelease # "none",
                     currentGrant |-> (f.kind \in TipChecks /\ grant),
                     samePin |-> (f.kind = "read" /\ samePin)]
    /\ interrupted' = interrupted \cup (IF accept THEN {} ELSE interruptions)
    /\ recovered' = IF f.kind = "read" /\ accept THEN interrupted ELSE recovered
    /\ restoredHandoff' = (restoredHandoff \/ (f.kind = "pin" /\ accept /\ f.withdrawnAtLastReply))
    /\ UNCHANGED <<grant, staleRelease, callbackDuringFlight>>

OwnerRelease ==
    /\ pin # 0 \/ \E client \in Outstanding : flights[client].kind = "pin"
    /\ flights' =
          [client \in Clients |->
              IF flights[client].kind \in {"pin", "read"} /\ flights[client].ownerRelease = "none"
              THEN [flights[client] EXCEPT !.ownerRelease =
                    IF flights[client].reply = "inflight" THEN "inflight" ELSE "handoff"]
              ELSE flights[client]]
    /\ pin' = 0
    /\ revoked' = FALSE
    /\ UNCHANGED <<reserved, generation, grant, returned, staleRelease,
                   callbackDuringFlight, interrupted, recovered, restoredHandoff>>

SessionRelease(requested) ==
    /\ requested <= generation
    /\ pin # 0
    /\ LET stale == requested # pin
           clear == ~stale \/ Fault = "ReleaseByTip"
       IN
       /\ pin' = IF clear THEN 0 ELSE pin
       /\ revoked' = IF clear THEN FALSE ELSE revoked
       /\ staleRelease' = IF stale THEN [before |-> pin, after |-> pin'] ELSE staleRelease
    /\ UNCHANGED <<reserved, flights, generation, grant, returned,
                   callbackDuringFlight, interrupted, recovered, restoredHandoff>>

ChangeGrant ==
    /\ grant' = ~grant
    /\ UNCHANGED <<reserved, flights, pin, generation, revoked, returned, staleRelease,
                   callbackDuringFlight, interrupted, recovered, restoredHandoff>>

\* Policy callbacks call Source.permits even when permission is denied.
\* A live session is required, so the competing call here is a read.
PolicyCallback ==
    /\ pin # 0 /\ ~revoked
    /\ reserved = 0 \/ Fault = "PolicyDuringRead"
    /\ callbackDuringFlight' = (callbackDuringFlight \/ Outstanding # {})
    /\ revoked' = ~grant
    /\ UNCHANGED <<reserved, flights, pin, generation, grant, returned, staleRelease,
                   interrupted, recovered, restoredHandoff>>

Next ==
    \/ \E client \in Clients, kind \in Operations : Begin(client, kind)
    \/ \E client \in Clients : ObserveFirstGrant(client)
    \/ ChangeGrant
    \/ \E client \in Clients, reply \in {"ok", "error"} : CompleteIO(client, reply)
    \/ \E client \in Clients : Finish(client)
    \/ OwnerRelease
    \/ \E requested \in Generations : SessionRelease(requested)
    \/ PolicyCallback

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ reserved \in {0} \cup Clients
    /\ generation \in {0} \cup Generations
    /\ pin \in {0, generation}
    /\ flights \in [Clients -> [kind : Operations \cup {"idle"},
                                generation : {0} \cup Generations, reply : Replies,
                                firstGrant : BOOLEAN, ownerRelease : ReleaseStages,
                                withdrawnAtLastReply : BOOLEAN]]
    /\ revoked \in BOOLEAN
    /\ grant \in BOOLEAN
    /\ returned \in [kind : Operations \cup {"idle"}, accepted : BOOLEAN,
                     ownerReleased : BOOLEAN, currentGrant : BOOLEAN, samePin : BOOLEAN]
    /\ staleRelease \in [before : {0} \cup Generations, after : {0} \cup Generations]
    /\ callbackDuringFlight \in BOOLEAN
    /\ interrupted \subseteq Interruptions
    /\ recovered \subseteq interrupted
    /\ restoredHandoff \in BOOLEAN

ExclusiveFlight == Cardinality(Outstanding) <= 1
PolicyOutsideFlight == ~callbackDuringFlight
ReservationTracksFlight == Outstanding = IF reserved = 0 THEN {} ELSE {reserved}
PinSurvivesOnlyWithoutRelease == returned.kind = "pin" /\ returned.accepted => ~returned.ownerReleased
PinUsesCurrentGrant == returned.kind = "pin" /\ returned.accepted => returned.currentGrant
ReplicateUsesCurrentGrant ==
    returned.kind = "replicate" /\ returned.accepted => returned.currentGrant
ReadUsesLivePin ==
    returned.kind = "read" /\ returned.accepted => returned.samePin /\ ~returned.ownerReleased
StaleReleaseKeepsPin == staleRelease.before = staleRelease.after

\* These deliberately false invariants witness successful reads after cleanup,
\* reuse of the same tip with a later pin, and restoration at the handoff
\* of a grant already missing when the last voter replied.
NoReadAfterFailedPin == "failed pin" \notin recovered
NoReadAfterReleasedPendingPin == "released pending pin" \notin recovered
NoReadAfterReleasedRead == "released read" \notin recovered
NoReadAfterGrantWithdrawal == "withdrawn permission" \notin recovered
NoRestoredHandoff == ~restoredHandoff

==================================================================================
