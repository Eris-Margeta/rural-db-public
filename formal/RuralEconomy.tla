-------------------------- MODULE RuralEconomy --------------------------
EXTENDS Naturals, Integers, FiniteSets

CONSTANTS InitialFunds, MaxFee, BrokenReleaseOnUnknown

ASSUME /\ InitialFunds \in Nat
       /\ MaxFee \in Nat
       /\ BrokenReleaseOnUnknown \in BOOLEAN

\* C09 abstraction: two single-use local simulator intents, one synthetic
\* wallet, and a cumulative charged sink. Integers denote credit units.
\* This is not the production ledger, real payments, or a liveness proof.
Intents == {"i1", "i2"}
Statuses == {"idle", "reserved", "unknown", "captured", "rejected"}

VARIABLES wallet, spent, held, status, obligation
vars == <<wallet, spent, held, status, obligation>>

SumHeld == held["i1"] + held["i2"]
Available == wallet - SumHeld

Init ==
    /\ wallet = InitialFunds
    /\ spent = 0
    /\ held = [i \in Intents |-> 0]
    /\ status = [i \in Intents |-> "idle"]
    /\ obligation = [i \in Intents |-> 0]

Reserve(i, n) ==
    /\ status[i] = "idle"
    /\ n > 0
    /\ Available >= n
    /\ held' = [held EXCEPT ![i] = n]
    /\ status' = [status EXCEPT ![i] = "reserved"]
    /\ UNCHANGED <<wallet, spent, obligation>>

\* The simulator charged f, but its response was lost. Local accounting
\* cannot release the reservation until it learns the outcome.
ExternalSuccessUnknown(i, f) ==
    /\ status[i] = "reserved"
    /\ f >= 0
    /\ f <= held[i]
    /\ f <= MaxFee
    /\ obligation' = [obligation EXCEPT ![i] = f]
    /\ status' = [status EXCEPT ![i] = "unknown"]
    /\ held' = IF BrokenReleaseOnUnknown
                THEN [held EXCEPT ![i] = 0]
                ELSE held
    /\ UNCHANGED <<wallet, spent>>

\* Reconciliation confirms the actual fee and releases the unused hold.
Confirm(i) ==
    /\ status[i] = "unknown"
    /\ wallet' = wallet - obligation[i]
    /\ spent' = spent + obligation[i]
    /\ held' = [held EXCEPT ![i] = 0]
    /\ status' = [status EXCEPT ![i] = "captured"]
    /\ UNCHANGED obligation

\* Rejection is only possible before an external success is recorded.
Reject(i) ==
    /\ status[i] = "reserved"
    /\ held' = [held EXCEPT ![i] = 0]
    /\ status' = [status EXCEPT ![i] = "rejected"]
    /\ UNCHANGED <<wallet, spent, obligation>>

Next ==
    \E i \in Intents :
        \/ \E n \in 1..InitialFunds : Reserve(i, n)
        \/ \E f \in 0..MaxFee : ExternalSuccessUnknown(i, f)
        \/ Confirm(i)
        \/ Reject(i)

TypeOK ==
    /\ wallet \in Int
    /\ spent \in Nat
    /\ held \in [Intents -> 0..InitialFunds]
    /\ status \in [Intents -> Statuses]
    /\ obligation \in [Intents -> 0..MaxFee]

Conservation == wallet + spent = InitialFunds
HoldsBounded == SumHeld <= wallet
UnknownCovered ==
    \A i \in Intents : status[i] = "unknown" => obligation[i] <= held[i]
NoNegative ==
    /\ wallet >= 0
    /\ spent >= 0
    /\ Available >= 0
    /\ \A i \in Intents : held[i] >= 0 /\ obligation[i] >= 0

Spec == Init /\ [][Next]_vars
=============================================================================
