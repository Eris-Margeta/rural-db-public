------------------------------ MODULE PipeMeter ------------------------------
EXTENDS Integers

CONSTANT Break
ASSUME Break \in {"None", "StaleCompare", "ReplayCredit", "ForgetReserved"}

(* Source: src/service/pipe_meter.zig Meter.spend. Two local meters share
   one declaration row and a protected writer life. A meter serializes its
   own use, but both can read the same row before either reserve commits.
   Wire byte counts are scaled down. The signed limit never changes.
   Used is an independent history of released spends. A lost commit reply
   fences the writer after the durable cut but before releasing that spend.
   A crash or fence forfeits cached bytes and unfinished reads. The durable
   receipt is abstracted as its credit amount for the replay mutation. *)
Meters == {"left", "right"}
SignedLimit == 4
Block == 2
Requests == 1..3
Bytes == 0..(2 * SignedLimit)
NoRead == [cut |-> 0, bytes |-> 0, extra |-> 0]
NoPending == [m \in Meters |-> NoRead]
NoCredit == [m \in Meters |-> 0]
Min(a, b) == IF a < b THEN a ELSE b
Max(a, b) == IF a > b THEN a ELSE b

VARIABLES reserved, used, available, pending, receipt, mode
vars == <<reserved, used, available, pending, receipt, mode>>
LiveAvailable == IF mode = "open" THEN available["left"] + available["right"] ELSE 0

Init ==
    /\ reserved = 0 /\ used = 0
    /\ available = NoCredit /\ pending = NoPending
    /\ receipt = NoCredit /\ mode = "open"

ReadReservation(m, bytes) ==
    LET shortage == bytes - available[m]
        remaining == SignedLimit - reserved
        extra == Min(remaining, Max(Block, shortage))
    IN /\ mode = "open" /\ pending[m] = NoRead
       /\ shortage > 0 /\ shortage <= remaining
       /\ pending' = [pending EXCEPT ![m] = [cut |-> reserved, bytes |-> bytes, extra |-> extra]]
       /\ UNCHANGED <<reserved, used, available, receipt, mode>>

DropRead(m) ==
    /\ mode = "open" /\ pending[m] # NoRead
    /\ pending' = [pending EXCEPT ![m] = NoRead]
    /\ UNCHANGED <<reserved, used, available, receipt, mode>>

CommitReservation(m, replyLost) ==
    LET req == pending[m] IN
    /\ mode = "open" /\ req # NoRead
    /\ req.cut = reserved \/ Break = "StaleCompare"
    /\ reserved' = req.cut + req.extra
    /\ receipt' = [receipt EXCEPT ![m] = req.extra]
    /\ IF replyLost
       THEN /\ mode' = "fenced" /\ available' = NoCredit /\ pending' = NoPending
            /\ UNCHANGED used
       ELSE /\ used' = used + req.bytes
            /\ available' = [available EXCEPT ![m] = @ + req.extra - req.bytes]
            /\ pending' = [pending EXCEPT ![m] = NoRead]
            /\ UNCHANGED mode

SpendCached(m, bytes) ==
    /\ mode = "open" /\ pending[m] = NoRead /\ bytes <= available[m]
    /\ used' = used + bytes
    /\ available' = [available EXCEPT ![m] = @ - bytes]
    /\ UNCHANGED <<reserved, pending, receipt, mode>>

Crash ==
    /\ mode = "open" /\ mode' = "crashed"
    /\ pending' = NoPending /\ available' = NoCredit
    /\ UNCHANGED <<reserved, used, receipt>>

Restart ==
    /\ mode \in {"crashed", "fenced"} /\ mode' = "open"
    /\ reserved' = IF Break = "ForgetReserved" THEN 0 ELSE reserved
    /\ UNCHANGED <<used, pending, available, receipt>>

ReplayReceipt(m) ==
    /\ Break = "ReplayCredit" /\ mode = "open" /\ pending[m] = NoRead
    /\ receipt[m] > 0
    /\ available' = [available EXCEPT ![m] = @ + receipt[m]]
    /\ UNCHANGED <<reserved, used, pending, receipt, mode>>

Next ==
    \/ \E m \in Meters, bytes \in Requests : ReadReservation(m, bytes) \/ SpendCached(m, bytes)
    \/ \E m \in Meters, lost \in BOOLEAN : CommitReservation(m, lost)
    \/ \E m \in Meters : DropRead(m) \/ ReplayReceipt(m)
    \/ Crash \/ Restart

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ reserved \in Bytes /\ used \in Bytes
    /\ available \in [Meters -> Bytes]
    /\ pending \in [Meters -> [cut : 0..SignedLimit, bytes : Requests \cup {0}, extra : 0..SignedLimit]]
    /\ receipt \in [Meters -> 0..SignedLimit] /\ mode \in {"open", "crashed", "fenced"}
    /\ mode # "open" => available = NoCredit /\ pending = NoPending

Conservation == used + LiveAvailable <= reserved /\ reserved <= SignedLimit
=============================================================================
