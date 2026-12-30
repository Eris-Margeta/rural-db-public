-------------------------- MODULE RuralDurableMark --------------------------
EXTENDS Integers, Sequences
CONSTANTS Writers, MaxRows, MaxCrashes, Break
ASSUME /\ MaxRows \in Nat /\ MaxCrashes \in Nat
       /\ Break \in {"None", "AckBeforeMark", "MarkBeforeSync", "RecoverBelowMark",
                     "WakeWrongWriter", "FailedSyncAcks", "SwapBeforeRows"}

(* One node of src/storage/receipt_log.zig, Format2: many writers append rows
   without a sync, one of the waiting writers syncs for all (a flight), and a
   writer is told "durable" only when the mark covers its number.

   Break = "None" is the design. Every other value changes one place, marked
   with its name. A row is [n, life]: its number and the number of crashes
   before it was made, so a row made again after a crash is another row. *)
VARIABLES
    mem,      \* rows appended and not yet in a flight; lost in a crash
    batch,    \* the rows of the flight; <<>> when there is none
    phase,    \* where the flight is: idle, write, sync, slot, slotsync, publish
    file,     \* frames in the segment files, in order
    fileSafe, \* so many of them are certain to outlive a power cut
    slot,     \* the head named by the newest COMMIT slot as the system shows it
    slotSafe, \* the head named by the newest COMMIT slot that is certain
    mark,     \* the durable mark the handle publishes
    want,     \* per writer: the row it waits for, or None
    woken,    \* the sleepers woken by the last publication
    acked,    \* rows whose writer was told "durable": a fact of the outside world
    swapped,  \* the highest row a durable head swap depends on
    failed,   \* a sync failed: the handle serves no more
    up, crashes
vars == <<mem, batch, phase, file, fileSafe, slot, slotSafe, mark, want, woken,
          acked, swapped, failed, up, crashes>>

None == [n |-> 0, life |-> 0]
Chain == file \o (IF phase = "write" THEN batch ELSE <<>>) \o mem
Tip == Len(Chain)
Range(rows) == {rows[k] : k \in 1..Len(rows)}
Serving == up /\ ~failed

Init ==
    /\ mem = <<>> /\ batch = <<>> /\ phase = "idle"
    /\ file = <<>> /\ fileSafe = 0 /\ slot = 0 /\ slotSafe = 0 /\ mark = 0
    /\ want = [w \in Writers |-> None] /\ woken = {} /\ acked = {} /\ swapped = 0
    /\ failed = FALSE /\ up = TRUE /\ crashes = 0

(* appendSoft: the row gets its number and its place in the chain at once. The
   writer then waits for it. Appends go on while a flight waits for the disk. *)
AppendRow(w) ==
    /\ Serving /\ want[w] = None /\ Tip < MaxRows
    /\ LET row == [n |-> Tip + 1, life |-> crashes]
       IN mem' = Append(mem, row) /\ want' = [want EXCEPT ![w] = row]
    /\ UNCHANGED <<batch, phase, file, fileSafe, slot, slotSafe, mark, woken,
                   acked, swapped, failed, up, crashes>>

(* The first waiter whose number is not covered leads. It takes all rows there. *)
Lead(w) ==
    /\ Serving /\ phase = "idle" /\ want[w].n > mark /\ mem /= <<>>
    /\ batch' = mem /\ mem' = <<>> /\ phase' = "write"
    /\ UNCHANGED <<file, fileSafe, slot, slotSafe, mark, want, woken, acked,
                   swapped, failed, up, crashes>>

WriteFrames ==
    /\ Serving /\ phase = "write"
    /\ file' = file \o batch /\ phase' = "sync"
    /\ UNCHANGED <<mem, batch, fileSafe, slot, slotSafe, mark, want, woken, acked,
                   swapped, failed, up, crashes>>

(* One sync covers every frame written before it. "MarkBeforeSync" leaves it out. *)
SyncFrames ==
    /\ Serving /\ phase = "sync"
    /\ fileSafe' = IF Break = "MarkBeforeSync" THEN fileSafe ELSE Len(file)
    /\ phase' = "slot"
    /\ UNCHANGED <<mem, batch, file, slot, slotSafe, mark, want, woken, acked,
                   swapped, failed, up, crashes>>

WriteSlot ==
    /\ Serving /\ phase = "slot"
    /\ slot' = Len(file) /\ phase' = "slotsync"
    /\ UNCHANGED <<mem, batch, file, fileSafe, slotSafe, mark, want, woken, acked,
                   swapped, failed, up, crashes>>

SyncSlot ==
    /\ Serving /\ phase = "slotsync"
    /\ slotSafe' = slot /\ phase' = "publish"
    /\ UNCHANGED <<mem, batch, file, fileSafe, slot, mark, want, woken, acked,
                   swapped, failed, up, crashes>>

(* The mark moves after the syncs that cover it, and all sleepers wake. *)
Publish ==
    /\ Serving /\ phase = "publish"
    /\ mark' = slotSafe /\ batch' = <<>> /\ phase' = "idle"
    /\ woken' = {w \in Writers : want[w] /= None}
    /\ UNCHANGED <<mem, file, fileSafe, slot, slotSafe, want, acked, swapped,
                   failed, up, crashes>>

(* Either sync may fail. What it did not write may be gone although a later sync
   succeeds, so nobody is told "durable" by this handle again. *)
SyncFails ==
    /\ Serving /\ phase \in {"sync", "slotsync"}
    /\ failed' = TRUE
    /\ UNCHANGED <<mem, batch, phase, file, fileSafe, slot, slotSafe, mark, want,
                   woken, acked, swapped, up, crashes>>

Covered(w) ==
    \/ Serving /\ want[w].n <= mark
    \/ Break = "AckBeforeMark" /\ Serving /\ want[w].n <= Len(file)
    \/ Break = "WakeWrongWriter" /\ Serving /\ w \in woken
    \/ Break = "FailedSyncAcks" /\ up /\ failed /\ want[w].n <= Len(file)

(* wait returns without an error: the answer names a number. *)
Ack(w) ==
    /\ want[w] /= None /\ Covered(w)
    /\ acked' = acked \cup {want[w]}
    /\ want' = [want EXCEPT ![w] = None] /\ woken' = woken \ {w}
    /\ UNCHANGED <<mem, batch, phase, file, fileSafe, slot, slotSafe, mark,
                   swapped, failed, up, crashes>>

(* wait returns the error: the writer is told nothing about its row. *)
Refuse(w) ==
    /\ up /\ failed /\ want[w] /= None
    /\ want' = [want EXCEPT ![w] = None]
    /\ UNCHANGED <<mem, batch, phase, file, fileSafe, slot, slotSafe, mark, woken,
                   acked, swapped, failed, up, crashes>>

(* A head swap may name any row appended before it, so it becomes durable only
   when the mark covers all of them. *)
Swap ==
    /\ Serving /\ Tip > swapped
    /\ mark = Tip \/ Break = "SwapBeforeRows"
    /\ swapped' = Tip
    /\ UNCHANGED <<mem, batch, phase, file, fileSafe, slot, slotSafe, mark, want,
                   woken, acked, failed, up, crashes>>

(* Power cut: any unsynced tail of the frames is lost, and the unsynced slot
   shows its old or its new content (a slot is written within one sector). *)
Crash(keep, head) ==
    /\ up /\ crashes < MaxCrashes
    /\ keep \in fileSafe..Len(file) /\ head \in {slotSafe, slot}
    /\ file' = SubSeq(file, 1, keep) /\ slot' = head
    /\ mem' = <<>> /\ batch' = <<>> /\ phase' = "idle"
    /\ want' = [w \in Writers |-> None] /\ woken' = {}
    /\ up' = FALSE /\ crashes' = crashes + 1
    /\ UNCHANGED <<fileSafe, slotSafe, mark, acked, swapped, failed>>

(* Recovery keeps exactly what the slot names, cuts all above it and syncs both.
   The mark is what it finds: there is no other record of it. *)
Recover(head) ==
    /\ ~up
    /\ head = slot \/ (Break = "RecoverBelowMark" /\ head + 1 = slot)
    /\ file' = SubSeq(file, 1, IF head < Len(file) THEN head ELSE Len(file))
    /\ fileSafe' = Len(file') /\ slot' = head /\ slotSafe' = head /\ mark' = head
    /\ failed' = FALSE /\ up' = TRUE
    /\ UNCHANGED <<mem, batch, phase, want, woken, acked, swapped, crashes>>

Next ==
    \/ \E w \in Writers : AppendRow(w) \/ Lead(w) \/ Ack(w) \/ Refuse(w)
    \/ WriteFrames \/ SyncFrames \/ WriteSlot \/ SyncSlot \/ Publish \/ SyncFails \/ Swap
    \/ \E keep \in 0..MaxRows, head \in 0..MaxRows : Crash(keep, head)
    \/ \E head \in 0..MaxRows : Recover(head)
Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ Tip <= MaxRows /\ fileSafe \in 0..Len(file) /\ slotSafe <= slot
    /\ mark \in 0..MaxRows /\ swapped \in 0..MaxRows /\ woken \subseteq Writers
    /\ phase \in {"idle", "write", "sync", "slot", "slotsync", "publish"}
    /\ failed \in BOOLEAN /\ up \in BOOLEAN /\ crashes \in 0..MaxCrashes

(* Every row has the number of its place. *)
OneChain == \A k \in 1..Tip : Chain[k].n = k

(* The mark never passes what frames and slot are certain to hold. *)
MarkIsDurable == up => mark <= slotSafe /\ mark <= fileSafe

(* No answer ever named a number above the mark. *)
NoAckAboveMark == up => \A row \in acked : row.n <= mark

(* Up again after any crash, every row that was called durable is there. *)
AckedStays == up => acked \subseteq Range(file)

(* A durable head never names a row that a power cut can take. *)
HeadCovered == up => swapped <= mark

(* The mark only grows, across crashes too. *)
MarkNeverBack == [][mark' >= mark]_vars
=============================================================================
