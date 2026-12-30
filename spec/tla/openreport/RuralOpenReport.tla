------------------------- MODULE RuralOpenReport -------------------------
(***************************************************************************)
(* RS-08 open report. Code: rural          *)
(* src/grove_abi.zig rural_grove_open_report / writeOpenReport /           *)
(* headsJournalTruncated / needsRecovery; receipt_log repairedTails.       *)
(*                                                                         *)
(* A dead writer leaves an unacknowledged tail of `junk` bytes on the log  *)
(* (power loss, RS-01). Then handles open:                                 *)
(*   writer open  repairs (cuts) the tail and the report names exactly the *)
(*                bytes it dropped (repaired_tails.dropped_bytes, H-07);   *)
(*   read open    repairs NOTHING and reports needs_recovery = TRUE iff a *)
(*                writer open would repair (H-08).                         *)
(* The report describes THAT open (OR-2): a later append by the writer or *)
(* a later crash does not change it.                                       *)
(*                                                                         *)
(* Negative controls (must violate an invariant):                          *)
(*   LiveReport     the report is recomputed from the live store on every *)
(*                  call (violates OR-2 once the writer's append cuts the *)
(*                  tail, or reports 0 in a clean second look).            *)
(*   ReaderRepairs  a read open cuts the tail (violates RS-03: a read      *)
(*                  handle never writes).                                  *)
(***************************************************************************)
EXTENDS Naturals
CONSTANTS MaxJunk, LiveReport, ReaderRepairs

VARIABLES junk,        \* unacknowledged tail bytes in the store
          kind,        \* "none" | "writer" | "reader": the handle under test
          atOpen,      \* tail bytes present when that handle opened
          repDropped,  \* report: bytes dropped by this open
          repNeeds     \* report: needs_recovery

vars == <<junk, kind, atOpen, repDropped, repNeeds>>

Init == /\ junk = 0 /\ kind = "none" /\ atOpen = 0 /\ repDropped = 0 /\ repNeeds = FALSE

\* a dead writer / power loss leaves a tail (only while no handle is open)
Tear == /\ kind = "none" /\ junk < MaxJunk
        /\ junk' = junk + 1
        /\ UNCHANGED <<kind, atOpen, repDropped, repNeeds>>

OpenWriter == /\ kind = "none"
              /\ kind' = "writer" /\ atOpen' = junk
              /\ repDropped' = junk /\ repNeeds' = FALSE
              /\ junk' = 0                       \* the open repaired

OpenReader == /\ kind = "none"
              /\ kind' = "reader" /\ atOpen' = junk
              /\ repDropped' = 0 /\ repNeeds' = (junk > 0)
              /\ junk' = IF ReaderRepairs THEN 0 ELSE junk

\* the writer appends one acknowledged record: it cuts any remaining tail and adds valid bytes
Append == /\ kind = "writer"
          /\ junk' = 0
          /\ UNCHANGED <<kind, atOpen, repDropped, repNeeds>>

Close == /\ kind # "none"
         /\ kind' = "none"
         /\ UNCHANGED <<junk, atOpen, repDropped, repNeeds>>

Next == Tear \/ OpenWriter \/ OpenReader \/ Append \/ Close

Spec == Init /\ [][Next]_vars

\* what open_report returns right now
ReportDropped == IF LiveReport THEN (IF kind = "writer" THEN junk ELSE 0) ELSE repDropped

TypeOK == /\ junk \in 0..MaxJunk /\ kind \in {"none", "writer", "reader"}
          /\ atOpen \in 0..MaxJunk /\ repDropped \in 0..MaxJunk /\ repNeeds \in BOOLEAN

\* H-07: a writer's report names exactly the bytes its open dropped, for the handle's whole life (OR-2)
WriterReportExact == kind = "writer" => ReportDropped = atOpen

\* H-08 + RS-03: a read handle drops nothing and says whether a writer open would repair
ReaderReport == kind = "reader" => /\ repDropped = 0 /\ repNeeds = (atOpen > 0)

\* RS-03: opening a reader never changes the store (the tail is still there after a reader open)
ReaderNoRepair == kind = "reader" => junk = atOpen

=========================================================================
