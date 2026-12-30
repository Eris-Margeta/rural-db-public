-------------------------------- MODULE Readiness --------------------------------
EXTENDS Naturals, Sequences

CONSTANT Fault

(* Two required members, one replaceable device, a single 1 -> 2 floor
   plan, two competing control serials, and one data serial per format.
   A history sequence stands for the exact certified cut, not its length.
   The witness, local data slot, readiness reports and floor are durable.
   The prepared report snapshot and negotiated writer sessions are volatile.
   Authentication, removal safety and the production host's mutual exclusion
   of cutover and data publication are abstracted by atomic guarded actions. *)
Nodes == {1, 2}
Formats == {1, 2}
Serials == {1, 2}
Writes == [serial: Serials, format: Formats, floorAtWrite: Formats]
Histories == UNION {[1..n -> Writes] : n \in 0..2}
DeviceOf(now, node) == IF node = 1 THEN 1 ELSE now
Reports == [present: BOOLEAN, cut: Histories, device: 1..2]
NoReport == [present |-> FALSE, cut |-> <<>>, device |-> 1]
NoReports == [node \in Nodes |-> NoReport]
Plans == [prepared: BOOLEAN, expectedFloor: Formats, cut: Histories, evidence: [Nodes -> Reports]]
NoPlan == [prepared |-> FALSE, expectedFloor |-> 1, cut |-> <<>>, evidence |-> NoReports]
Certificates == [serial: 0..2, plan: Plans, cutAtCommit: Histories, floorAtCommit: Formats, deviceAtCommit: 1..2]
NoCertificate == [serial |-> 0, plan |-> NoPlan, cutAtCommit |-> <<>>, floorAtCommit |-> 1, deviceAtCommit |-> 1]

VARIABLES history, accepted, local, dataUp, sessions, acknowledged,
          device, reports, controlUp, plan, floor, certificate, returned
vars == <<history, accepted, local, dataUp, sessions, acknowledged,
          device, reports, controlUp, plan, floor, certificate, returned>>

Has(h, serial) == \E i \in DOMAIN h : h[i].serial = serial
Position(h, serial) == CHOOSE i \in DOMAIN h : h[i].serial = serial
Prefix(p, h) == Len(p) <= Len(h) /\ p = SubSeq(h, 1, Len(p))

Init ==
    /\ history = <<>>
    /\ accepted = <<>>
    /\ local = 0
    /\ dataUp = TRUE
    /\ sessions = {}
    /\ acknowledged = {}
    /\ device = 1
    /\ reports = NoReports
    /\ controlUp = TRUE
    /\ plan = NoPlan
    /\ floor = 1
    /\ certificate = NoCertificate
    /\ returned = {}

(* A member is already qualified for both formats when it reports. Replacing
   the device does not delete the old report, but prevents it counting. *)
Report(node) ==
    /\ controlUp /\ floor = 1
    /\ reports' = [reports EXCEPT ![node] = [present |-> TRUE, cut |-> history, device |-> DeviceOf(device, node)]]
    /\ UNCHANGED <<history, accepted, local, dataUp, sessions, acknowledged,
                   device, controlUp, plan, floor, certificate, returned>>

Replace ==
    /\ device = 1
    /\ device' = 2
    /\ UNCHANGED <<history, accepted, local, dataUp, sessions, acknowledged,
                   reports, controlUp, plan, floor, certificate, returned>>

Prepare ==
    /\ controlUp /\ floor = 1
    /\ plan' = [prepared |-> TRUE, expectedFloor |-> floor, cut |-> history, evidence |-> reports]
    /\ UNCHANGED <<history, accepted, local, dataUp, sessions, acknowledged,
                   device, reports, controlUp, floor, certificate, returned>>

Ready(node) ==
    \/ /\ ~plan.evidence[node].present
       /\ Fault = "MissingReport"
    \/ /\ plan.evidence[node].present
       /\ plan.evidence[node].cut = plan.cut
       /\ (plan.evidence[node].device = DeviceOf(device, node) \/ Fault = "StaleDevice")

(* Compare both the durable floor predecessor and exact live witness cut at
   the certificate's serialization point, plus every selected live device.
   A reply can be lost between this atomic action and ReadFloorReply. *)
Advance(serial) ==
    /\ controlUp /\ plan.prepared /\ serial # certificate.serial
    /\ (floor = plan.expectedFloor \/ Fault = "SkipFloorCAS")
    /\ (history = plan.cut \/ Fault = "StaleDataCut")
    /\ \A node \in Nodes : Ready(node)
    /\ floor' = 2
    /\ certificate' = [serial |-> serial, plan |-> plan, cutAtCommit |-> history,
                       floorAtCommit |-> floor, deviceAtCommit |-> device]
    /\ UNCHANGED <<history, accepted, local, dataUp, sessions, acknowledged,
                   device, reports, controlUp, plan, returned>>

ReadFloorReply(serial) ==
    /\ controlUp /\ serial = certificate.serial
    /\ returned' = returned \cup {certificate}
    /\ UNCHANGED <<history, accepted, local, dataUp, sessions, acknowledged,
                   device, reports, controlUp, plan, floor, certificate>>

CrashControl ==
    /\ controlUp
    /\ controlUp' = FALSE
    /\ plan' = NoPlan
    /\ UNCHANGED <<history, accepted, local, dataUp, sessions, acknowledged,
                   device, reports, floor, certificate, returned>>

ReopenControl ==
    /\ ~controlUp
    /\ controlUp' = TRUE
    /\ UNCHANGED <<history, accepted, local, dataUp, sessions, acknowledged,
                   device, reports, plan, floor, certificate, returned>>

Negotiate(format) ==
    /\ dataUp /\ local = Len(history) /\ format = floor
    /\ sessions' = sessions \cup {format}
    /\ UNCHANGED <<history, accepted, local, dataUp, acknowledged,
                   device, reports, controlUp, plan, floor, certificate, returned>>

(* Serial 1 is an old writer's request, serial 2 a new writer's request.
   Keeping a valid negotiated session cannot bypass the live floor check.
   The durable witness and the local slot can be separated by a lost reply. *)
Publish(format) ==
    /\ dataUp /\ local = Len(history) /\ format \in sessions
    /\ ~Has(accepted, format)
    /\ format = floor \/ Fault = "HandshakeOnly"
    /\ history' = Append(history, [serial |-> format, format |-> format, floorAtWrite |-> floor])
    /\ accepted' = history'
    /\ UNCHANGED <<local, dataUp, sessions, acknowledged,
                   device, reports, controlUp, plan, floor, certificate, returned>>

Install ==
    /\ dataUp /\ local < Len(history)
    /\ local' = Len(history)
    /\ UNCHANGED <<history, accepted, dataUp, sessions, acknowledged,
                   device, reports, controlUp, plan, floor, certificate, returned>>

ReadDataReply(serial) ==
    /\ dataUp /\ Has(history, serial) /\ Position(history, serial) <= local
    /\ acknowledged' = acknowledged \cup {SubSeq(history, 1, Position(history, serial))}
    /\ UNCHANGED <<history, accepted, local, dataUp, sessions,
                   device, reports, controlUp, plan, floor, certificate, returned>>

CrashData ==
    /\ dataUp
    /\ dataUp' = FALSE
    /\ sessions' = {}
    /\ UNCHANGED <<history, accepted, local, acknowledged,
                   device, reports, controlUp, plan, floor, certificate, returned>>

(* A compatible reopen verifies the same witness suffix. There is no healthy
   action replacing it with a pre-upgrade snapshot. *)
ReopenData ==
    /\ ~dataUp
    /\ dataUp' = TRUE
    /\ local' = Len(history)
    /\ UNCHANGED <<history, accepted, sessions, acknowledged,
                   device, reports, controlUp, plan, floor, certificate, returned>>

Rollback ==
    /\ Fault = "DestructiveRollback"
    /\ floor = 2 /\ Has(history, 2)
    /\ history' = certificate.plan.cut
    /\ local' = Len(history')
    /\ UNCHANGED <<accepted, dataUp, sessions, acknowledged,
                   device, reports, controlUp, plan, floor, certificate, returned>>

Next ==
    \/ \E node \in Nodes : Report(node)
    \/ Replace
    \/ Prepare
    \/ \E serial \in Serials : Advance(serial) \/ ReadFloorReply(serial) \/ ReadDataReply(serial)
    \/ CrashControl
    \/ ReopenControl
    \/ \E format \in Formats : Negotiate(format) \/ Publish(format)
    \/ Install
    \/ CrashData
    \/ ReopenData
    \/ Rollback

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ history \in Histories /\ accepted \in Histories
    /\ local \in 0..2 /\ dataUp \in BOOLEAN /\ sessions \subseteq Formats
    /\ acknowledged \subseteq Histories
    /\ device \in 1..2 /\ reports \in [Nodes -> Reports] /\ controlUp \in BOOLEAN
    /\ plan \in Plans /\ floor \in Formats /\ certificate \in Certificates /\ returned \subseteq Certificates

AllReportsAtCutover == certificate.serial # 0 => \A node \in Nodes :
    /\ certificate.plan.evidence[node].present
    /\ certificate.plan.evidence[node].cut = certificate.plan.cut
CurrentDevicesAtCutover == certificate.serial # 0 => \A node \in Nodes :
    certificate.plan.evidence[node].device = DeviceOf(certificate.deviceAtCommit, node)
CutoverMatchesWitness == certificate.serial # 0 => certificate.plan.cut = certificate.cutAtCommit
FloorCAS == certificate.serial # 0 => certificate.plan.expectedFloor = certificate.floorAtCommit
PublicationUsesCurrentFloor == \A i \in DOMAIN accepted : accepted[i].format = accepted[i].floorAtWrite
CertifiedSuffixPreserved == history = accepted
AcknowledgedSuffixPreserved == \A receipt \in acknowledged : Prefix(receipt, history)
ExactFloorReply == \A reply \in returned : reply = certificate

=================================================================================
