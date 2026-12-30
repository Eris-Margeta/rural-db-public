import Init
namespace RuralStreams

-- Storage owed at admission includes the full remaining lifecycle.
theorem admit (used owed cap need : Nat)
    (fits : used + owed + (need + 1) ≤ cap) :
    used + 1 + (owed + need) ≤ cap := by omega

theorem emit (used owed cap : Nat)
    (fits : used + owed ≤ cap) (debt : 1 ≤ owed) :
    used + 1 + (owed - 1) ≤ cap := by omega

theorem durableAck (acked durable written owed cap newAck : Nat)
    (order : acked ≤ newAck ∧ newAck ≤ durable ∧ durable ≤ written)
    (fits : written - acked + owed ≤ cap) :
    written - newAck + owed ≤ cap := by omega

theorem earliestStop (n slots : Nat)
    (fits : 3 * n ≤ slots) (full : slots < 3 * (n + 1)) :
    slots / 3 = n := by omega

theorem latestStart (t duration guard lease : Nat)
    (enough : duration + guard ≤ lease) :
    t + duration + guard ≤ lease ↔ t ≤ lease - duration - guard := by omega

theorem splitRange (lo cut hi : Nat) (ordered : lo ≤ cut ∧ cut ≤ hi) :
    (cut - lo) + (hi - cut) = hi - lo := by omega

theorem partCount (n : Nat) :
    n ≤ ((n + 4095) / 4096) * 4096 ∧ ((n + 4095) / 4096) * 4096 < n + 4096 := by omega

end RuralStreams
