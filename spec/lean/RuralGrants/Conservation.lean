import Init
namespace RuralGrants

-- Each equation is local to one unit and one parent. A delegated subtree
-- contributes its original allocation until its final close.
theorem reserve (cap free held delegated spent cost : Nat)
    (prior : cap = free + held + delegated + spent) (fits : cost ≤ free) :
    cap = (free - cost) + (held + cost) + delegated + spent := by omega

theorem subdivide (cap free held delegated spent amount : Nat)
    (prior : cap = free + held + delegated + spent) (fits : amount ≤ free) :
    cap = (free - amount) + held + (delegated + amount) + spent := by omega

theorem settleOnce (cap free held delegated spent reserved actual : Nat)
    (prior : cap = free + held + delegated + spent)
    (existsHold : reserved ≤ held) (authorized : actual ≤ reserved) :
    cap = (free + (reserved - actual)) + (held - reserved) + delegated + (spent + actual) := by omega

theorem closeChild (cap free held delegated spent child unused cost : Nat)
    (prior : cap = free + held + delegated + spent)
    (allocated : child ≤ delegated) (closed : child = unused + cost) :
    cap = (free + unused) + held + (delegated - child) + (spent + cost) := by omega

theorem concurrentSuccessor (base left right : Nat)
    (first : left = base + 1) (second : right = left + 1) :
    left ≠ base ∧ right ≠ base + 1 := by omega

-- One record may settle and return together. Reserving two independent
-- future records also covers callers that first settle and later close.
theorem finishRoom (used envelopes unsettled partials limit : Nat)
    (safe : used + envelopes + 2 * unsettled + partials ≤ limit)
    (one : 1 ≤ unsettled) :
    used + 1 + envelopes + 2 * (unsettled - 1) + (partials + 1) ≤ limit := by omega

theorem closeRoom (used owed limit : Nat)
    (safe : used + owed ≤ limit) (one : 1 ≤ owed) :
    used + 1 + (owed - 1) ≤ limit := by omega

end RuralGrants
