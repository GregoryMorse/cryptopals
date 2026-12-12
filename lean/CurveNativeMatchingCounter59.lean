import Lean.Elab.Tactic.Omega

set_option autoImplicit false

/-! Native SEA matching-work counter capacity. The host's diagnostic counter
    charges the bounded two-list search and one candidate-count charge per
    later filtering point. This is narrower than the full algorithmic work
    charged by `SEAOriginalComplexity`. -/
namespace Cryptopals.CurveNativeMatchingCounter59

def matchingWork (twoListSpent : Nat) (filterCounts : List Nat) : Nat :=
  twoListSpent + filterCounts.sum

theorem filter_sum_le_length_mul (counts : List Nat) (cap : Nat)
    (bounded : ∀ count ∈ counts, count ≤ cap) :
    counts.sum ≤ counts.length * cap := by
  induction counts with
  | nil => simp
  | cons head tail ih =>
      have headBound : head ≤ cap := bounded head (by simp)
      have tailBound : ∀ count ∈ tail, count ≤ cap := by
        intro count member
        exact bounded count (by simp [member])
      have sumBound := ih tailBound
      simp only [List.sum_cons, List.length_cons, Nat.succ_mul]
      omega

theorem point_attempts_fit_int32 (bits attempts : Nat)
    (bitsBound : bits ≤ 33550335) (attemptBound : attempts ≤ bits) :
    attempts ≤ 2147483647 := by omega

/-- Under the source's supported C# bit-width limit, a bounded two-list
    search plus at most one int-sized candidate count per attempted point
    cannot overflow the signed 64-bit diagnostic counter. -/
theorem matching_work_fits_int64 (bits budget spent : Nat)
    (filterCounts : List Nat)
    (bitsBound : bits ≤ 33550335)
    (budgetBound : budget ≤ 2147483647)
    (spentBound : spent ≤ budget)
    (filterBound : filterCounts.length ≤ bits)
    (countBound : ∀ count ∈ filterCounts, count ≤ 2147483647) :
    matchingWork spent filterCounts ≤ 9223372036854775807 := by
  have sumBound := filter_sum_le_length_mul filterCounts 2147483647 countBound
  have countSlots := Nat.mul_le_mul_right 2147483647 filterBound
  have bitSlots := Nat.mul_le_mul_right 2147483647 bitsBound
  have numeric :
      2147483647 + 33550335 * 2147483647 ≤ 9223372036854775807 := by
    decide
  unfold matchingWork
  omega

end Cryptopals.CurveNativeMatchingCounter59
