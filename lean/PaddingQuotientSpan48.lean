import PaddingQuotientWidth47
import PaddingSourceController
import Mathlib.Tactic.Ring

set_option autoImplicit false

namespace Cryptopals.PaddingQuotientSpan48
open PaddingIntervals PaddingRefinementWork47 PaddingSourceController
open PaddingOracleSourceTrace PaddingSourceSingle

/-- The quotient scan depends on the input interval's width, not merely on
    the multiplier or the interval's entire integer capacity. This bound
    counts positions visited before empty proposals are removed. -/
theorem quotient_count_le_span_ratio (interval : Interval)
    (multiplier modulus b : Int)
    (valid : interval.1 ≤ interval.2)
    (positiveMultiplier : 0 ≤ multiplier)
    (positiveModulus : 0 < modulus)
    (positiveB : 0 < b) :
    quotientCount interval multiplier modulus b ≤
      (((interval.2 - interval.1) * multiplier + b - 1) / modulus).toNat + 1 := by
  let low := ceilDiv (interval.1 * multiplier - (3 * b - 1)) modulus
  let first := max 0 low
  let high := (interval.2 * multiplier - 2 * b) / modulus
  let span := (interval.2 - interval.1) * multiplier + b - 1
  have nonnegativeSpan : 0 ≤ span := by
    dsimp [span]
    have widthNonnegative : 0 ≤ interval.2 - interval.1 := by omega
    have productNonnegative := Int.mul_nonneg widthNonnegative positiveMultiplier
    omega
  have lowProduct :
      interval.1 * multiplier - (3 * b - 1) ≤ low * modulus := by
    exact (ceiling_division _ _ _ positiveModulus).mp (by omega)
  have lowLeFirst : low ≤ first := by
    dsimp [first]
    simp only [Int.max_def]
    split <;> omega
  have firstProduct :
      interval.1 * multiplier - (3 * b - 1) ≤ first * modulus := by
    have scaled := Int.mul_le_mul_of_nonneg_right lowLeFirst
      (by omega : 0 ≤ modulus)
    omega
  have highProduct :
      high * modulus ≤ interval.2 * multiplier - 2 * b := by
    exact (Int.le_ediv_iff_mul_le positiveModulus).mp (by omega)
  have spanIdentity :
      interval.2 * multiplier - interval.1 * multiplier + b - 1 = span := by
    dsimp [span]
    ring
  by_cases empty : high < first
  · change (high - first + 1).toNat ≤ (span / modulus).toNat + 1
    omega
  · have gapProduct : (high - first) * modulus ≤ span := by
      rw [Int.sub_mul]
      omega
    have gapLe : high - first ≤ span / modulus :=
      (Int.le_ediv_iff_mul_le positiveModulus).2 gapProduct
    change (high - first + 1).toNat ≤ (span / modulus).toNat + 1
    omega

/-- Sum the width-sensitive quotient caps over the current interval list. -/
def spanBudget : List Interval → Int → Int → Int → Nat
  | [], _, _, _ => 0
  | interval :: rest, multiplier, modulus, b =>
      (((interval.2 - interval.1) * multiplier + b - 1) / modulus).toNat + 1 +
        spanBudget rest multiplier modulus b

theorem proposal_count_le_span_budget (intervals : List Interval)
    (multiplier modulus b : Int)
    (valid : ∀ interval ∈ intervals, interval.1 ≤ interval.2)
    (positiveMultiplier : 0 ≤ multiplier)
    (positiveModulus : 0 < modulus)
    (positiveB : 0 < b) :
    proposalCount intervals multiplier modulus b ≤
      spanBudget intervals multiplier modulus b := by
  induction intervals with
  | nil => simp [proposalCount, spanBudget]
  | cons interval rest induction =>
      have headValid : interval.1 ≤ interval.2 :=
        valid interval (by simp)
      have tailValid : ∀ item ∈ rest, item.1 ≤ item.2 := by
        intro item member
        exact valid item (by simp [member])
      have headBound := quotient_count_le_span_ratio interval multiplier
        modulus b headValid positiveMultiplier positiveModulus positiveB
      have tailBound := induction tailValid
      simpa only [proposalCount, spanBudget] using Nat.add_le_add headBound tailBound

/-- The measured explicit refinement's output and sorting work inherit the
    input-width bound, independently of which proposals are empty. -/
theorem refine_work_le_span_budget (intervals : List Interval)
    (multiplier modulus b : Int)
    (valid : ∀ interval ∈ intervals, interval.1 ≤ interval.2)
    (positiveMultiplier : 0 ≤ multiplier)
    (positiveModulus : 0 < modulus)
    (positiveB : 0 < b) :
    (PaddingOracleHostMerge.refine intervals multiplier modulus b).length ≤
        spanBudget intervals multiplier modulus b ∧
      (sortMeasured (PaddingOracleHostRefine.rawRefine intervals multiplier
        modulus b)).2 ≤
          spanBudget intervals multiplier modulus b *
            spanBudget intervals multiplier modulus b := by
  have count := proposal_count_le_span_budget intervals multiplier modulus b
    valid positiveMultiplier positiveModulus positiveB
  have size := refine_length_le intervals multiplier modulus b
  have sort := refine_sort_comparisons_le intervals multiplier modulus b
  have square := Nat.mul_le_mul count count
  exact ⟨Nat.le_trans size count, Nat.le_trans sort square⟩

/-- The controller's actual selected step uses this exact explicit
    refinement, so its next interval list inherits the width-sensitive cap. -/
theorem selected_step_after_le_span_budget
    (modulus b : Int) (state : State) (selection : Search) (hit : Int)
    (valid : ∀ interval ∈ state.intervals, interval.1 ≤ interval.2)
    (nonnegativeHit : 0 ≤ hit) (positiveModulus : 0 < modulus)
    (positiveB : 0 < b) :
    (selectedStep modulus b state selection hit).after.length ≤
      spanBudget state.intervals hit modulus b := by
  exact (refine_work_le_span_budget state.intervals hit modulus b valid
    nonnegativeHit positiveModulus positiveB).1

end Cryptopals.PaddingQuotientSpan48
