import PaddingSourceSeek

set_option autoImplicit false
set_option Elab.async false

/-! Explicit bounded window witness for a valid interval. -/
namespace Cryptopals.PaddingMilestoneWindow47

open PaddingIntervals PaddingOracleHostRefine PaddingSourceSeek PaddingBandProgress

theorem milestone_window_contains (lower upper first modulus b : Int)
    (positiveB : 0 < b) (firstNonnegative : 0 ≤ first)
    (positiveModulus : 0 < modulus)
    (inside : 2 * b ≤ lower ∧ lower ≤ upper ∧ upper < 3 * b) :
    let quotient := milestoneQuotient lower first
    let multiplier := milestoneMultiplier lower first modulus
    let chosen := window (lower, upper) modulus b quotient
    chosen.first ≤ multiplier ∧ multiplier ≤ chosen.last := by
  have member := milestone_in_band lower upper first modulus b
    positiveB firstNonnegative positiveModulus inside
  exact (intRange_mem _ _ _).mp member

theorem milestone_window_nonempty (lower upper first modulus b : Int)
    (positiveB : 0 < b) (firstNonnegative : 0 ≤ first)
    (positiveModulus : 0 < modulus)
    (inside : 2 * b ≤ lower ∧ lower ≤ upper ∧ upper < 3 * b) :
    let quotient := milestoneQuotient lower first
    let chosen := window (lower, upper) modulus b quotient
    first ≤ quotient ∧ quotient ≤ first + lower ∧
      chosen.first ≤ chosen.last := by
  have range := quotient_milestone_bounds lower first (by omega : 0 < lower)
  have witness := milestone_window_contains lower upper first modulus b
    positiveB firstNonnegative positiveModulus inside
  exact ⟨range.1, range.2, by omega⟩

end Cryptopals.PaddingMilestoneWindow47
