import PaddingAcceptedMilestone

set_option autoImplicit false

namespace Cryptopals.PaddingMilestoneSeekBudget47

open PaddingIntervals PaddingOracleSourceTrace PaddingSourceSeek
open PaddingBandProgress PaddingAcceptedMilestone

/-- For one valid interval containing the designated value, the executable
    quotient-window scan returns a nonempty window within `3b` visits. The
    bound is deterministic and counts the actual `seek` windows. -/
theorem seek_within_three_b (interval : Interval)
    (message first modulus b : Int)
    (canonical : 0 ≤ message ∧ message < modulus)
    (inside : Contains interval message)
    (domain : 2 * b ≤ interval.1 ∧ interval.1 ≤ interval.2 ∧
      interval.2 < 3 * b)
    (positiveB : 0 < b) (positiveModulus : 0 < modulus)
    (firstNonnegative : 0 ≤ first) :
    ∃ next,
      (seek interval modulus b first (3 * b).toNat).answer = some next ∧
      first ≤ next ∧ next < first + 3 * b ∧
      (seek interval modulus b first (3 * b).toNat).windows ≤
        (3 * b).toNat := by
  let target := milestoneQuotient message first
  have targetBounds : first ≤ target ∧ target < first + 3 * b :=
    accepted_milestone_quotient_bounds interval message first b
      inside domain positiveB
  have targetWindow := accepted_milestone_in_window
    interval message first modulus b canonical inside domain
      positiveB positiveModulus firstNonnegative
  have nonempty : (window interval modulus b target).first ≤
      (window interval modulus b target).last := by
    dsimp only [target]
    omega
  have fuelCast : (((3 * b).toNat : Nat) : Int) = 3 * b := by
    omega
  have range : first ≤ target ∧
      target < first + (((3 * b).toNat : Nat) : Int) := by
    rw [fuelCast]
    exact targetBounds
  obtain ⟨next, found, lower, upper⟩ :=
    seek_before_target interval modulus b first target
      (3 * b).toNat range nonempty
  have nextUpper : next < first + 3 * b := by omega
  exact ⟨next, found, lower, nextUpper,
    windows_le interval modulus b first (3 * b).toNat⟩

end Cryptopals.PaddingMilestoneSeekBudget47
