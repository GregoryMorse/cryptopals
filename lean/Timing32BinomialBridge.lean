import Timing32BinomialTail
import Timing32FiniteTail

/-! Connect the finite one-pair noise counts to the binomial tail parameters.
The separate IID count-law theorem is still required to identify this finite
binomial expression with the probability of a median failure. -/
namespace Cryptopals.NoisyTimingBudget

theorem exact_lower_tail_is_finite_probability :
    exactLowerOnePairTail =
      (lowerTailEvent.card : ℚ) / timingPairSpace.card := by
  rw [lower_tail_probability_exact]
  rfl

theorem exact_upper_tail_is_finite_probability :
    exactUpperOnePairTail =
      (upperTailEvent.card : ℚ) / timingPairSpace.card := by
  rw [upper_tail_probability_exact]
  rfl

end Cryptopals.NoisyTimingBudget
