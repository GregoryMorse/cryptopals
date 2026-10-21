import Timing32FiniteTail
import Mathlib.Analysis.Complex.ExponentialBounds
import Mathlib.Tactic.GCongr
import Mathlib.Tactic.Linarith
import Mathlib.Tactic.NormNum

/-! Arithmetic for a possible 1,025-pair Challenge 32 noise model.
The fixture adds 3 microseconds of drift between each pair of observations;
the two tails therefore use different integer jitter thresholds. Independence,
the outlier law, the median tail theorem, and source configuration remain
separate obligations. -/
namespace Cryptopals.NoisyTimingBudget

private theorem exp_neg_one_le_three_eighths :
    Real.exp (-1) ≤ (3 / 8 : ℝ) := by
  have lower : (8 / 3 : ℝ) < Real.exp 1 :=
    lt_trans (by norm_num) Real.exp_one_gt_d9
  have positive := Real.exp_pos 1
  rw [Real.exp_neg]
  rw [inv_eq_one_div]
  apply (div_le_iff₀ positive).mpr
  norm_num
  nlinarith

noncomputable def oneSidedTail : ℝ :=
  (neutralOutlierPairs.card / outlierPairSpace.card : ℝ) *
    (negativeJitterPairs 8001 2497 / 64016001) +
    (negativeOutlierPairs.card / outlierPairSpace.card : ℝ)

noncomputable def upperTail : ℝ :=
  (neutralOutlierPairs.card / outlierPairSpace.card : ℝ) *
    (negativeJitterPairs 8001 2503 / 64016001) +
    (positiveOutlierPairs.card / outlierPairSpace.card : ℝ)

theorem one_sided_tail_exact :
    oneSidedTail = (2025320006 / 7703258787 : ℝ) := by
  norm_num [oneSidedTail, negative_jitter_2497_pairs,
    neutral_outlier_pairs_card, negative_outlier_pairs_card,
    outlier_pair_space_card]

theorem upper_tail_exact :
    upperTail = (673914677 / 2567752929 : ℝ) := by
  norm_num [upperTail, negative_jitter_2503_pairs,
    neutral_outlier_pairs_card, positive_outlier_pairs_card,
    outlier_pair_space_card]

theorem one_sided_tail_eq_finite_probability :
    oneSidedTail = (lowerTailEvent.card : ℝ) / timingPairSpace.card := by
  rw [one_sided_tail_exact, lower_tail_event_card, timing_pair_space_card]
  norm_num

theorem upper_tail_eq_finite_probability :
    upperTail = (upperTailEvent.card : ℝ) / timingPairSpace.card := by
  rw [upper_tail_exact, upper_tail_event_card, timing_pair_space_card]
  norm_num

theorem upper_tail_le_one_sided : upperTail ≤ oneSidedTail := by
  rw [upper_tail_exact, one_sided_tail_exact]
  norm_num

theorem one_sided_tail_lt_27_percent : oneSidedTail < (27 / 100 : ℝ) := by
  rw [one_sided_tail_exact]
  norm_num

theorem median_exponent_at_least_105 :
    (105 : ℝ) ≤ 2 * 1025 * (1 / 2 - 27 / 100 : ℝ) ^ 2 := by
  norm_num

theorem candidate_union_envelope_129 :
    (10240 : ℝ) * Real.exp
      (-(2 * 1025 * (1 / 2 - 27 / 100 : ℝ) ^ 2)) ≤
      (1 / 2 : ℝ) ^ 129 := by
  have power : Real.exp (-(105 : ℝ)) = Real.exp (-1) ^ (105 : Nat) := by
    simpa using Real.exp_nat_mul (-1) 105
  have expBound : Real.exp
      (-(2 * 1025 * (1 / 2 - 27 / 100 : ℝ) ^ 2)) ≤
      Real.exp (-(105 : ℝ)) := by
    apply Real.exp_le_exp.mpr
    have h := median_exponent_at_least_105
    linarith
  calc
    (10240 : ℝ) * Real.exp
        (-(2 * 1025 * (1 / 2 - 27 / 100 : ℝ) ^ 2)) ≤
        10240 * Real.exp (-(105 : ℝ)) := by gcongr
    _ = 10240 * Real.exp (-1) ^ (105 : Nat) := by rw [power]
    _ ≤ 10240 * (3 / 8 : ℝ) ^ (105 : Nat) := by
      gcongr
      exact exp_neg_one_le_three_eighths
    _ ≤ (1 / 2 : ℝ) ^ 129 := by norm_num

theorem candidate_union_envelope_128 :
    (10240 : ℝ) * Real.exp
      (-(2 * 1025 * (1 / 2 - 27 / 100 : ℝ) ^ 2)) ≤
      (1 / 2 : ℝ) ^ 128 := by
  calc
    _ ≤ (1 / 2 : ℝ) ^ 129 := candidate_union_envelope_129
    _ ≤ (1 / 2 : ℝ) ^ 128 := by norm_num

/-- Two bounded uniform draws per timing query (jitter and outlier), plus
255 Fisher-Yates draws for each of 20 positions and 1,025 rounds. -/
theorem statistical_sampler_call_cap :
    2 * 10496001 + 20 * 1025 * 255 = 26219502 := by decide

/-- The certified route consumes one 192-bit word per bounded choice.
Even accounting for every possible call, its rejection allocation fits
inside half the `2^-128` budget. -/
theorem wide_sampler_envelope_129 :
    (26219502 : ℝ) * (1 / 2 : ℝ) ^ 179 < (1 / 2 : ℝ) ^ 129 := by
  norm_num

/-- Every bound used by the modeled noise and shuffle samplers is at most
8,001. A uniform 32-bit draw rejects strictly less than half its values. -/
theorem statistical_sampler_rejection_half (bound : Nat)
    (positive : 0 < bound) (small : bound ≤ 8001) :
    2 * (2 ^ 32 % bound) ≤ 2 ^ 32 := by
  have rem := Nat.mod_lt (2 ^ 32) positive
  have room : 2 * 8001 ≤ 2 ^ 32 := by decide
  omega

/-- If each of these bounded-rejection calls exhausts with probability at
most `2^-256`, their union fits the other half of the `2^-128` budget. -/
theorem statistical_sampler_envelope_129 :
    (26219502 : ℝ) * (1 / 2 : ℝ) ^ 256 ≤ (1 / 2 : ℝ) ^ 129 := by
  norm_num

theorem statistical_combined_envelope_128 :
    (10240 : ℝ) * Real.exp
      (-(2 * 1025 * (1 / 2 - 27 / 100 : ℝ) ^ 2)) +
      26219502 * (1 / 2 : ℝ) ^ 179 ≤ (1 / 2 : ℝ) ^ 128 := by
  have hscore := candidate_union_envelope_129
  have hsampler := le_of_lt wide_sampler_envelope_129
  nlinarith [hscore, hsampler]

end Cryptopals.NoisyTimingBudget
