import Timing32BinomialLaw
import Mathlib.MeasureTheory.Measure.Real
import Mathlib.Tactic.NormNum

/-! Union accounting for all 20 x 256 candidate medians and bounded-sampler
exhaustion. The operational proof must establish the event inclusion and the
per-score laws; they are visible premises here. -/
namespace Cryptopals.NoisyTimingBudget

open Finset MeasureTheory

theorem score_and_sampler_failure_lt_2pow_128
    {Ω : Type*} [MeasurableSpace Ω] (P : Measure Ω)
    [IsProbabilityMeasure P]
    (lower upper : Fin 5120 → Set Ω) (sampler failure : Set Ω)
    (hLower : ∀ index, P.real (lower index) ≤ (1 / 2 : ℝ) ^ 143)
    (hUpper : ∀ index, P.real (upper index) ≤ (1 / 2 : ℝ) ^ 143)
    (hSampler : P.real sampler ≤ 26219502 * (1 / 2 : ℝ) ^ 179)
    (hFailure : failure ⊆ (⋃ index, lower index ∪ upper index) ∪ sampler) :
    P.real failure < (1 / 2 : ℝ) ^ 128 := by
  have hscore : P.real (⋃ index, lower index ∪ upper index) ≤
      (5120 : ℝ) * (2 * (1 / 2 : ℝ) ^ 143) := by
    calc
      P.real (⋃ index, lower index ∪ upper index) ≤
          ∑ index : Fin 5120, P.real (lower index ∪ upper index) :=
        measureReal_iUnion_fintype_le _
      _ ≤ ∑ _index : Fin 5120, (2 * (1 / 2 : ℝ) ^ 143) := by
        apply sum_le_sum
        intro index _
        have union := measureReal_union_le (μ := P) (lower index) (upper index)
        have hl := hLower index
        have hu := hUpper index
        nlinarith
      _ = (5120 : ℝ) * (2 * (1 / 2 : ℝ) ^ 143) := by simp
  have htotal : P.real failure ≤
      (5120 : ℝ) * (2 * (1 / 2 : ℝ) ^ 143) +
        26219502 * (1 / 2 : ℝ) ^ 179 := by
    calc
      P.real failure ≤
          P.real ((⋃ index, lower index ∪ upper index) ∪ sampler) :=
        measureReal_mono hFailure
      _ ≤ P.real (⋃ index, lower index ∪ upper index) +
          P.real sampler := measureReal_union_le _ _
      _ ≤ (5120 : ℝ) * (2 * (1 / 2 : ℝ) ^ 143) +
          26219502 * (1 / 2 : ℝ) ^ 179 := add_le_add hscore hSampler
  have numeric : (5120 : ℝ) * (2 * (1 / 2 : ℝ) ^ 143) +
      26219502 * (1 / 2 : ℝ) ^ 179 < (1 / 2 : ℝ) ^ 128 := by norm_num
  exact lt_of_le_of_lt htotal numeric

end Cryptopals.NoisyTimingBudget
