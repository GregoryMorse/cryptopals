import Timing32BinomialBridge
import Mathlib.Probability.Distributions.Binomial

/-! The independent 1,025-sample timing model and its majority event. -/
namespace Cryptopals.NoisyTimingBudget

open Finset MeasureTheory ProbabilityTheory
open scoped ProbabilityTheory unitInterval

/-- A majority of the 1,025 observations landed in a bad one-pair tail. -/
def majorityCountSet : Finset ℕ :=
  (range 513).image (fun j => j + 513)

theorem mem_majority_count_set (k : ℕ) :
    k ∈ majorityCountSet ↔ 513 ≤ k ∧ k ≤ 1025 := by
  simp only [majorityCountSet, mem_image, mem_range]
  constructor
  · rintro ⟨j, hj, rfl⟩
    omega
  · rintro ⟨lower, upper⟩
    refine ⟨k - 513, by omega, by omega⟩

theorem binomial_model_majority_law (p : unitInterval) :
    (Bin(1025, p)).real (majorityCountSet : Set ℕ) =
      (range 513).sum (fun j =>
        (Nat.choose 1025 (j + 513) : ℝ) * (p : ℝ) ^ (j + 513) *
          (1 - (p : ℝ)) ^ (512 - j)) := by
  rw [← MeasureTheory.sum_measureReal_singleton
    (μ := Bin(1025, p)) majorityCountSet]
  unfold majorityCountSet
  rw [Finset.sum_image]
  · apply Finset.sum_congr rfl
    intro j hj
    have bound : j < 513 := mem_range.mp hj
    rw [binomial_real_singleton]
    rw [show 1025 - (j + 513) = 512 - j by omega]
  · intro a _ b _ same
    exact Nat.add_right_cancel same

def lowerModelP : unitInterval :=
  ⟨(exactLowerOnePairTail : ℝ), by norm_num [exactLowerOnePairTail]⟩

def upperModelP : unitInterval :=
  ⟨(exactUpperOnePairTail : ℝ), by norm_num [exactUpperOnePairTail]⟩

theorem lower_model_majority_law :
    (Bin(1025, lowerModelP)).real (majorityCountSet : Set ℕ) =
      (binomialMajorityTailAt exactLowerOnePairTail : ℝ) := by
  rw [binomial_model_majority_law]
  unfold binomialMajorityTailAt
  simp only [lowerModelP, Subtype.coe_mk]
  simp only [Rat.cast_sum, Rat.cast_mul, Rat.cast_pow, Rat.cast_sub,
    Rat.cast_one, Rat.cast_natCast]

theorem upper_model_majority_law :
    (Bin(1025, upperModelP)).real (majorityCountSet : Set ℕ) =
      (binomialMajorityTailAt exactUpperOnePairTail : ℝ) := by
  rw [binomial_model_majority_law]
  unfold binomialMajorityTailAt
  simp only [upperModelP, Subtype.coe_mk]
  simp only [Rat.cast_sum, Rat.cast_mul, Rat.cast_pow, Rat.cast_sub,
    Rat.cast_one, Rat.cast_natCast]

theorem lower_model_majority_lt_2pow_143 :
    (Bin(1025, lowerModelP)).real (majorityCountSet : Set ℕ) <
      (1 / 2 : ℝ) ^ 143 := by
  rw [lower_model_majority_law]
  simpa only [Rat.cast_pow, Rat.cast_div, Rat.cast_one, Rat.cast_ofNat] using
    (Rat.cast_lt.mpr exact_lower_binomial_tail_lt_2pow_143 :
      (binomialMajorityTailAt exactLowerOnePairTail : ℝ) <
        (↑((1 / 2 : ℚ) ^ 143) : ℝ))

theorem upper_model_majority_lt_2pow_143 :
    (Bin(1025, upperModelP)).real (majorityCountSet : Set ℕ) <
      (1 / 2 : ℝ) ^ 143 := by
  rw [upper_model_majority_law]
  simpa only [Rat.cast_pow, Rat.cast_div, Rat.cast_one, Rat.cast_ofNat] using
    (Rat.cast_lt.mpr exact_upper_binomial_tail_lt_2pow_143 :
      (binomialMajorityTailAt exactUpperOnePairTail : ℝ) <
        (↑((1 / 2 : ℚ) ^ 143) : ℝ))

theorem count_law_of_bad_set_law
    {Ω : Type*} [MeasurableSpace Ω] (P : Measure Ω)
    (bad : Ω → Set ℕ) (p : unitInterval)
    (law : HasLaw bad (setBernoulli (Set.Iio 1025) p) P) :
    HasLaw (fun ω => (bad ω).ncard) Bin(1025, p) P := by
  have hcount : HasLaw (fun s : Set ℕ => s.ncard)
      Bin(1025, p) (setBernoulli (Set.Iio 1025) p) := by
    apply hasLaw_map
    fun_prop
  exact hcount.fun_comp law

/-- The operational bridge can provide `HasLaw` for the adaptive count;
the concentration result then transfers without any further independence
assumption hidden in this theorem. -/
theorem lower_count_tail_of_binomial_law
    {Ω : Type*} [MeasurableSpace Ω] (P : Measure Ω) (count : Ω → ℕ)
    (law : HasLaw count Bin(1025, lowerModelP) P) :
    P.real {ω | count ω ∈ majorityCountSet} < (1 / 2 : ℝ) ^ 143 := by
  rw [law.measureReal_eq (by measurability)]
  exact lower_model_majority_lt_2pow_143

theorem upper_count_tail_of_binomial_law
    {Ω : Type*} [MeasurableSpace Ω] (P : Measure Ω) (count : Ω → ℕ)
    (law : HasLaw count Bin(1025, upperModelP) P) :
    P.real {ω | count ω ∈ majorityCountSet} < (1 / 2 : ℝ) ^ 143 := by
  rw [law.measureReal_eq (by measurability)]
  exact upper_model_majority_lt_2pow_143

theorem lower_tail_of_bernoulli_product_law
    {Ω : Type*} [MeasurableSpace Ω] (P : Measure Ω)
    (bad : Ω → Set ℕ)
    (law : HasLaw bad (setBernoulli (Set.Iio 1025) lowerModelP) P) :
    P.real {ω | (bad ω).ncard ∈ majorityCountSet} <
      (1 / 2 : ℝ) ^ 143 :=
  lower_count_tail_of_binomial_law P (fun ω => (bad ω).ncard)
    (count_law_of_bad_set_law P bad lowerModelP law)

theorem upper_tail_of_bernoulli_product_law
    {Ω : Type*} [MeasurableSpace Ω] (P : Measure Ω)
    (bad : Ω → Set ℕ)
    (law : HasLaw bad (setBernoulli (Set.Iio 1025) upperModelP) P) :
    P.real {ω | (bad ω).ncard ∈ majorityCountSet} <
      (1 / 2 : ℝ) ^ 143 :=
  upper_count_tail_of_binomial_law P (fun ω => (bad ω).ncard)
    (count_law_of_bad_set_law P bad upperModelP law)

end Cryptopals.NoisyTimingBudget
