import RC4ReferenceFreshGuard
import Mathlib.Analysis.Complex.ExponentialBounds

/-! Numerical target for a variance-aware Bernoulli calibration bound.
    The probability theorem connecting an RC4 binomial count to this
    exponential tail remains to be proved separately. -/
namespace Cryptopals.RC4BernoulliTailBudget

open Cryptopals.RC4ReferenceCounts

/-- The published table plus its assumed accuracy radius gives this
    conservative upper bound for every exact z16/z32 bin probability. -/
noncomputable def populationCap : ℝ :=
  (143000000000 : ℝ) / sampleCount

/-- A compact quadratic exponential bound for the tiny Chernoff tilts
    used in the reference-calibration experiment. -/
theorem exp_le_quadratic (t : ℝ) (small : |t| ≤ 1) :
    Real.exp t ≤ 1 + t + t ^ 2 := by
  have remainder := Real.norm_exp_sub_one_sub_id_le
    (by simpa [Real.norm_eq_abs] using small)
  have upper := le_abs_self (Real.exp t - 1 - t)
  simp only [Real.norm_eq_abs, sq_abs] at remainder
  linarith

/-- The centered MGF of one Bernoulli indicator is controlled by its
    actual success probability rather than Hoeffding's universal `1/4`
    variance proxy. This applies to positive and negative tilts. -/
theorem bernoulli_centered_mgf_quadratic
    (p t : ℝ) (p_nonnegative : 0 ≤ p) (small : |t| ≤ 1) :
    (1 - p) * Real.exp (-t * p) +
      p * Real.exp (t * (1 - p)) ≤ Real.exp (p * t ^ 2) := by
  have hexp := exp_le_quadratic t small
  have inner : 1 - p + p * Real.exp t ≤
      1 + p * t + p * t ^ 2 := by
    nlinarith [mul_nonneg p_nonnegative (sub_nonneg.mpr hexp)]
  have outer : 1 + p * t + p * t ^ 2 ≤
      Real.exp (p * t + p * t ^ 2) := by
    linarith [Real.add_one_le_exp (p * t + p * t ^ 2)]
  have identity : (1 - p) * Real.exp (-t * p) +
      p * Real.exp (t * (1 - p)) =
        Real.exp (-t * p) * (1 - p + p * Real.exp t) := by
    rw [show t * (1 - p) = -t * p + t by ring, Real.exp_add]
    ring
  rw [identity]
  calc
    Real.exp (-t * p) * (1 - p + p * Real.exp t) ≤
        Real.exp (-t * p) * Real.exp (p * t + p * t ^ 2) := by
          exact mul_le_mul_of_nonneg_left (inner.trans outer)
            (Real.exp_pos _).le
    _ = Real.exp (p * t ^ 2) := by
      rw [← Real.exp_add]
      congr 1
      ring

theorem exp_neg_one_le_three_eighths :
    Real.exp (-1) ≤ (3 / 8 : ℝ) := by
  have lower : (8 / 3 : ℝ) < Real.exp 1 :=
    lt_trans (by norm_num) Real.exp_one_gt_d9
  have positive := Real.exp_pos 1
  rw [Real.exp_neg]
  rw [inv_eq_one_div]
  apply (div_le_iff₀ positive).mpr
  norm_num
  nlinarith

/-- The conservative Chernoff exponent for an 8,000,000-count deviation
    exceeds 111 at the population cap. -/
theorem eight_million_exponent :
    (111 : ℝ) ≤
      (8000000 : ℝ) ^ 2 /
        (4 * sampleCount * populationCap) := by
  norm_num [populationCap, sampleCount]

/-- Even after a two-sided union over 512 bins, the target exponential
    tail is below the `2^-130` calibration allowance. -/
theorem eight_million_tail_budget_130 :
    1024 * Real.exp
      (-((8000000 : ℝ) ^ 2 /
        (4 * sampleCount * populationCap))) ≤
      (1 / 2 : ℝ) ^ 130 := by
  have exponent := eight_million_exponent
  have exp_bound :
      Real.exp (-((8000000 : ℝ) ^ 2 /
        (4 * sampleCount * populationCap))) ≤
        Real.exp (-(111 : ℝ)) :=
    Real.exp_le_exp.mpr (by linarith)
  have power : Real.exp (-(111 : ℝ)) = Real.exp (-1) ^ (111 : Nat) := by
    simpa using Real.exp_nat_mul (-1) 111
  calc
    1024 * Real.exp (-((8000000 : ℝ) ^ 2 /
        (4 * sampleCount * populationCap))) ≤
        1024 * Real.exp (-(111 : ℝ)) := by gcongr
    _ = 1024 * Real.exp (-1) ^ (111 : Nat) := by rw [power]
    _ ≤ 1024 * (3 / 8 : ℝ) ^ (111 : Nat) := by
      gcongr
      exact exp_neg_one_le_three_eighths
    _ ≤ (1 / 2 : ℝ) ^ 130 := by norm_num

/-- The 8,000,000-count candidate still leaves a positive common loss
    for the 30-position reference estimator. -/
noncomputable def eightMillionLoss : ℝ :=
  ((2592348203 : ℝ) / sampleCount) ^ 2 /
      (4 * ((142391746746 : ℝ) / sampleCount)) -
    ((8000000 : ℝ) / sampleCount) *
      ((82427965852 : ℝ) / sampleCount) /
        (2 * ((137209261181 : ℝ) / sampleCount))

theorem eight_million_attack_budget_129 :
    7650 * Real.exp
      (2 * (1016985400 : ℝ) *
        ((1 / 2 : ℝ) ^ 83 + (1 / 2 : ℝ) ^ 96)) *
      (1 - eightMillionLoss) ^ (1016985400 : Nat) ≤
        (1 / 2 : ℝ) ^ 129 := by
  apply RC4FixedReferenceTail.aggregate_near_budget_of_exponent
    129 eightMillionLoss
    (2 * (1016985400 : ℝ) *
      ((1 / 2 : ℝ) ^ 83 + (1 / 2 : ℝ) ^ 96)) 1016985400
  · norm_num [eightMillionLoss, sampleCount]
  · norm_num [eightMillionLoss, sampleCount]

end Cryptopals.RC4BernoulliTailBudget
