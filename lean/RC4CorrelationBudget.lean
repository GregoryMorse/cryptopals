import RC4BinConcentration
import Mathlib.Analysis.Complex.ExponentialBounds

/-! A conservative integer-exponent budget for 32 × 256 two-sided bin tails.
    The quantitative RC4 population gap is still an explicit premise. -/
namespace Cryptopals.RC4CorrelationBudget

/-- `142 = 128 + log₂(32 × 256 × 2)` leaves the requested 128-bit
    allowance after all 8,192 two-sided bin events are union-bounded. -/
theorem dyadic_tail_128 :
    (16384 : ℝ) * Real.exp (-(142 : ℝ)) ≤ (2 : ℝ) ^ (-128 : ℤ) := by
  have hbase : Real.exp (-1) ≤ (1 : ℝ) / 2 :=
    le_of_lt Real.exp_neg_one_lt_half
  have hpow : Real.exp (-1) ^ 142 ≤ ((1 : ℝ) / 2) ^ 142 :=
    pow_le_pow_left₀ (le_of_lt (Real.exp_pos _)) hbase _
  have heq : Real.exp (-(142 : ℝ)) = Real.exp (-1) ^ 142 := by
    simpa using (Real.exp_nat_mul (-1) 142)
  calc
    (16384 : ℝ) * Real.exp (-(142 : ℝ)) =
        16384 * Real.exp (-1) ^ 142 := by rw [heq]
    _ ≤ 16384 * ((1 : ℝ) / 2) ^ 142 := by
      exact mul_le_mul_of_nonneg_left hpow (by norm_num)
    _ = (2 : ℝ) ^ (-128 : ℤ) := by norm_num [zpow_neg]

theorem sufficient_sample_budget (n : Nat) (gap : ℝ)
    (budget : (142 : ℝ) ≤ n * gap ^ 2 / 32) :
    8192 * (2 * Real.exp (-2 * n * (gap / 8) ^ 2)) ≤
      (2 : ℝ) ^ (-128 : ℤ) := by
  have exponent : -2 * (n : ℝ) * (gap / 8) ^ 2 =
      -(n * gap ^ 2 / 32) := by
    ring
  rw [exponent]
  have exp_bound : Real.exp (-(n * gap ^ 2 / 32)) ≤
      Real.exp (-(142 : ℝ)) :=
    Real.exp_le_exp.mpr (by linarith)
  calc
    8192 * (2 * Real.exp (-(n * gap ^ 2 / 32))) =
        16384 * Real.exp (-(n * gap ^ 2 / 32)) := by ring
    _ ≤ 16384 * Real.exp (-(142 : ℝ)) := by
      exact mul_le_mul_of_nonneg_left exp_bound (by norm_num)
    _ ≤ (2 : ℝ) ^ (-128 : ℤ) := dyadic_tail_128

/-- The host's data-dependent certificate uses a bin radius directly.
    Its exact integer guard is proved below. -/
theorem sufficient_radius_budget (n : Nat) (epsilon : ℝ)
    (budget : (71 : ℝ) ≤ n * epsilon ^ 2) :
    8192 * (2 * Real.exp (-2 * n * epsilon ^ 2)) ≤
      (2 : ℝ) ^ (-128 : ℤ) := by
  have exp_bound : Real.exp (-2 * n * epsilon ^ 2) ≤
      Real.exp (-(142 : ℝ)) :=
    Real.exp_le_exp.mpr (by linarith)
  calc
    8192 * (2 * Real.exp (-2 * n * epsilon ^ 2)) =
        16384 * Real.exp (-2 * n * epsilon ^ 2) := by ring
    _ ≤ 16384 * Real.exp (-(142 : ℝ)) := by
      exact mul_le_mul_of_nonneg_left exp_bound (by norm_num)
    _ ≤ (2 : ℝ) ^ (-128 : ℤ) := dyadic_tail_128

theorem rational_radius_guard (n numerator denominator : Nat)
    (denominator_positive : 0 < denominator)
    (guard : 71 * denominator ^ 2 ≤ n * numerator ^ 2) :
    (71 : ℝ) ≤ (n : ℝ) * ((numerator : ℝ) / denominator) ^ 2 := by
  have real_guard : (71 : ℝ) * denominator ^ 2 ≤ n * numerator ^ 2 := by
    exact_mod_cast guard
  have denominator_real_positive : 0 < (denominator : ℝ) :=
    Nat.cast_pos.mpr denominator_positive
  calc
    (71 : ℝ) ≤ ((n : ℝ) * numerator ^ 2) / denominator ^ 2 := by
      apply (le_div_iff₀ (by positivity)).mpr
      nlinarith [real_guard]
    _ = (n : ℝ) * ((numerator : ℝ) / denominator) ^ 2 := by ring

theorem rational_radius_budget_128 (n numerator denominator : Nat)
    (denominator_positive : 0 < denominator)
    (guard : 71 * denominator ^ 2 ≤ n * numerator ^ 2) :
    8192 * (2 * Real.exp
      (-2 * n * ((numerator : ℝ) / denominator) ^ 2)) ≤
      (2 : ℝ) ^ (-128 : ℤ) :=
  sufficient_radius_budget n _
    (rational_radius_guard n numerator denominator denominator_positive guard)

def rationalSampleBudget (numerator denominator : Nat) : Nat :=
  4544 * denominator ^ 2 / numerator ^ 2 + 1

/-- Samples per each of 17 runs for both wrong-output and no-certificate
    failure, conditional on a true population gap at least `a/d`.
    The certificate uses radius `a/(16d)`. -/
def rationalCertifiedBudget (numerator denominator : Nat) : Nat :=
  18176 * denominator ^ 2 / numerator ^ 2 + 1

theorem rational_certified_budget_guard
    (numerator denominator : Nat) (numerator_positive : 0 < numerator) :
    71 * (16 * denominator) ^ 2 ≤
      rationalCertifiedBudget numerator denominator * numerator ^ 2 := by
  have numerator_square_positive : 0 < numerator ^ 2 :=
    pow_pos numerator_positive _
  have h := (Nat.lt_mul_div_succ (18176 * denominator ^ 2)
    numerator_square_positive).le
  dsimp [rationalCertifiedBudget]
  nlinarith [h]

theorem rational_gap_exceeds_eight_radii
    (numerator denominator : Nat)
    (numerator_positive : 0 < numerator)
    (denominator_positive : 0 < denominator) :
    8 * ((numerator : ℝ) / (16 * denominator)) <
      (numerator : ℝ) / denominator := by
  have ha : 0 < (numerator : ℝ) := Nat.cast_pos.mpr numerator_positive
  have hd : 0 < (denominator : ℝ) := Nat.cast_pos.mpr denominator_positive
  field_simp
  nlinarith

theorem rational_sample_budget_sufficient
    (numerator denominator : Nat)
    (numerator_positive : 0 < numerator)
    (denominator_positive : 0 < denominator) :
    (142 : ℝ) ≤
      (rationalSampleBudget numerator denominator : ℝ) *
        ((numerator : ℝ) / denominator) ^ 2 / 32 := by
  have numerator_square_positive : 0 < numerator ^ 2 :=
    pow_pos numerator_positive _
  have integer_bound :
      4544 * denominator ^ 2 ≤
        rationalSampleBudget numerator denominator * numerator ^ 2 := by
    calc
      4544 * denominator ^ 2 ≤
          numerator ^ 2 *
            (4544 * denominator ^ 2 / numerator ^ 2 + 1) :=
        (Nat.lt_mul_div_succ (4544 * denominator ^ 2)
          numerator_square_positive).le
      _ = rationalSampleBudget numerator denominator * numerator ^ 2 := by
        rw [mul_comm]
        rfl
  have real_bound :
      (4544 : ℝ) * denominator ^ 2 ≤
        (rationalSampleBudget numerator denominator : ℝ) * numerator ^ 2 := by
    exact_mod_cast integer_bound
  have denominator_real_positive : 0 < (denominator : ℝ) :=
    Nat.cast_pos.mpr denominator_positive
  have quotient :
      (rationalSampleBudget numerator denominator : ℝ) *
          ((numerator : ℝ) / denominator) ^ 2 / 32 =
        ((rationalSampleBudget numerator denominator : ℝ) * numerator ^ 2) /
          (32 * denominator ^ 2) := by
    ring
  rw [quotient]
  apply (le_div_iff₀ (by positivity)).mpr
  nlinarith [real_bound]

theorem rational_budget_128
    (numerator denominator : Nat)
    (numerator_positive : 0 < numerator)
    (denominator_positive : 0 < denominator) :
    8192 * (2 * Real.exp
      (-2 * (rationalSampleBudget numerator denominator : ℝ) *
        (((numerator : ℝ) / denominator) / 8) ^ 2)) ≤
      (2 : ℝ) ^ (-128 : ℤ) :=
  sufficient_sample_budget (rationalSampleBudget numerator denominator)
    ((numerator : ℝ) / denominator)
    (rational_sample_budget_sufficient numerator denominator
      numerator_positive denominator_positive)

end Cryptopals.RC4CorrelationBudget
