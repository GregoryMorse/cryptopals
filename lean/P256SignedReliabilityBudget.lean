import P256SignedAdaptiveProbability
import Mathlib.Algebra.Order.Ring.Pow

set_option autoImplicit false

/-! Symbolic integer allocation, without evaluating enormous powers or
enumerating field points. B is a supplied conditional progress denominator,
not a consequence of a paper's empirical mean or primitive operand count.
The error allowance covers false exclusion as well as scan exhaustion. -/
namespace Cryptopals.P256SignedReliabilityBudget

noncomputable def ratio (block : Nat) : ℝ := ((block : ℝ) - 1) / block

def attempts (block : Nat) : Nat := block * 140

theorem ratio_nonnegative (block : Nat) (positive : 0 < block) : 0 ≤ ratio block := by
  have atLeast : (1 : ℝ) ≤ block := by exact_mod_cast positive
  exact div_nonneg (by linarith) (by linarith)

theorem ratio_below_one (block : Nat) (positive : 0 < block) : ratio block < 1 := by
  have realPositive : (0 : ℝ) < block := by exact_mod_cast positive
  unfold ratio
  apply (div_lt_one realPositive).2
  linarith

theorem one_block_halves (block : Nat) (positive : 0 < block) :
    ratio block ^ block ≤ (1 : ℝ) / 2 := by
  by_cases one : block = 1
  · subst block
    norm_num [ratio]
  · have larger : 1 < block := by omega
    have realLarger : (1 : ℝ) < block := by exact_mod_cast larger
    have denominator : (0 : ℝ) < block - 1 := by linarith
    have inverseNonnegative : (0 : ℝ) ≤ 1 / ((block : ℝ) - 1) := le_of_lt (div_pos zero_lt_one denominator)
    have bernoulli := one_add_mul_le_pow (by linarith : (-2 : ℝ) ≤ 1 / ((block : ℝ) - 1)) block
    have ratioAtLeast : (1 : ℝ) ≤ (block : ℝ) / ((block : ℝ) - 1) :=
      (le_div_iff₀ denominator).2 (by linarith)
    have twice : (2 : ℝ) ≤ (1 + 1 / ((block : ℝ) - 1)) ^ block := by
      have same : (block : ℝ) * (1 / ((block : ℝ) - 1)) = (block : ℝ) / ((block : ℝ) - 1) := by ring
      rw [same] at bernoulli
      linarith
    have inverse : ratio block * (1 + 1 / ((block : ℝ) - 1)) = 1 := by
      unfold ratio
      field_simp [ne_of_gt (show (0 : ℝ) < block by linarith), ne_of_gt denominator]
      ring
    have product : ratio block ^ block * (1 + 1 / ((block : ℝ) - 1)) ^ block = 1 := by
      rw [← mul_pow, inverse, one_pow]
    have nonnegative := pow_nonneg (ratio_nonnegative block positive) block
    nlinarith

theorem blocks_tail (block bits : Nat) (positive : 0 < block) :
    ratio block ^ (block * bits) ≤ (1 : ℝ) / 2 ^ bits := by
  rw [pow_mul]
  have repeated : (ratio block ^ block) ^ bits ≤ ((1 : ℝ) / 2) ^ bits := by
    exact pow_le_pow_left₀ (pow_nonneg (ratio_nonnegative block positive) block)
      (one_block_halves block positive) bits
  simpa only [div_pow, one_pow] using repeated

theorem full_attempt_cap (block : Nat) (bounded : block ≤ 2 ^ 32) :
    52 * attempts block ≤ 2 ^ 46 := by
  unfold attempts
  nlinarith

theorem exclusion_allocation (block : Nat) (bounded : block ≤ 2 ^ 32) :
    (52 : ℝ) * attempts block * ((1 : ℝ) / 2 ^ 175) ≤ (1 : ℝ) / 2 ^ 129 := by
  have castCap : (52 : ℝ) * attempts block ≤ (2 : ℝ) ^ 46 := by
    exact_mod_cast full_attempt_cap block bounded
  calc
    _ ≤ (2 : ℝ) ^ 46 * ((1 : ℝ) / 2 ^ 175) := mul_le_mul_of_nonneg_right castCap (by positivity)
    _ = (1 : ℝ) / 2 ^ 129 := by norm_num

theorem rivalry_allocation :
    (52 : ℝ) * 33 * ((1 : ℝ) / 2 ^ 140) ≤ (1 : ℝ) / 2 ^ 129 := by norm_num

theorem whole_allocation (block : Nat) (positive : 0 < block) (bounded : block ≤ 2 ^ 32)
    (error : ℝ) (errorBound : error ≤ (1 : ℝ) / 2 ^ 175) :
    (52 : ℝ) * ((attempts block : ℝ) * error + 33 * ratio block ^ attempts block) ≤
      (1 : ℝ) / 2 ^ 128 := by
  have loss : (52 : ℝ) * attempts block * error ≤ (1 : ℝ) / 2 ^ 129 :=
    (mul_le_mul_of_nonneg_left errorBound (by positivity)).trans (exclusion_allocation block bounded)
  have tail := blocks_tail block 140 positive
  change ratio block ^ attempts block ≤ (1 : ℝ) / 2 ^ 140 at tail
  have rivals : (52 : ℝ) * 33 * ratio block ^ attempts block ≤ (1 : ℝ) / 2 ^ 129 :=
    (mul_le_mul_of_nonneg_left tail (by positivity)).trans rivalry_allocation
  have split : (1 : ℝ) / 2 ^ 129 + (1 : ℝ) / 2 ^ 129 = (1 : ℝ) / 2 ^ 128 := by norm_num
  nlinarith

theorem no_error_allocation (block : Nat) (positive : 0 < block) :
    (52 : ℝ) * 33 * ratio block ^ (block * 139) ≤ (1 : ℝ) / 2 ^ 128 := by
  have tail := blocks_tail block 139 positive
  calc
    _ ≤ (52 : ℝ) * 33 * ((1 : ℝ) / 2 ^ 139) := mul_le_mul_of_nonneg_left tail (by positivity)
    _ ≤ (1 : ℝ) / 2 ^ 128 := by norm_num

end Cryptopals.P256SignedReliabilityBudget
