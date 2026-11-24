import Mathlib.Algebra.Order.Ring.Pow
import Mathlib.Tactic.NormNum

set_option autoImplicit false

namespace Cryptopals.PaddingBlindingTail48

theorem one_block_failure_half :
    ((262143 : ℚ) / 262144) ^ 262144 ≤ (1 : ℚ) / 2 := by
  have bernoulli :
      (1 : ℚ) + (262144 : ℚ) * (1 / 262143) ≤
        ((1 : ℚ) + 1 / 262143) ^ 262144 := by
    simpa using (one_add_mul_le_pow (a := (1 : ℚ) / 262143)
      (by norm_num) 262144)
  have twoLe : (2 : ℚ) ≤ ((1 : ℚ) + 1 / 262143) ^ 262144 := by
    exact (by norm_num : (2 : ℚ) ≤ 1 + 262144 * (1 / 262143)).trans bernoulli
  have ratio : ((262143 : ℚ) / 262144) = 1 / ((1 : ℚ) + 1 / 262143) := by
    norm_num
  rw [ratio, one_div_pow]
  apply (div_le_div_iff₀ (pow_pos (by norm_num : (0 : ℚ) < 1 + 1 / 262143) _)
    (by norm_num : (0 : ℚ) < 2)).mpr
  simpa only [one_mul] using twoLe

theorem full_failure_chunks (chunks : Nat) :
    ((262143 : ℚ) / 262144) ^ (chunks * 262144) ≤
      (1 : ℚ) / 2 ^ chunks := by
  rw [Nat.mul_comm chunks 262144, pow_mul]
  have powered :
      (((262143 : ℚ) / 262144) ^ 262144) ^ chunks ≤
        ((1 : ℚ) / 2) ^ chunks :=
    pow_le_pow_left₀ (by positivity) one_block_failure_half _
  simpa only [one_div_pow, one_pow] using powered

theorem bounded_failure_ratio_chunks (failureFraction : ℚ) (chunks : Nat)
    (nonnegative : 0 ≤ failureFraction)
    (bounded : failureFraction ≤ (262143 : ℚ) / 262144) :
    failureFraction ^ (chunks * 262144) ≤ (1 : ℚ) / 2 ^ chunks := by
  exact (pow_le_pow_left₀ nonnegative bounded _).trans (full_failure_chunks chunks)

theorem bounded_failure_ratio_129 (failureFraction : ℚ)
    (nonnegative : 0 ≤ failureFraction)
    (bounded : failureFraction ≤ (262143 : ℚ) / 262144) :
    failureFraction ^ (129 * 262144) ≤ (1 : ℚ) / 2 ^ 129 :=
  bounded_failure_ratio_chunks failureFraction 129 nonnegative bounded

end Cryptopals.PaddingBlindingTail48
