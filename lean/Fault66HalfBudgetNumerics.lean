import Fault66RebudgetedFullWidth

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 100000
set_option exponentiation.threshold 500000

/-! A sharper numerical allocation leaves half the 2^-128 failure budget
for a bounded unbiased scalar sampler. -/
namespace Cryptopals.Fault66HalfBudgetNumerics

theorem conditional_4097_budget_129 :
    Cryptopals.Reliability.MeetsUnionBound 123 4096 4097
      Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage 129 := by
  unfold Cryptopals.Reliability.MeetsUnionBound
    Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
  have chunk : 14 * 4096 ^ 1024 ≤ 11 * 4097 ^ 1024 := by
    decide +kernel
  have repeated := Nat.pow_le_pow_left chunk 420
  have factors :
      14 ^ 420 * 4096 ^ (1024 * 420) ≤
        11 ^ 420 * 4097 ^ (1024 * 420) := by
    calc
      14 ^ 420 * 4096 ^ (1024 * 420) =
          (14 * 4096 ^ 1024) ^ 420 := by rw [Nat.mul_pow, Nat.pow_mul]
      _ ≤ (11 * 4097 ^ 1024) ^ 420 := repeated
      _ = 11 ^ 420 * 4097 ^ (1024 * 420) := by
        rw [Nat.mul_pow, Nat.pow_mul]
  have allocation : 123 * 2 ^ 129 * 11 ^ 420 ≤ 14 ^ 420 := by
    decide +kernel
  have scaled :
      (123 * 4096 ^ (1024 * 420) * 2 ^ 129) * 11 ^ 420 ≤
        4097 ^ (1024 * 420) * 11 ^ 420 := by
    calc
      (123 * 4096 ^ (1024 * 420) * 2 ^ 129) * 11 ^ 420 =
          (123 * 2 ^ 129 * 11 ^ 420) * 4096 ^ (1024 * 420) := by ring
      _ ≤ 14 ^ 420 * 4096 ^ (1024 * 420) :=
        Nat.mul_le_mul_right _ allocation
      _ ≤ 11 ^ 420 * 4097 ^ (1024 * 420) := factors
      _ = 4097 ^ (1024 * 420) * 11 ^ 420 := by ring
  exact le_of_mul_le_mul_right scaled (by positivity)

end Cryptopals.Fault66HalfBudgetNumerics
