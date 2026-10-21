import Std

/-! Fast modular powers, reduction identities and algebra used by the protocols. -/
namespace Cryptopals.ModularArithmetic

def powMod (base exponent modulus : Nat) : Nat :=
  if zero : exponent = 0 then 1 % modulus
  else
    let half := powMod base (exponent / 2) modulus
    let square := half * half % modulus
    if exponent % 2 = 0 then square else square * (base % modulus) % modulus
termination_by exponent
decreasing_by omega

theorem powMod_eq (base exponent modulus : Nat) :
    powMod base exponent modulus = base^exponent % modulus := by
  induction exponent using Nat.strongRecOn generalizing base with
  | ind exponent ih =>
      by_cases zero : exponent = 0
      · subst exponent
        simp [powMod]
      · rw [powMod, dite_eq_right zero]
        rw [ih (exponent / 2) (by omega) base]
        have square :
            ((base^(exponent / 2) % modulus) * (base^(exponent / 2) % modulus)) % modulus =
              base^(2 * (exponent / 2)) % modulus := by
          rw [← Nat.mul_mod, ← Nat.pow_add]
          rw [show exponent / 2 + exponent / 2 = 2 * (exponent / 2) by omega]
        dsimp only
        rw [square]
        by_cases even : exponent % 2 = 0
        · rw [ite_eq_left even]
          rw [show 2 * (exponent / 2) = exponent by omega]
        · rw [ite_eq_right even, ← Nat.mul_mod, ← Nat.pow_succ]
          rw [show (2 * (exponent / 2)).succ = exponent by omega]

theorem powMod_bound (base exponent modulus : Nat) (positive : 0 < modulus) :
    powMod base exponent modulus < modulus := by
  rw [powMod_eq]
  exact Nat.mod_lt _ positive

theorem reduced_base (base exponent modulus : Nat) :
    powMod (base % modulus) exponent modulus = powMod base exponent modulus := by
  rw [powMod_eq, powMod_eq, ← Nat.pow_mod]

theorem nested_power (base a b modulus : Nat) :
    powMod (powMod base a modulus) b modulus = powMod base (a * b) modulus := by
  rw [powMod_eq, powMod_eq, powMod_eq, ← Nat.pow_mod, ← Nat.pow_mul]

theorem power_add (base a b modulus : Nat) :
    powMod base (a + b) modulus = powMod base a modulus * powMod base b modulus % modulus := by
  rw [powMod_eq, powMod_eq, powMod_eq, Nat.pow_add, Nat.mul_mod]

theorem product_power (left right exponent modulus : Nat) :
    powMod (left * right) exponent modulus =
      powMod left exponent modulus * powMod right exponent modulus % modulus := by
  rw [powMod_eq, powMod_eq, powMod_eq, Nat.mul_pow, Nat.mul_mod]

theorem zero_positive_power (exponent modulus : Nat) (positive : 0 < exponent) :
    powMod 0 exponent modulus = 0 := by
  rw [powMod_eq, Nat.zero_pow (by omega)]
  simp

theorem modulus_positive_power (exponent modulus : Nat) (positive : 0 < exponent) :
    powMod modulus exponent modulus = 0 := by
  rw [← reduced_base modulus exponent modulus]
  simp only [Nat.mod_self]
  exact zero_positive_power _ _ positive

theorem multiple_positive_power (multiple exponent modulus : Nat) (positive : 0 < exponent) :
    powMod (multiple * modulus) exponent modulus = 0 := by
  rw [← reduced_base (multiple * modulus) exponent modulus]
  simp only [Nat.mul_mod_left]
  exact zero_positive_power _ _ positive

theorem one_power (exponent modulus : Nat) : powMod 1 exponent modulus = 1 % modulus := by
  rw [powMod_eq, Nat.one_pow]

end Cryptopals.ModularArithmetic
