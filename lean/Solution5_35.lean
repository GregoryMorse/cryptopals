import Solution5_34

namespace Cryptopals.GeneratorMITM
open Cryptopals.ModularArithmetic

theorem minus_one_square (modulus : Nat) (large : 1 < modulus) :
    (modulus - 1)^2 % modulus = 1 := by
  have factor : (modulus - 1) * (modulus - 1) + (modulus - 1) = (modulus - 1) * modulus := by
    calc
      _ = (modulus - 1) * (modulus - 1) + (modulus - 1) * 1 := by rw [Nat.mul_one]
      _ = (modulus - 1) * ((modulus - 1) + 1) := by rw [Nat.mul_add]
      _ = (modulus - 1) * modulus := by rw [show modulus - 1 + 1 = modulus by omega]
  have complement : ((modulus - 1)^2 + (modulus - 1)) % modulus = 0 := by
    rw [Nat.pow_two, factor]
    simp
  have bound := Nat.mod_lt ((modulus - 1)^2) (by omega : 0 < modulus)
  rw [Nat.add_mod_eq_sub, Nat.mod_eq_of_lt (by omega : modulus - 1 < modulus)] at complement
  split at complement <;> omega

theorem involution_even (base modulus pairs : Nat) (large : 1 < modulus)
    (square : powMod base 2 modulus = 1) : powMod base (2 * pairs) modulus = 1 := by
  rw [← nested_power, square, one_power, Nat.mod_eq_of_lt large]

theorem involution_odd (base modulus pairs : Nat) (large : 1 < modulus)
    (square : powMod base 2 modulus = 1) :
    powMod base (2 * pairs + 1) modulus = base % modulus := by
  rw [power_add, involution_even base modulus pairs large square]
  simp [powMod_eq]

theorem minus_one_even (modulus pairs : Nat) (large : 1 < modulus) :
    powMod (modulus - 1) (2 * pairs) modulus = 1 := by
  apply involution_even _ _ _ large
  rw [powMod_eq]
  exact minus_one_square _ large

theorem minus_one_odd (modulus pairs : Nat) (large : 1 < modulus) :
    powMod (modulus - 1) (2 * pairs + 1) modulus = modulus - 1 := by
  rw [involution_odd _ _ _ large (by rw [powMod_eq]; exact minus_one_square _ large)]
  exact Nat.mod_eq_of_lt (by omega)

theorem negotiated_one (modulus exponent : Nat) (large : 1 < modulus) :
    powMod 1 exponent modulus = 1 := by
  rw [one_power, Nat.mod_eq_of_lt large]

theorem negotiated_modulus (modulus exponent : Nat) (positive : 0 < exponent) :
    powMod modulus exponent modulus = 0 := modulus_positive_power _ _ positive

/-- Chosen A=1 gives Bob secret 1, independent of Bob's injected generator. -/
theorem chosen_public_one (modulus bob : Nat) (large : 1 < modulus) :
    powMod 1 bob modulus = 1 := negotiated_one _ _ large

theorem rejects_degenerate_generators (modulus : Nat) (large : 2 < modulus) :
    ¬ (1 < 1 ∧ 1 < modulus - 1) ∧
    ¬ (1 < modulus ∧ modulus < modulus - 1) ∧
    ¬ (1 < modulus - 1 ∧ modulus - 1 < modulus - 1) := by omega

theorem all_parity_cases :
    (powMod (powMod 36 1 37) 1 37,
     powMod (powMod 36 1 37) 2 37,
     powMod (powMod 36 2 37) 1 37,
     powMod (powMod 36 2 37) 2 37) = (36, 1, 1, 1) := by decide +kernel

def run : IO Unit := IO.println "g=p-1: odd/odd gives p-1; other parity cases give 1"
end Cryptopals.GeneratorMITM
