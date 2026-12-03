import GroupEntry
import GeneratedRSA61SearchAdmission

set_option autoImplicit false
set_option Elab.async false

/-! Source-equivalent counted binary modular power. The 128-bit
bound charges both the squaring and optional multiply at every bit. -/
namespace Cryptopals.RSA61PowWork

open ModularArithmetic

theorem counted_pow_value (base exponent modulus : Nat) :
    (GroupEntry.countedPower base exponent modulus).1 =
      powMod base exponent modulus :=
  GroupEntry.counted_value base exponent modulus

theorem counted_pow_128 (base exponent modulus : Nat)
    (bounded : exponent < 2 ^ 128) :
    (GroupEntry.countedPower base exponent modulus).2 ≤ 256 := by
  by_cases zero : exponent = 0
  · subst exponent
    simp [GroupEntry.countedPower]
  · have rounds : exponent.log2 < 128 :=
      (Nat.log2_lt zero).mpr bounded
    have multiplication := GroupEntry.multiplication_cap base exponent modulus
    omega

end Cryptopals.RSA61PowWork
