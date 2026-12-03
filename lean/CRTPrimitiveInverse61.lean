import PrimitiveExponentCompatibility61
import Mathlib.Data.Int.ModEq
import Mathlib.Data.Nat.ModEq

set_option autoImplicit false
set_option Elab.async false

/-! Coprimality of both local primitive exponents transports through
the generalized-CRT congruences to the common period. -/
namespace Cryptopals.CRTPrimitiveInverse61

theorem combined_coprime (periodP periodQ exponentP exponentQ : Nat)
    (output : Int) (nonnegative : 0 ≤ output)
    (coprimeP : periodP.Coprime exponentP)
    (coprimeQ : periodQ.Coprime exponentQ)
    (congruenceP : output ≡ (exponentP : Int) [ZMOD (periodP : Int)])
    (congruenceQ : output ≡ (exponentQ : Int) [ZMOD (periodQ : Int)]) :
    output.toNat.Coprime (periodP.lcm periodQ) := by
  have outputCast : (output.toNat : Int) = output :=
    Int.toNat_of_nonneg nonnegative
  have modP : output.toNat ≡ exponentP [MOD periodP] :=
    Int.natCast_modEq_iff.mp (by simpa only [outputCast] using congruenceP)
  have modQ : output.toNat ≡ exponentQ [MOD periodQ] :=
    Int.natCast_modEq_iff.mp (by simpa only [outputCast] using congruenceQ)
  have combinedP : output.toNat.Coprime periodP := by
    change Nat.gcd output.toNat periodP = 1
    rw [modP.gcd_eq]
    simpa only [Nat.gcd_comm] using coprimeP
  have combinedQ : output.toNat.Coprime periodQ := by
    change Nat.gcd output.toNat periodQ = 1
    rw [modQ.gcd_eq]
    simpa only [Nat.gcd_comm] using coprimeQ
  exact (combinedP.mul_right combinedQ).of_dvd_right
    (Nat.lcm_dvd_mul periodP periodQ)

end Cryptopals.CRTPrimitiveInverse61
