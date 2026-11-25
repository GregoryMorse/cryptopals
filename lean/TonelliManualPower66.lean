import TonelliCanonical66
import PrimeRootManualCriterion66

set_option autoImplicit false

namespace Cryptopals.TonelliManualPower66

open Cryptopals.TonelliStepInvariant66 Cryptopals.TonelliCanonical66
open Cryptopals.PrimeRootManualCriterion66 Cryptopals.ModularArithmetic
open Cryptopals.FaultOracle

/-- Every loop adjustment computed by the handwritten square-and-multiply
    routine denotes the exact field adjustment used in the termination proof. -/
theorem manual_adjustment_eq (p : Nat) [Fact p.Prime]
    (factor : ZMod p) (exponent index : Nat) :
    ((powMod factor.val (2 ^ (exponent - index - 1)) p : Nat) : ZMod p) =
      adjustment factor exponent index := by
  exact pow_mod_cast p factor (2 ^ (exponent - index - 1))

/-- The initial handwritten powers, the complete abstract loop, and the
    final sign choice agree with the canonical root specification. -/
theorem manual_power_loop_canonical (p : Nat) [Fact p.Prime]
    (value nonresidue : ZMod p) (odd exponent : Nat)
    (positive : 0 < exponent) (oddOdd : odd % 2 = 1)
    (decomposition : p - 1 = odd * 2 ^ exponent)
    (nonzero : value ≠ 0)
    (square : ∃ root : ZMod p, root * root = value)
    (notSquare : ¬∃ root : ZMod p, root * root = nonresidue) :
    ∃ result : ZMod p,
      Run ((powMod value.val ((odd + 1) / 2) p : Nat) : ZMod p)
        ((powMod value.val odd p : Nat) : ZMod p)
        ((powMod nonresidue.val odd p : Nat) : ZMod p)
        exponent result ∧
      some (if result.val ≤ (-result).val then result else -result) =
        canonicalSquareRoot p value := by
  simpa only [pow_mod_cast] using
    prime_field_loop_canonical p value nonresidue odd exponent positive oddOdd
      decomposition nonzero square notSquare

end Cryptopals.TonelliManualPower66
