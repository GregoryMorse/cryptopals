import PrimeRootManualCriterion66
import P256PrimeRoot66

set_option autoImplicit false

namespace Cryptopals.P256PrimeRootManual66

open Cryptopals.PrimeRootManualCriterion66

/-- The integer Legendre result in the certified P-256 field is precisely
    one of the three values the Python and C# helpers handle. -/
theorem manual_legendre_expected_values
    (value : ZMod P256CarryFault.prime) :
    ModularArithmetic.powMod value.val
      ((P256CarryFault.prime - 1) / 2) P256CarryFault.prime = 0 ∨
    ModularArithmetic.powMod value.val
      ((P256CarryFault.prime - 1) / 2) P256CarryFault.prime = 1 ∨
    ModularArithmetic.powMod value.val
      ((P256CarryFault.prime - 1) / 2) P256CarryFault.prime =
        P256CarryFault.prime - 1 :=
  manual_legendre_values P256CarryFault.prime
    P256PrimeRoot66.field_prime_mod_four value

/-- The handwritten modular-power test accepts exactly the square elements of
    the certified P-256 field, including zero. -/
theorem manual_legendre_accepts_iff_square
    (value : ZMod P256CarryFault.prime) :
    (value = 0 ∨
      ModularArithmetic.powMod value.val
        ((P256CarryFault.prime - 1) / 2) P256CarryFault.prime = 1) ↔
      ∃ root : ZMod P256CarryFault.prime, root * root = value :=
  manual_legendre_square_iff P256CarryFault.prime
    P256PrimeRoot66.field_prime_mod_four value

/-- The handwritten modular-power root branch agrees with the canonical
    minimal-sign specification on every P-256 field element. -/
theorem manual_root_matches_spec (value : ZMod P256CarryFault.prime) :
    canonicalRoot3Manual P256CarryFault.prime value =
      FaultOracle.canonicalSquareRoot P256CarryFault.prime value :=
  canonical_root3_manual_eq_spec P256CarryFault.prime
    P256PrimeRoot66.field_prime_mod_four value

end Cryptopals.P256PrimeRootManual66
