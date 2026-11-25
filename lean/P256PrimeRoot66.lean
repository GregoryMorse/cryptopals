import PrimeRootModFour66
import P256FieldPrime

set_option autoImplicit false

namespace Cryptopals.P256PrimeRoot66

theorem field_prime_mod_four : P256CarryFault.prime % 4 = 3 := by decide

/-- The executable exponent branch used by the challenge field agrees with
    the unique minimal-sign root specification for every field element. -/
theorem canonical_root_matches_spec (value : ZMod P256CarryFault.prime) :
    PrimeRootModFour66.canonicalRoot3 P256CarryFault.prime value =
      FaultOracle.canonicalSquareRoot P256CarryFault.prime value :=
  PrimeRootModFour66.canonical_root3_eq_spec P256CarryFault.prime
    field_prime_mod_four value

end Cryptopals.P256PrimeRoot66
