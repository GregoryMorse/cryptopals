import SEAComplexNormalizedTorusSurjectivity
import SEAComplexUniformizationReduction

import Mathlib.Tactic

set_option autoImplicit false

/-! The normalized analytic bijection transports to every ordinary and
exceptional Fricke quotient in SEA. The addition law remains separate. -/
namespace Cryptopals.SEAComplexIndexedTorusSurjectivity

open SEAComplexNormalizedTorusSurjectivity
open SEAComplexUniformizationReduction
open SEAComplexAnalyticPointCompatibility
open SEAComplexEtaQuotientCoordinates

theorem quotientTorusPoint_bijective (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (index : Option (Fin ell)) :
    Function.Bijective (quotientTorusPoint τ ell index) :=
  quotient_bijective_of_normalized_bijective τ ell index
    (normalizedTorusPoint_bijective (quotientAnalyticParameter τ ell index))

end Cryptopals.SEAComplexIndexedTorusSurjectivity
