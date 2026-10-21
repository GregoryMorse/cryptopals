import SEAComplexNormalizedTorusInjectivity

import Mathlib.Tactic

set_option autoImplicit false

/-! The proved analytic commuting square transports normalized global
injectivity to every ordinary and exceptional SEA quotient torus. -/
namespace Cryptopals.SEAComplexIndexedTorusInjectivity

open SEAComplexAnalyticPointCompatibility
open SEAComplexWeierstrassTorusScale
open SEAComplexFrickeAddition
open SEAComplexEtaQuotientCoordinates
open SEAComplexNormalizedTorusInjectivity

theorem quotientTorusPoint_injective (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (index : Option (Fin ell)) :
    Function.Injective (quotientTorusPoint τ ell index) := by
  let f := indexedTorusScaleAddEquiv τ ell index
  let e := indexedPointAddEquiv τ ell index
  intro q r equal
  apply f.injective
  apply normalizedTorusPoint_injective (quotientAnalyticParameter τ ell index)
  calc
    normalizedTorusPoint (quotientAnalyticParameter τ ell index) (f q) =
        e (quotientTorusPoint τ ell index q) :=
      (indexed_analytic_torus_point_commutes τ ell index q).symm
    _ = e (quotientTorusPoint τ ell index r) := by rw [equal]
    _ = normalizedTorusPoint (quotientAnalyticParameter τ ell index) (f r) :=
      indexed_analytic_torus_point_commutes τ ell index r

end Cryptopals.SEAComplexIndexedTorusInjectivity
