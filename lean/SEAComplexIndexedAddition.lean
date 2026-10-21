import SEAComplexNormalizedAddition
import SEAComplexIndexedTorusSurjectivity
import SEAComplexUniformizationReduction

import Mathlib.Tactic

set_option autoImplicit false

/-! The global normalized analytic addition theorem transports across
the proved period homotheties and curve-point equivalences. Thus every
ordinary and exceptional Fricke quotient has an actual analytic group
isomorphism from its complex period torus. -/
namespace Cryptopals.SEAComplexIndexedAddition

open SEAComplexPeriodPair
open SEAComplexWeierstrassCurve
open SEAComplexAllDiscriminant
open SEAComplexJInvariant
open SEAComplexAllQuotientPeriods
open SEAComplexAnalyticPointCompatibility
open SEAComplexEtaQuotientCoordinates
open SEAComplexNormalizedTorusSurjectivity
open SEAComplexIndexedTorusSurjectivity
open SEAComplexNormalizedAddition
open SEAComplexUniformizationReduction

theorem quotient_torus_add (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (index : Option (Fin ell))
    (q r : ℂ ⧸ (quotientPeriodPair τ ell index).lattice.toAddSubgroup) :
    quotientTorusPoint τ ell index (q + r) =
      quotientTorusPoint τ ell index q + quotientTorusPoint τ ell index r :=
  quotient_add_of_normalized_add τ ell index
    (normalized_torus_add (quotientAnalyticParameter τ ell index)) q r

noncomputable def normalizedTorusAddEquiv (α : UpperHalfPlane) :
    (ℂ ⧸ (basePeriodPair α).lattice.toAddSubgroup) ≃+
      WeierstrassCurve.Affine.Point (sourceCurve α) :=
  { Equiv.ofBijective (normalizedTorusPoint α)
      (normalizedTorusPoint_bijective α) with
    map_add' := normalized_torus_add α }

noncomputable def indexedTorusAddEquiv (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (index : Option (Fin ell)) :
    (ℂ ⧸ (quotientPeriodPair τ ell index).lattice.toAddSubgroup) ≃+
      WeierstrassCurve.Affine.Point (quotientCurve τ ell index) := by
  letI := quotientCurve_isElliptic τ ell index
  exact { Equiv.ofBijective (quotientTorusPoint τ ell index)
      (quotientTorusPoint_bijective τ ell index) with
    map_add' := quotient_torus_add τ ell index }

end Cryptopals.SEAComplexIndexedAddition
