import SEAComplexIndexedIsogeny

import Mathlib.Tactic

set_option autoImplicit false

/-! The analytic first-isomorphism theorem for each prime-cyclic SEA
quotient, now with the actual elliptic curve as codomain. -/
namespace Cryptopals.SEAComplexIndexedIsogenyFirstIso

open SEAComplexLatticeIsogeny
open SEAComplexLatticeNormIndex
open SEAComplexAllQuotientPeriods
open SEAComplexAllDiscriminant
open SEAComplexAnalyticPointCompatibility
open SEAComplexCurveKernel
open SEAComplexTorusFirstIso
open SEAComplexWeierstrassCurve
open SEAComplexIndexedAddition
open SEAComplexCurveMapCompatibility
open SEAComplexIndexedIsogenyAddition
open SEAComplexIndexedIsogeny

noncomputable def sourceModuloAnalyticKernelCurveEquiv (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell)) :
    (ComplexTorus τ ⧸ SEAComplexAllQuotientPeriods.analyticSubgroup τ ell prime index) ≃+
      WeierstrassCurve.Affine.Point (quotientCurve τ ell index) :=
  ((sourceModuloAnalyticKernelEquiv τ ell prime index).trans
      (superToPeriod τ ell prime index)).trans
    (indexedTorusAddEquiv τ ell index)

theorem sourceModuloAnalyticKernelCurveEquiv_mk (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell))
    (q : ComplexTorus τ) :
    sourceModuloAnalyticKernelCurveEquiv τ ell prime index
        (QuotientAddGroup.mk'
          (SEAComplexAllQuotientPeriods.analyticSubgroup τ ell prime index) q) =
      indexedEllipticPointHom τ ell prime index q := by
  have hprojection :
      sourceModuloAnalyticKernelEquiv τ ell prime index
        (QuotientAddGroup.mk'
          (SEAComplexAllQuotientPeriods.analyticSubgroup τ ell prime index) q) =
        indexedTorusProjection τ ell prime index q := by
    rfl
  change quotientTorusPoint τ ell index
      (superToPeriod τ ell prime index
        (sourceModuloAnalyticKernelEquiv τ ell prime index
          (QuotientAddGroup.mk'
            (SEAComplexAllQuotientPeriods.analyticSubgroup τ ell prime index) q))) =
      indexedEllipticPointMap τ ell prime index q
  rw [hprojection]
  exact (indexed_elliptic_point_factorization τ ell prime index q).symm

end Cryptopals.SEAComplexIndexedIsogenyFirstIso
