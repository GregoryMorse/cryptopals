import SEAComplexIndexedIsogenyAddition
import SEAComplexTorusFirstIso

import Mathlib.Tactic

set_option autoImplicit false

/-! Each source complex torus now has a surjective additive map to the
indexed target elliptic curve. Its kernel is exactly the classified
prime-cyclic subgroup and has order ell. -/
namespace Cryptopals.SEAComplexIndexedIsogeny

open SEAComplexLatticeIsogeny
open SEAComplexLatticeNormIndex
open SEAComplexAllQuotientPeriods
open SEAComplexAllDiscriminant
open SEAComplexCurveKernel
open SEAComplexTorusFirstIso
open SEAComplexWeierstrassCurve
open SEAComplexAnalyticPointCompatibility
open SEAComplexIndexedTorusSurjectivity
open SEAComplexCurveMapCompatibility
open SEAComplexIndexedIsogenyAddition

noncomputable def indexedEllipticPointHom (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell)) :
    ComplexTorus τ →+
      WeierstrassCurve.Affine.Point (quotientCurve τ ell index) := by
  letI := quotientCurve_isElliptic τ ell index
  exact {
    toFun := indexedEllipticPointMap τ ell prime index
    map_zero' := (indexedEllipticPointMap_eq_zero_iff τ ell prime index 0).mpr
      (zero_mem _)
    map_add' := indexed_elliptic_point_add τ ell prime index
  }

theorem indexedEllipticPointHom_ker (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell)) :
    (indexedEllipticPointHom τ ell prime index).ker =
      analyticSubgroup τ ell prime index := by
  ext q
  exact indexedEllipticPointMap_eq_zero_iff τ ell prime index q

theorem indexedEllipticPointHom_surjective (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell)) :
    Function.Surjective (indexedEllipticPointHom τ ell prime index) := by
  intro p
  obtain ⟨s, hs⟩ := (quotientTorusPoint_bijective τ ell index).2 p
  obtain ⟨u, hu⟩ := (superToPeriod τ ell prime index).surjective s
  obtain ⟨q, hq⟩ := indexedTorusProjection_surjective τ ell prime index u
  refine ⟨q, ?_⟩
  change indexedEllipticPointMap τ ell prime index q = p
  rw [indexed_elliptic_point_factorization τ ell prime index q, hq, hu]
  exact hs

theorem indexedEllipticPointHom_kernel_card (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell)) :
    Nat.card (indexedEllipticPointHom τ ell prime index).ker = ell := by
  rw [indexedEllipticPointHom_ker,
    SEAComplexCurveKernel.analyticSubgroup_eq_indexedTorusKernel]
  exact indexedTorusKernel_card τ ell prime index

end Cryptopals.SEAComplexIndexedIsogeny
