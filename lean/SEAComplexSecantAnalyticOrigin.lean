import SEAComplexSecantOrigin

import Mathlib.Tactic

set_option autoImplicit false

/-! A meromorphic secant coordinate with the proved finite derivative at
the origin is analytic there. This supplies analytic initial data for the
translated-Weierstrass uniqueness argument. -/
namespace Cryptopals.SEAComplexSecantAnalyticOrigin

open SEAComplexPeriodPair
open SEAComplexSecantDifferential
open SEAComplexSecantOrigin
open scoped Topology

theorem normalized_secant_x_origin_meromorphicAt
    (α : UpperHalfPlane) (w : ℂ) :
    MeromorphicAt (normalizedSecantXOrigin α w) 0 := by
  have hraw : MeromorphicAt (normalizedSecantX α w) 0 := by
    unfold normalizedSecantX normalizedSecantSlope
    fun_prop
  have hnear : normalizedSecantXOrigin α w =ᶠ[𝓝[≠] (0 : ℂ)]
      normalizedSecantX α w := by
    filter_upwards [self_mem_nhdsWithin] with z hz
    have hz0 : z ≠ 0 := by simpa using hz
    simp [normalizedSecantXOrigin, hz0]
  exact (MeromorphicAt.meromorphicAt_congr hnear).mpr hraw

theorem normalized_secant_x_origin_analyticAt
    (α : UpperHalfPlane) (w : ℂ)
    (hw : w ∉ (basePeriodPair α).lattice) :
    AnalyticAt ℂ (normalizedSecantXOrigin α w) 0 :=
  (normalized_secant_x_origin_meromorphicAt α w).analyticAt
    (normalized_secant_x_origin_derivative α w hw).continuousAt

end Cryptopals.SEAComplexSecantAnalyticOrigin
