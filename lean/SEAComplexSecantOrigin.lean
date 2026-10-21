import SEAComplexSecantLimit

import Mathlib.Tactic

set_option autoImplicit false

/-! The moving secant x-coordinate extends differentiably to the lattice
origin. Its value and derivative there are the fixed point's `℘` and `℘'`
coordinates, exactly the initial data of the translated Weierstrass map. -/
namespace Cryptopals.SEAComplexSecantOrigin

open SEAComplexPeriodPair
open SEAComplexSecantDifferential
open SEAComplexSecantLimit
open scoped Topology

noncomputable def normalizedSecantXOrigin
    (α : UpperHalfPlane) (w z : ℂ) : ℂ := by
  classical
  exact if z = 0 then (basePeriodPair α).weierstrassP w
    else normalizedSecantX α w z

theorem normalized_secant_x_origin_derivative (α : UpperHalfPlane)
    (w : ℂ) (hw : w ∉ (basePeriodPair α).lattice) :
    HasDerivAt (normalizedSecantXOrigin α w)
      ((basePeriodPair α).derivWeierstrassP w) 0 := by
  apply hasDerivAt_iff_tendsto_slope_zero.mpr
  have hlim := normalized_secant_x_first_order α w hw
  apply hlim.congr'
  filter_upwards [self_mem_nhdsWithin] with z hz
  have hz0 : z ≠ 0 := by simpa using hz
  simp [normalizedSecantXOrigin, hz0, smul_eq_mul,
    div_eq_mul_inv, mul_comm]

end Cryptopals.SEAComplexSecantOrigin
