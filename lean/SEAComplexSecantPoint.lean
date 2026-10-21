import SEAComplexSecantDifferential
import SEAComplexAnalyticPointCompatibility

import Mathlib.Tactic

set_option autoImplicit false

/-! The analytic secant expressions are the actual affine coordinates
of the Mathlib elliptic-curve sum whenever the two `℘` values differ. The
remaining analytic addition theorem must show that `℘(z+w)` has these
coordinates. -/
namespace Cryptopals.SEAComplexSecantPoint

open SEAComplexPeriodPair
open SEAComplexJInvariant
open SEAComplexAnalyticPointCompatibility
open SEAComplexSecantDifferential

theorem normalized_secant_slope_eq_curve_slope
    (α : UpperHalfPlane) (w z : ℂ)
    (hDistinct : (basePeriodPair α).weierstrassP z ≠
      (basePeriodPair α).weierstrassP w) :
    WeierstrassCurve.Affine.slope (sourceCurve α)
      ((basePeriodPair α).weierstrassP z)
      ((basePeriodPair α).weierstrassP w)
      ((basePeriodPair α).derivWeierstrassP z / 2)
      ((basePeriodPair α).derivWeierstrassP w / 2) =
        normalizedSecantSlope α w z := by
  rw [WeierstrassCurve.Affine.slope_of_X_ne hDistinct]
  unfold normalizedSecantSlope
  field_simp [sub_ne_zero.mpr hDistinct]

theorem normalized_secant_curve_equation
    (α : UpperHalfPlane) (w z : ℂ)
    (hw : w ∉ (basePeriodPair α).lattice)
    (hz : z ∉ (basePeriodPair α).lattice)
    (hDistinct : (basePeriodPair α).weierstrassP z ≠
      (basePeriodPair α).weierstrassP w) :
    WeierstrassCurve.Affine.Equation (sourceCurve α)
      (normalizedSecantX α w z)
      (normalizedSecantY α w z / 2) := by
  let L := basePeriodPair α
  have h₁ := normalized_equation α z hz
  have h₂ := normalized_equation α w hw
  have hxy : ¬(L.weierstrassP z = L.weierstrassP w ∧
      L.derivWeierstrassP z / 2 =
        WeierstrassCurve.Affine.negY (sourceCurve α)
          (L.weierstrassP w) (L.derivWeierstrassP w / 2)) :=
    fun h => hDistinct h.1
  have hEq := WeierstrassCurve.Affine.equation_add h₁ h₂ hxy
  rw [normalized_secant_slope_eq_curve_slope α w z hDistinct] at hEq
  convert hEq using 1
  · simp [normalizedSecantX, WeierstrassCurve.Affine.addX, sourceCurve]
  · simp [normalizedSecantY, normalizedSecantX,
      WeierstrassCurve.Affine.addY, WeierstrassCurve.Affine.negAddY,
      WeierstrassCurve.Affine.negY, WeierstrassCurve.Affine.addX,
      sourceCurve]
    ring

theorem normalized_secant_point_eq_curve_sum
    (α : UpperHalfPlane) (w z : ℂ)
    (hw : w ∉ (basePeriodPair α).lattice)
    (hz : z ∉ (basePeriodPair α).lattice)
    (hDistinct : (basePeriodPair α).weierstrassP z ≠
      (basePeriodPair α).weierstrassP w) :
    (WeierstrassCurve.Affine.Point.mk
      (normalized_secant_curve_equation α w z hw hz hDistinct)) =
      normalizedPoint α z hz + normalizedPoint α w hw := by
  simp only [normalizedPoint, WeierstrassCurve.Affine.Point.mk]
  rw [WeierstrassCurve.Affine.Point.add_of_X_ne hDistinct]
  simp only [WeierstrassCurve.Affine.Point.some.injEq]
  constructor
  · rw [normalized_secant_slope_eq_curve_slope α w z hDistinct]
    simp [normalizedSecantX, WeierstrassCurve.Affine.addX, sourceCurve]
  · rw [normalized_secant_slope_eq_curve_slope α w z hDistinct]
    simp [normalizedSecantY, normalizedSecantX,
      WeierstrassCurve.Affine.addY, WeierstrassCurve.Affine.negAddY,
      WeierstrassCurve.Affine.negY, WeierstrassCurve.Affine.addX,
      sourceCurve]
    ring

end Cryptopals.SEAComplexSecantPoint
