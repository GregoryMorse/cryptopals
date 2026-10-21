import SEAComplexSecantAlgebra
import SEAComplexWeierstrassDifferential

import Mathlib.Tactic

set_option autoImplicit false

/-! The secant slope from a moving Weierstrass point to a fixed point has
the derivative prescribed by the cubic chord formula. This is the local
differential input for the remaining analytic addition identity. -/
namespace Cryptopals.SEAComplexSecantDifferential

open SEAComplexPeriodPair
open SEAComplexWeierstrassDifferential
open SEAComplexSecantAlgebra

noncomputable def normalizedSecantSlope
    (α : UpperHalfPlane) (w z : ℂ) : ℂ :=
  ((basePeriodPair α).derivWeierstrassP z -
    (basePeriodPair α).derivWeierstrassP w) /
    (2 * ((basePeriodPair α).weierstrassP z -
      (basePeriodPair α).weierstrassP w))

theorem normalized_secant_slope_derivative
    (α : UpperHalfPlane) (w z : ℂ)
    (hw : w ∉ (basePeriodPair α).lattice)
    (hz : z ∉ (basePeriodPair α).lattice)
    (hDistinct : (basePeriodPair α).weierstrassP z ≠
      (basePeriodPair α).weierstrassP w) :
    HasDerivAt (normalizedSecantSlope α w)
      (2 * (basePeriodPair α).weierstrassP z +
        (basePeriodPair α).weierstrassP w -
        normalizedSecantSlope α w z ^ 2) z := by
  let L := basePeriodPair α
  let x := L.weierstrassP z
  let a := L.weierstrassP w
  let y := L.derivWeierstrassP z
  let b := L.derivWeierstrassP w
  have hp : HasDerivAt L.weierstrassP y z := by
    have h := (L.analyticOnNhd_weierstrassP z hz).differentiableAt.hasDerivAt
    simpa only [y, L.deriv_weierstrassP] using h
  have hd : HasDerivAt L.derivWeierstrassP
      (6 * x ^ 2 - L.g₂ / 2) z := by
    have h := (L.analyticOnNhd_derivWeierstrassP z hz).differentiableAt.hasDerivAt
    rw [normalized_second_derivative α z hz] at h
    exact h
  have hnum : HasDerivAt
      (fun t : ℂ => L.derivWeierstrassP t - b)
      (6 * x ^ 2 - L.g₂ / 2) z := hd.sub_const b
  have hden : HasDerivAt
      (fun t : ℂ => 2 * (L.weierstrassP t - a))
      (2 * y) z := (hp.sub_const a).const_mul 2
  have hne : 2 * (x - a) ≠ 0 := by
    exact mul_ne_zero (by norm_num) (sub_ne_zero.mpr hDistinct)
  have hraw := hnum.div hden hne
  have hcurveZ : y ^ 2 = 4 * x ^ 3 - L.g₂ * x - L.g₃ :=
    L.derivWeierstrassP_sq z hz
  have hcurveW : b ^ 2 = 4 * a ^ 3 - L.g₂ * a - L.g₃ :=
    L.derivWeierstrassP_sq w hw
  have hcalc := secant_slope_derivative_identity x y a b L.g₂ L.g₃
    hcurveZ hcurveW hDistinct
  have hcoef :
      ((6 * x ^ 2 - L.g₂ / 2) * (2 * (x - a)) -
        (y - b) * (2 * y)) / (2 * (x - a)) ^ 2 =
      2 * x + a - ((y - b) / (2 * (x - a))) ^ 2 := by
    calc
      _ = ((6 * x ^ 2 - L.g₂ / 2) * (x - a) -
          (y - b) * y) / (2 * (x - a) ^ 2) := by
        field_simp [sub_ne_zero.mpr hDistinct]
      _ = _ := hcalc
  unfold normalizedSecantSlope
  convert hraw using 1
  exact hcoef.symm

noncomputable def normalizedSecantX
    (α : UpperHalfPlane) (w z : ℂ) : ℂ :=
  normalizedSecantSlope α w z ^ 2 -
    (basePeriodPair α).weierstrassP z -
    (basePeriodPair α).weierstrassP w

noncomputable def normalizedSecantY
    (α : UpperHalfPlane) (w z : ℂ) : ℂ :=
  2 * normalizedSecantSlope α w z *
      ((basePeriodPair α).weierstrassP z - normalizedSecantX α w z) -
    (basePeriodPair α).derivWeierstrassP z

theorem normalized_secant_x_derivative
    (α : UpperHalfPlane) (w z : ℂ)
    (hw : w ∉ (basePeriodPair α).lattice)
    (hz : z ∉ (basePeriodPair α).lattice)
    (hDistinct : (basePeriodPair α).weierstrassP z ≠
      (basePeriodPair α).weierstrassP w) :
    HasDerivAt (normalizedSecantX α w)
      (normalizedSecantY α w z) z := by
  let L := basePeriodPair α
  have hs := normalized_secant_slope_derivative α w z hw hz hDistinct
  have hp : HasDerivAt L.weierstrassP (L.derivWeierstrassP z) z := by
    have h := (L.analyticOnNhd_weierstrassP z hz).differentiableAt.hasDerivAt
    simpa only [L.deriv_weierstrassP] using h
  have hraw := ((hs.pow 2).sub hp).sub_const (L.weierstrassP w)
  unfold normalizedSecantX normalizedSecantY
  convert hraw using 1
  simp only [normalizedSecantX]
  ring

end Cryptopals.SEAComplexSecantDifferential
