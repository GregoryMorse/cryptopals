import SEAComplexSecantPoint

import Mathlib.Tactic

set_option autoImplicit false

/-! On the generic secant domain, the chord x-coordinate satisfies the
same first-order Weierstrass cubic differential equation as `℘`. -/
namespace Cryptopals.SEAComplexSecantCubic

open SEAComplexPeriodPair
open SEAComplexJInvariant
open SEAComplexSecantDifferential
open SEAComplexSecantPoint

theorem normalized_secant_x_derivative_sq
    (α : UpperHalfPlane) (w z : ℂ)
    (hw : w ∉ (basePeriodPair α).lattice)
    (hz : z ∉ (basePeriodPair α).lattice)
    (hDistinct : (basePeriodPair α).weierstrassP z ≠
      (basePeriodPair α).weierstrassP w) :
    deriv (normalizedSecantX α w) z ^ 2 =
      4 * normalizedSecantX α w z ^ 3 -
        (basePeriodPair α).g₂ * normalizedSecantX α w z -
        (basePeriodPair α).g₃ := by
  have hderiv := (normalized_secant_x_derivative α w z hw hz hDistinct).deriv
  have heq := normalized_secant_curve_equation α w z hw hz hDistinct
  rw [WeierstrassCurve.Affine.equation_iff] at heq
  simp only [sourceCurve, zero_mul, add_zero] at heq
  rw [hderiv]
  linear_combination 4 * heq

end Cryptopals.SEAComplexSecantCubic
