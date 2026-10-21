import SEAComplexWeierstrassLaurent

import Mathlib.Tactic

set_option autoImplicit false

/-! The normalized analytic parametrization has a nonzero coordinate
derivative at every finite point, including the zeros of `℘'`. -/
namespace Cryptopals.SEAComplexWeierstrassImmersion

open SEAComplexPeriodPair
open SEAComplexJInvariant
open SEAComplexAnalyticPointCompatibility
open SEAComplexWeierstrassDifferential

theorem normalized_critical_second_derivative_ne_zero (α : UpperHalfPlane)
    (z : ℂ) (regular : z ∉ (basePeriodPair α).lattice)
    (critical : (basePeriodPair α).derivWeierstrassP z = 0) :
    deriv (basePeriodPair α).derivWeierstrassP z ≠ 0 := by
  let L := basePeriodPair α
  have nonsing : WeierstrassCurve.Affine.Nonsingular (sourceCurve α)
      (L.weierstrassP z) (L.derivWeierstrassP z / 2) :=
    (WeierstrassCurve.Affine.equation_iff_nonsingular
      (W := sourceCurve α)).mp (normalized_equation α z regular)
  have smooth := (WeierstrassCurve.Affine.nonsingular_iff' (W := sourceCurve α)
    (L.weierstrassP z) (L.derivWeierstrassP z / 2)).mp nonsing
  rcases smooth.2 with hx | hy
  · have hx' : 3 * L.weierstrassP z ^ 2 - L.g₂ / 4 ≠ 0 := by
      simp only [sourceCurve, zero_mul] at hx
      intro h
      apply hx
      linear_combination -h
    intro derivativeZero
    apply hx'
    have hderivative := normalized_second_derivative α z regular
    linear_combination (1 / 2 : ℂ) * (hderivative.symm.trans derivativeZero)
  · simp only [sourceCurve, zero_mul] at hy
    apply False.elim
    apply hy
    rw [critical]
    ring

theorem normalized_coordinate_derivative_nonzero (α : UpperHalfPlane)
    (z : ℂ) (regular : z ∉ (basePeriodPair α).lattice) :
    (basePeriodPair α).derivWeierstrassP z ≠ 0 ∨
      deriv (basePeriodPair α).derivWeierstrassP z ≠ 0 := by
  by_cases h : (basePeriodPair α).derivWeierstrassP z = 0
  · exact Or.inr (normalized_critical_second_derivative_ne_zero α z regular h)
  · exact Or.inl h

end Cryptopals.SEAComplexWeierstrassImmersion
