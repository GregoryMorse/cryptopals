import SEAComplexWeierstrassCurve
import Mathlib.Tactic

/-! Compatibility of the analytic quotient-torus inverse with negation
on Mathlib's Weierstrass point type. -/
namespace Cryptopals.SEAComplexWeierstrassCurve

open SEAComplexLatticeIsogeny
open SEAComplexLatticeNormIndex
open SEAComplexAllQuotientPeriods

theorem quotientCurve_negY (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (index : Option (Fin ell)) (x y : ℂ) :
    WeierstrassCurve.Affine.negY (quotientCurve τ ell index) x y = -y := by
  simp [WeierstrassCurve.Affine.negY, quotientCurve]

theorem quotientCurvePoint_neg (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell))
    (nonzero : (quotientPeriodPair τ ell index).g₂ ^ 3 -
      27 * (quotientPeriodPair τ ell index).g₃ ^ 2 ≠ 0)
    (q : ℂ ⧸ (analyticSuperlatticeEquiv τ ell prime index).val) :
    quotientCurvePoint τ ell prime index nonzero (-q) =
      -quotientCurvePoint τ ell prime index nonzero q := by
  by_cases h : q = 0
  · subst q
    simp only [neg_zero, quotientCurvePoint_zero]
    rfl
  · have hn : -q ≠ 0 := neg_ne_zero.mpr h
    simp [quotientCurvePoint, h, hn,
      quotientP_neg, quotientPDerivative_neg,
      WeierstrassCurve.Affine.Point.mk]
    simp [quotientCurve]
    ring

end Cryptopals.SEAComplexWeierstrassCurve
