import SEAComplexWeierstrassDescent
import Mathlib.AlgebraicGeometry.EllipticCurve.Affine.Point
import Mathlib.Tactic

/-! The analytic quotient tori now map into Mathlib's actual Weierstrass
curve model. The map sends the zero torus class to the point at infinity and
every other class to the point with coordinates `(℘, ℘'/2)`. The curve's
discriminant is exactly `g₂³ - 27 g₃²`. The later
`SEAComplexAllDiscriminant` module proves it nonzero for every indexed
quotient; bijectivity and addition preservation remain open. -/
namespace Cryptopals.SEAComplexWeierstrassCurve

open SEAComplexLatticeIsogeny
open SEAComplexLatticeNormIndex
open SEAComplexAllQuotientPeriods
open SEAComplexWeierstrassDescent
open WeierstrassCurve.Affine

noncomputable def quotientCurve (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (index : Option (Fin ell)) : WeierstrassCurve ℂ where
  a₁ := 0
  a₂ := 0
  a₃ := 0
  a₄ := -(quotientPeriodPair τ ell index).g₂ / 4
  a₆ := -(quotientPeriodPair τ ell index).g₃ / 4

theorem quotientCurve_discriminant (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (index : Option (Fin ell)) :
    (quotientCurve τ ell index).Δ =
      (quotientPeriodPair τ ell index).g₂ ^ 3 -
        27 * (quotientPeriodPair τ ell index).g₃ ^ 2 := by
  simp only [quotientCurve, WeierstrassCurve.Δ, WeierstrassCurve.b₂,
    WeierstrassCurve.b₄, WeierstrassCurve.b₆, WeierstrassCurve.b₈]
  ring

theorem quotientCurve_affine_equation (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell))
    (q : ℂ ⧸ (analyticSuperlatticeEquiv τ ell prime index).val)
    (regular : q ≠ 0) :
    WeierstrassCurve.Affine.Equation (quotientCurve τ ell index)
      (quotientP τ ell prime index q)
      (quotientPDerivative τ ell prime index q / 2) := by
  rw [WeierstrassCurve.Affine.equation_iff]
  simp only [quotientCurve, zero_mul, add_zero]
  have cubic := quotient_curve_equation_of_ne_zero τ ell prime index q regular
  linear_combination (1 / 4 : ℂ) * cubic

theorem quotientCurve_isElliptic_of_discriminant_ne_zero
    (τ : UpperHalfPlane) (ell : ℕ) [NeZero ell]
    [Fact (Nat.Prime ell)] (index : Option (Fin ell))
    (nonzero : (quotientPeriodPair τ ell index).g₂ ^ 3 -
      27 * (quotientPeriodPair τ ell index).g₃ ^ 2 ≠ 0) :
    (quotientCurve τ ell index).IsElliptic := by
  constructor
  rw [quotientCurve_discriminant]
  exact isUnit_iff_ne_zero.mpr nonzero

noncomputable def quotientCurvePoint (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell))
    (nonzero : (quotientPeriodPair τ ell index).g₂ ^ 3 -
      27 * (quotientPeriodPair τ ell index).g₃ ^ 2 ≠ 0) :
    (ℂ ⧸ (analyticSuperlatticeEquiv τ ell prime index).val) →
      WeierstrassCurve.Affine.Point (quotientCurve τ ell index) := by
  letI : (quotientCurve τ ell index).IsElliptic :=
    quotientCurve_isElliptic_of_discriminant_ne_zero τ ell index nonzero
  intro q
  by_cases h : q = 0
  · exact .zero
  · exact WeierstrassCurve.Affine.Point.mk
      (quotientCurve_affine_equation τ ell prime index q h)

theorem quotientCurvePoint_zero (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell))
    (nonzero : (quotientPeriodPair τ ell index).g₂ ^ 3 -
      27 * (quotientPeriodPair τ ell index).g₃ ^ 2 ≠ 0) :
    quotientCurvePoint τ ell prime index nonzero 0 = .zero := by
  simp [quotientCurvePoint]

theorem quotientCurvePoint_ne_zero (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell))
    (nonzero : (quotientPeriodPair τ ell index).g₂ ^ 3 -
      27 * (quotientPeriodPair τ ell index).g₃ ^ 2 ≠ 0)
    (q : ℂ ⧸ (analyticSuperlatticeEquiv τ ell prime index).val)
    (regular : q ≠ 0) :
    quotientCurvePoint τ ell prime index nonzero q ≠ .zero := by
  simp [quotientCurvePoint, regular, WeierstrassCurve.Affine.Point.mk]

theorem quotientCurvePoint_eq_zero_iff (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell))
    (nonzero : (quotientPeriodPair τ ell index).g₂ ^ 3 -
      27 * (quotientPeriodPair τ ell index).g₃ ^ 2 ≠ 0)
    (q : ℂ ⧸ (analyticSuperlatticeEquiv τ ell prime index).val) :
    quotientCurvePoint τ ell prime index nonzero q = .zero ↔ q = 0 := by
  constructor
  · intro imageZero
    by_contra regular
    exact (quotientCurvePoint_ne_zero τ ell prime index nonzero q regular) imageZero
  · intro zero
    subst q
    exact quotientCurvePoint_zero τ ell prime index nonzero

theorem quotientP_neg (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell))
    (q : ℂ ⧸ (analyticSuperlatticeEquiv τ ell prime index).val) :
    quotientP τ ell prime index (-q) = quotientP τ ell prime index q := by
  induction q using Quotient.inductionOn with
  | h z =>
      rw [← QuotientAddGroup.mk_neg]
      change (quotientPeriodPair τ ell index).weierstrassP (-z) =
        (quotientPeriodPair τ ell index).weierstrassP z
      exact (quotientPeriodPair τ ell index).weierstrassP_neg z

theorem quotientPDerivative_neg (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell))
    (q : ℂ ⧸ (analyticSuperlatticeEquiv τ ell prime index).val) :
    quotientPDerivative τ ell prime index (-q) =
      -quotientPDerivative τ ell prime index q := by
  induction q using Quotient.inductionOn with
  | h z =>
      rw [← QuotientAddGroup.mk_neg]
      change (quotientPeriodPair τ ell index).derivWeierstrassP (-z) =
        -(quotientPeriodPair τ ell index).derivWeierstrassP z
      exact (quotientPeriodPair τ ell index).derivWeierstrassP_neg z

end Cryptopals.SEAComplexWeierstrassCurve
