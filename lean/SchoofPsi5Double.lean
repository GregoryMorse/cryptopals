import SchoofPsi5Initial

/-! Rational doubling and tripling identities for the first higher
    odd division polynomial. -/
namespace Cryptopals.SchoofPsi5Double

open Cryptopals.SchoofTorsionRing
open Polynomial

/-- The rational polynomial expression is the x-coordinate obtained by
    doubling a nonvertical short-Weierstrass point. -/
theorem double_x_eq_division_formula
    {K : Type*} [Field K] (a b x y : K)
    (curve : y ^ 2 = x ^ 3 + a * x + b)
    (twoNonzero : (2 : K) ≠ 0) (yNonzero : y ≠ 0) :
    ((3 * x ^ 2 + a) / (2 * y)) ^ 2 - 2 * x =
      ((X * (Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₂Sq -
        (Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₃).eval x) /
        ((Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₂Sq).eval x := by
  have fourNonzero : (4 : K) ≠ 0 := by
    have four : (4 : K) = 2 * 2 := by ring
    rw [four]
    exact mul_ne_zero twoNonzero twoNonzero
  have denominator : (4 : K) * y ^ 2 ≠ 0 := by
    exact mul_ne_zero fourNonzero (pow_ne_zero 2 yNonzero)
  have psi2 :
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₂Sq).eval x =
        4 * y ^ 2 := by
    simp [Cryptopals.SchoofTorsionRing.shortCurve,
      WeierstrassCurve.Ψ₂Sq, WeierstrassCurve.b₂,
      WeierstrassCurve.b₄, WeierstrassCurve.b₆]
    rw [curve]
    ring
  have psi3 :
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₃).eval x =
        12 * x * y ^ 2 - (3 * x ^ 2 + a) ^ 2 := by
    simp [Cryptopals.SchoofTorsionRing.shortCurve,
      WeierstrassCurve.Ψ₃, WeierstrassCurve.b₂,
      WeierstrassCurve.b₄, WeierstrassCurve.b₆,
      WeierstrassCurve.b₈]
    rw [curve]
    ring
  simp only [Polynomial.eval_sub, Polynomial.eval_mul,
    Polynomial.eval_X]
  rw [psi2, psi3]
  field_simp [twoNonzero, yNonzero, denominator, fourNonzero]
  ring

/-- A nonzero third-division polynomial makes the doubling and original
    x-coordinates distinct. This is the nonexceptional tripling branch. -/
theorem double_x_ne_original_of_psi3_nonzero
    {K : Type*} [Field K] (a b x y : K)
    (curve : y ^ 2 = x ^ 3 + a * x + b)
    (twoNonzero : (2 : K) ≠ 0) (yNonzero : y ≠ 0)
    (psi3Nonzero :
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₃).eval x ≠ 0) :
    ((3 * x ^ 2 + a) / (2 * y)) ^ 2 - 2 * x ≠ x := by
  have doubleDenominator :
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₂Sq).eval x ≠ 0 := by
    have twoSquare : (4 : K) ≠ 0 := by
      have four : (4 : K) = 2 * 2 := by ring
      rw [four]
      exact mul_ne_zero twoNonzero twoNonzero
    have square : (4 : K) * y ^ 2 ≠ 0 :=
      mul_ne_zero twoSquare (pow_ne_zero 2 yNonzero)
    have value :
        ((Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₂Sq).eval x =
          4 * y ^ 2 := by
      simp [Cryptopals.SchoofTorsionRing.shortCurve,
        WeierstrassCurve.Ψ₂Sq, WeierstrassCurve.b₂,
        WeierstrassCurve.b₄, WeierstrassCurve.b₆]
      rw [curve]
      ring
    rw [value]
    exact square
  rw [double_x_eq_division_formula a b x y curve twoNonzero yNonzero]
  intro equal
  have cross := (div_eq_iff doubleDenominator).mp equal
  simp only [Polynomial.eval_sub, Polynomial.eval_mul,
    Polynomial.eval_X] at cross
  have zero :
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₃).eval x = 0 := by
    linear_combination -cross
  exact psi3Nonzero zero

end Cryptopals.SchoofPsi5Double
