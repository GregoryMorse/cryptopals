import SchoofPsi7Initial
import SchoofPsi5Double

/-! The explicit doubled y-coordinate needed to identify `[4]P` with
    the fourth division-polynomial rational x-formula. -/

namespace Cryptopals.SchoofPsi7DoubleTwice

open Polynomial Cryptopals.SchoofTorsionRing

theorem double_y_eq_psi4_formula
    {K : Type*} [Field K] (a b x y : K)
    (curve : y ^ 2 = x ^ 3 + a * x + b)
    (twoNonzero : (2 : K) ≠ 0) (yNonzero : y ≠ 0) :
    (3 * x ^ 2 + a) / (2 * y) *
        (x - (((3 * x ^ 2 + a) / (2 * y)) ^ 2 - 2 * x)) - y =
      ((shortCurve a b).preΨ₄).eval x /
        (2 * (2 * y) ^ 3) := by
  have psi2 : ((shortCurve a b).Ψ₂Sq).eval x = 4 * y ^ 2 := by
    simp [shortCurve, WeierstrassCurve.Ψ₂Sq,
      WeierstrassCurve.b₂, WeierstrassCurve.b₄,
      WeierstrassCurve.b₆]
    rw [curve]
    ring
  have psi3 : ((shortCurve a b).Ψ₃).eval x =
      12 * x * y ^ 2 - (3 * x ^ 2 + a) ^ 2 := by
    simp [shortCurve, WeierstrassCurve.Ψ₃,
      WeierstrassCurve.b₂, WeierstrassCurve.b₄,
      WeierstrassCurve.b₆, WeierstrassCurve.b₈]
    rw [curve]
    ring
  have psi4 := congrArg (fun f : Polynomial K => f.eval x)
    (Cryptopals.SchoofPsi5Initial.classical_psi4_tangent_relation a b)
  simp only [Polynomial.eval_sub, Polynomial.eval_mul,
    Polynomial.eval_pow, Polynomial.eval_add, Polynomial.eval_X,
    Polynomial.eval_C, Polynomial.eval_ofNat] at psi4
  rw [psi2, psi3] at psi4
  rw [psi4]
  field_simp [twoNonzero, yNonzero]
  ring

/-- The fourth auxiliary denominator is nonzero precisely when the
    doubled point is nonvertical, provided the original point is. -/
theorem double_y_nonzero_iff_psi4_nonzero
    {K : Type*} [Field K] (a b x y : K)
    (curve : y ^ 2 = x ^ 3 + a * x + b)
    (twoNonzero : (2 : K) ≠ 0) (yNonzero : y ≠ 0) :
    ((3 * x ^ 2 + a) / (2 * y) *
        (x - (((3 * x ^ 2 + a) / (2 * y)) ^ 2 - 2 * x)) - y ≠ 0) ↔
      ((shortCurve a b).preΨ₄).eval x ≠ 0 := by
  rw [double_y_eq_psi4_formula a b x y curve twoNonzero yNonzero]
  have denominator : (2 : K) * (2 * y) ^ 3 ≠ 0 :=
    mul_ne_zero twoNonzero
      (pow_ne_zero _ (mul_ne_zero twoNonzero yNonzero))
  simp [denominator]

/-- The compact algebra behind the fourth x-coordinate formula. The
    variables are the tangent numerator, doubled denominator, third
    division polynomial, and fourth auxiliary polynomial. -/
theorem quadruple_numerator_identity
    {K : Type*} [CommRing K] (x n d p q : K)
    (third : p = 3 * x * d - n ^ 2)
    (fourth : q = 2 * n * p - d ^ 2) :
    (n * d ^ 2 - 6 * x * p * d + 3 * p ^ 2) ^ 2 -
      3 * x * d * q ^ 2 + 2 * p * q ^ 2 +
        p * d ^ 2 * q - p ^ 4 = 0 := by
  rw [fourth, third]
  ring

/-- Doubling the explicit `(x₂,y₂)` formulas yields the fourth
    division-polynomial x-coordinate without expanding the curve
    coefficients. -/
theorem abstract_quadruple_x_formula
    {K : Type*} [Field K] (a x y n d p q : K)
    (twoNonzero : (2 : K) ≠ 0) (yNonzero : y ≠ 0)
    (qNonzero : q ≠ 0)
    (tangent : n = 3 * x ^ 2 + a)
    (second : d = 4 * y ^ 2)
    (third : p = 3 * x * d - n ^ 2)
    (fourth : q = 2 * n * p - d ^ 2) :
    ((3 * (x - p / d) ^ 2 + a) /
        (2 * (q / (2 * (2 * y) ^ 3)))) ^ 2 -
      2 * (x - p / d) =
        (x * q ^ 2 * d - p * (q * d ^ 2 - p ^ 3)) /
          (q ^ 2 * d) := by
  have twoYNonzero : 2 * y ≠ (0 : K) :=
    mul_ne_zero twoNonzero yNonzero
  have dNonzero : d ≠ 0 := by
    rw [second]
    have four : (4 : K) = 2 * 2 := by ring
    rw [four]
    exact mul_ne_zero (mul_ne_zero twoNonzero twoNonzero)
      (pow_ne_zero _ yNonzero)
  have square : (2 * y) ^ 2 = d := by
    rw [second]
    ring
  let A := n * d ^ 2 - 6 * x * p * d + 3 * p ^ 2
  have numerator : 3 * (x - p / d) ^ 2 + a = A / d ^ 2 := by
    dsimp [A]
    rw [tangent]
    field_simp [dNonzero]
    ring
  have denominator : 2 * (q / (2 * (2 * y) ^ 3)) =
      q / (2 * y) ^ 3 := by
    field_simp [twoNonzero, twoYNonzero]
  have slopeSquare :
      ((A / d ^ 2) / (q / (2 * y) ^ 3)) ^ 2 =
        A ^ 2 / (d * q ^ 2) := by
    rw [← square]
    field_simp [twoYNonzero, qNonzero]
  rw [numerator, denominator, slopeSquare]
  have identity := quadruple_numerator_identity x n d p q third fourth
  field_simp [dNonzero, qNonzero]
  dsimp [A] at *
  linear_combination identity

/-- The actual second doubling coordinate equals Mathlib's fourth
    division-polynomial quotient at every nonexceptional point. -/
theorem quadruple_x_eq_division_formula
    {K : Type*} [Field K] (a b x y : K)
    (curve : y ^ 2 = x ^ 3 + a * x + b)
    (twoNonzero : (2 : K) ≠ 0) (yNonzero : y ≠ 0)
    (psi4Nonzero : ((shortCurve a b).preΨ₄).eval x ≠ 0) :
    let slope := (3 * x ^ 2 + a) / (2 * y)
    let doubleX := slope ^ 2 - 2 * x
    let doubleY := slope * (x - doubleX) - y
    ((3 * doubleX ^ 2 + a) / (2 * doubleY)) ^ 2 -
      2 * doubleX =
        ((shortCurve a b).Φ (4 : ℤ)).eval x /
          ((shortCurve a b).ΨSq (4 : ℤ)).eval x := by
  let W := shortCurve a b
  let d := W.Ψ₂Sq.eval x
  let p := W.Ψ₃.eval x
  let q := W.preΨ₄.eval x
  let n := 3 * x ^ 2 + a
  have dEq : d = 4 * y ^ 2 := by
    dsimp [d, W]
    simp [shortCurve, WeierstrassCurve.Ψ₂Sq,
      WeierstrassCurve.b₂, WeierstrassCurve.b₄,
      WeierstrassCurve.b₆]
    rw [curve]
    ring
  have dNonzero : d ≠ 0 := by
    rw [dEq]
    have four : (4 : K) = 2 * 2 := by ring
    rw [four]
    exact mul_ne_zero (mul_ne_zero twoNonzero twoNonzero)
      (pow_ne_zero _ yNonzero)
  have pEq : p = 3 * x * d - n ^ 2 := by
    have relation := congrArg (fun f : Polynomial K => f.eval x)
      (Cryptopals.SchoofPsi5Initial.classical_psi3_tangent_relation a b)
    simp only [Polynomial.eval_sub, Polynomial.eval_mul,
      Polynomial.eval_pow, Polynomial.eval_add, Polynomial.eval_X,
      Polynomial.eval_C, Polynomial.eval_ofNat] at relation
    exact relation
  have qEq : q = 2 * n * p - d ^ 2 := by
    have relation := congrArg (fun f : Polynomial K => f.eval x)
      (Cryptopals.SchoofPsi5Initial.classical_psi4_tangent_relation a b)
    simp only [Polynomial.eval_sub, Polynomial.eval_mul,
      Polynomial.eval_pow, Polynomial.eval_add, Polynomial.eval_X,
      Polynomial.eval_C, Polynomial.eval_ofNat] at relation
    exact relation
  have doubleXEq :
      ((3 * x ^ 2 + a) / (2 * y)) ^ 2 - 2 * x = x - p / d := by
    have doubled := Cryptopals.SchoofPsi5Double.double_x_eq_division_formula
      a b x y curve twoNonzero yNonzero
    change ((3 * x ^ 2 + a) / (2 * y)) ^ 2 - 2 * x =
      ((X * W.Ψ₂Sq - W.Ψ₃).eval x) / d at doubled
    simp only [Polynomial.eval_sub, Polynomial.eval_mul,
      Polynomial.eval_X] at doubled
    calc
      _ = (x * d - p) / d := doubled
      _ = x - p / d := by field_simp [dNonzero]
  have doubleYEq :
      (3 * x ^ 2 + a) / (2 * y) *
          (x - (((3 * x ^ 2 + a) / (2 * y)) ^ 2 - 2 * x)) - y =
        q / (2 * (2 * y) ^ 3) :=
    double_y_eq_psi4_formula a b x y curve twoNonzero yNonzero
  have phi4 : (W.Φ (4 : ℤ)).eval x =
      x * q ^ 2 * d - p * (q * d ^ 2 - p ^ 3) := by
    rw [WeierstrassCurve.Φ_four]
    simp only [Polynomial.eval_sub, Polynomial.eval_mul,
      Polynomial.eval_pow, Polynomial.eval_X]
    rfl
  have denominator4 : (W.ΨSq (4 : ℤ)).eval x = q ^ 2 * d := by
    rw [WeierstrassCurve.ΨSq_four]
    simp only [Polynomial.eval_mul, Polynomial.eval_pow]
    rfl
  dsimp only
  rw [doubleYEq, doubleXEq, phi4, denominator4]
  exact abstract_quadruple_x_formula a x y n d p q
    twoNonzero yNonzero psi4Nonzero rfl dEq pEq qEq

end Cryptopals.SchoofPsi7DoubleTwice
