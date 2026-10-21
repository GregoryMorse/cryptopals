import CurvePointCount
import ConcreteCurve
import Mathlib.Analysis.Real.Sqrt
import Mathlib.Tactic.Ring

/-! Identify the four challenge 59 short-Weierstrass curves with the cubic
    equation used in hyperelliptic finite-field point-count estimates. -/
namespace Cryptopals.ConcreteCurvePointCount

open Cryptopals.ConcreteCurve

noncomputable def shortPolynomial (b : F) : Polynomial F :=
  Polynomial.X ^ 3 - Polynomial.C 95051 * Polynomial.X + Polynomial.C b

theorem curve_equation_iff (b x y : F) :
    (curve b).Equation x y ↔ y ^ 2 = (shortPolynomial b).eval x := by
  rw [(curve b).equation_iff]
  simp [curve, shortPolynomial, Polynomial.eval_add,
    Polynomial.eval_mul, Polynomial.eval_pow, sub_eq_add_neg]

theorem card_eq_cubic_solution_card_add_one (b : F)
    [(curve b).IsElliptic] :
    Nat.card (curve b).Point =
      Nat.card {xy : F × F // xy.2 ^ 2 = (shortPolynomial b).eval xy.1} + 1 := by
  classical
  let e : {xy : F × F // (curve b).Equation xy.1 xy.2} ≃
      {xy : F × F // xy.2 ^ 2 = (shortPolynomial b).eval xy.1} :=
    Equiv.subtypeEquiv (Equiv.refl (F × F)) (by
      intro xy
      exact curve_equation_iff b xy.1 xy.2)
  rw [CurvePointCount.card_eq_affine_card_add_one]
  exact congrArg (· + 1) (Nat.card_congr e)

/-- A cubic affine point-count estimate is exactly the corresponding bound
    for the elliptic group, after accounting for the point at infinity. -/
theorem point_bound_of_affine_bound (b : F) [(curve b).IsElliptic]
    (hbound :
      |(233970423115425145524320034830162017933 : ℝ) -
        (Nat.card {xy : F × F //
          xy.2 ^ 2 = (shortPolynomial b).eval xy.1} : ℝ)| <
        15 * Real.sqrt (233970423115425145524320034830162017933 : ℝ)) :
    |(233970423115425145524320034830162017934 : ℝ) -
      (Nat.card (curve b).Point : ℝ)| <
      15 * Real.sqrt (233970423115425145524320034830162017933 : ℝ) := by
  rw [card_eq_cubic_solution_card_add_one b]
  convert hbound using 1
  congr 1
  simp only [Nat.cast_add, Nat.cast_one]
  ring

end Cryptopals.ConcreteCurvePointCount
