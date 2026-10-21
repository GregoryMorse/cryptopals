import SchoofPsi11Fifth

/-! Compact ordinate identity for the third multiple, needed to express
    the fifth/sixth chords in division-polynomial coordinates. -/
namespace Cryptopals.SchoofPsi11TripleY

open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofPsi5Initial
open Polynomial

theorem abstract_triple_y_formula
    {K : Type*} [Field K] (x y d p q : K)
    (yNonzero : y ≠ 0) (dNonzero : d ≠ 0) (pNonzero : p ≠ 0)
    (dEq : d = 4 * y ^ 2) :
    let u2 := x - p / d
    let v2 := q / (4 * y * d)
    let u3 := (x * p ^ 2 - q * d) / p ^ 2
    ((y - v2) / (x - u2)) * (u2 - u3) - v2 =
      y * (p * (q * d ^ 2 - p ^ 3 - q ^ 2)) / p ^ 4 := by
  dsimp
  have fourNonzero : (4 : K) ≠ 0 := by
    intro fourZero
    rw [fourZero, zero_mul] at dEq
    exact dNonzero dEq
  rw [dEq]
  field_simp [yNonzero, dNonzero, pNonzero, fourNonzero]
  ring

/-- The actual chord ordinate for 3P is the sixth division polynomial
    divided by the fourth power of the third. -/
theorem triple_y_eq_division_formula
    {K : Type*} [Field K] (a b x y : K)
    (curve : y ^ 2 = x ^ 3 + a * x + b)
    (twoNonzero : (2 : K) ≠ 0) (yNonzero : y ≠ 0)
    (psi3Nonzero : ((shortCurve a b).Ψ₃).eval x ≠ 0) :
    let slope2 := (3 * x ^ 2 + a) / (2 * y)
    let u2 := slope2 ^ 2 - 2 * x
    let v2 := slope2 * (x - u2) - y
    let slope3 := (y - v2) / (x - u2)
    let u3 := slope3 ^ 2 - u2 - x
    let v3 := slope3 * (u2 - u3) - v2
    v3 = y * ((shortCurve a b).preΨ (6 : ℤ)).eval x /
      ((shortCurve a b).Ψ₃).eval x ^ 4 := by
  let W := shortCurve a b
  let d := W.Ψ₂Sq.eval x
  let p := W.Ψ₃.eval x
  let q := W.preΨ₄.eval x
  let n := 3 * x ^ 2 + a
  let slope2 := n / (2 * y)
  let u2 := slope2 ^ 2 - 2 * x
  let v2 := slope2 * (x - u2) - y
  let slope3 := (y - v2) / (x - u2)
  let u3 := slope3 ^ 2 - u2 - x
  let v3 := slope3 * (u2 - u3) - v2
  have dEq : d = 4 * y ^ 2 := by
    dsimp [d, W]
    simp [shortCurve, WeierstrassCurve.Ψ₂Sq,
      WeierstrassCurve.b₂, WeierstrassCurve.b₄,
      WeierstrassCurve.b₆]
    rw [curve]
    ring
  have fourNonzero : (4 : K) ≠ 0 := by
    have four : (4 : K) = 2 * 2 := by ring
    rw [four]
    exact mul_ne_zero twoNonzero twoNonzero
  have dNonzero : d ≠ 0 := by
    rw [dEq]
    exact mul_ne_zero fourNonzero (pow_ne_zero 2 yNonzero)
  have u2Eq : u2 = x - p / d := by
    have h := Cryptopals.SchoofPsi5Double.double_x_eq_division_formula
      a b x y curve twoNonzero yNonzero
    simp only [Polynomial.eval_sub, Polynomial.eval_mul,
      Polynomial.eval_X] at h
    change u2 = (x * d - p) / d at h
    rw [h]
    field_simp [dNonzero]
  have v2Eq : v2 = q / (4 * y * d) := by
    have h := Cryptopals.SchoofPsi7DoubleTwice.double_y_eq_psi4_formula
      a b x y curve twoNonzero yNonzero
    change v2 = q / (2 * (2 * y) ^ 3) at h
    rw [h, dEq]
    field_simp [twoNonzero, yNonzero, fourNonzero]
    ring
  have u3Eq : u3 = (x * p ^ 2 - q * d) / p ^ 2 := by
    have h := Cryptopals.SchoofPsi5Triple.triple_x_eq_division_formula
      a b x y curve twoNonzero yNonzero psi3Nonzero
    change u3 = (W.Φ (3 : ℤ)).eval x / p ^ 2 at h
    rw [h, WeierstrassCurve.Φ_three]
    simp only [Polynomial.eval_sub, Polynomial.eval_mul,
      Polynomial.eval_pow, Polynomial.eval_X]
    rfl
  have sixEq : (W.preΨ (6 : ℤ)).eval x =
      p * (q * d ^ 2 - p ^ 3 - q ^ 2) := by
    have h5 := congrArg (fun f : Polynomial K => f.eval x)
      (classical_psi5_identity a b)
    have h6 := congrArg (fun f : Polynomial K => f.eval x)
      (shortCurve_prePsi_even_host a b 3)
    simp only [Int.reduceMul, Int.reduceSub, Int.reduceAdd,
      WeierstrassCurve.preΨ_one, WeierstrassCurve.preΨ_two,
      WeierstrassCurve.preΨ_three, WeierstrassCurve.preΨ_four,
      Polynomial.eval_mul, Polynomial.eval_pow,
      Polynomial.eval_sub, one_pow, _root_.one_mul] at h6
    simp only [Polynomial.eval_sub, Polynomial.eval_mul,
      Polynomial.eval_pow] at h5
    rw [h5] at h6
    simpa [W, p, q, d] using h6
  change v3 = y * (W.preΨ (6 : ℤ)).eval x / p ^ 4
  rw [sixEq]
  dsimp [v3, slope3]
  rw [u2Eq, v2Eq, u3Eq]
  exact abstract_triple_y_formula x y d p q
    yNonzero dNonzero psi3Nonzero dEq

end Cryptopals.SchoofPsi11TripleY
