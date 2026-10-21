import SchoofPsi11TripleY

/-! Algebraic fifth-chord identity in the compact division-polynomial
    variables. The geometric construction is in SchoofPsi11Fifth. -/
namespace Cryptopals.SchoofPsi11FifthFormula

set_option maxRecDepth 8192
set_option maxHeartbeats 1000000

open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofPsi5Initial
open Polynomial

theorem abstract_fifth_x_formula
    {K : Type*} [Field K] (x y n d p q : K)
    (yNonzero : y ≠ 0) (dNonzero : d ≠ 0)
    (pNonzero : p ≠ 0) (rNonzero : q * d ^ 2 - p ^ 3 ≠ 0)
    (dEq : d = 4 * y ^ 2)
    (pEq : p = 3 * x * d - n ^ 2)
    (qEq : q = 2 * n * p - d ^ 2) :
    let r := q * d ^ 2 - p ^ 3
    let s := p * (r - q ^ 2)
    let u2 := x - p / d
    let v2 := q / (4 * y * d)
    let u3 := (x * p ^ 2 - q * d) / p ^ 2
    let v3 := y * s / p ^ 4
    ((v3 - v2) / (u3 - u2)) ^ 2 - u2 - u3 =
      (x * r ^ 2 - s * q * d) / r ^ 2 := by
  let r := q * d ^ 2 - p ^ 3
  let s := p * (r - q ^ 2)
  let u2 := x - p / d
  let v2 := q / (4 * y * d)
  let u3 := (x * p ^ 2 - q * d) / p ^ 2
  let v3 := y * s / p ^ 4
  have rNe : r ≠ 0 := rNonzero
  change ((v3 - v2) / (u3 - u2)) ^ 2 - u2 - u3 =
    (x * r ^ 2 - s * q * d) / r ^ 2
  have fourNonzero : (4 : K) ≠ 0 := by
    intro fourZero
    rw [fourZero, zero_mul] at dEq
    exact dNonzero dEq
  have deltaEq : u3 - u2 = -r / (d * p ^ 2) := by
    dsimp [u3, u2, r]
    field_simp [dNonzero, pNonzero]
    ring
  have v2Eq : v2 = q * y / d ^ 2 := by
    dsimp [v2]
    rw [dEq]
    field_simp [yNonzero, fourNonzero]
  have slopeEq : (v3 - v2) / (u3 - u2) =
      y * (q * p ^ 2 / d - s * d / p ^ 2) / r := by
    rw [deltaEq, v2Eq]
    dsimp [v3]
    field_simp [yNonzero, dNonzero, pNonzero, rNe]
    ring
  rw [slopeEq]
  dsimp [u2, u3]
  field_simp [dNonzero, pNonzero, rNe]
  dsimp [r, s]
  rw [qEq, pEq, dEq]
  ring

theorem fifth_chord_eq_division_formula
    {K : Type*} [Field K] (a b x y : K)
    (curve : y ^ 2 = x ^ 3 + a * x + b)
    (twoNonzero : (2 : K) ≠ 0) (yNonzero : y ≠ 0)
    (psi3Nonzero : ((shortCurve a b).Ψ₃).eval x ≠ 0)
    (psi5Nonzero : ((shortCurve a b).preΨ (5 : ℤ)).eval x ≠ 0) :
    let slope2 := (3 * x ^ 2 + a) / (2 * y)
    let u2 := slope2 ^ 2 - 2 * x
    let v2 := slope2 * (x - u2) - y
    let slope3 := (y - v2) / (x - u2)
    let u3 := slope3 ^ 2 - u2 - x
    let v3 := slope3 * (u2 - u3) - v2
    ((v3 - v2) / (u3 - u2)) ^ 2 - u2 - u3 =
      ((shortCurve a b).Φ (5 : ℤ)).eval x /
        ((shortCurve a b).ΨSq (5 : ℤ)).eval x := by
  let W := shortCurve a b
  let n := 3 * x ^ 2 + a
  let d := W.Ψ₂Sq.eval x
  let p := W.Ψ₃.eval x
  let q := W.preΨ₄.eval x
  let r := (W.preΨ (5 : ℤ)).eval x
  let s := (W.preΨ (6 : ℤ)).eval x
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
  have pEq : p = 3 * x * d - n ^ 2 := by
    have h := congrArg (fun f : Polynomial K => f.eval x)
      (classical_psi3_tangent_relation a b)
    simpa [p, d, n] using h
  have qEq : q = 2 * n * p - d ^ 2 := by
    have h := congrArg (fun f : Polynomial K => f.eval x)
      (classical_psi4_tangent_relation a b)
    simpa [q, n, p, d] using h
  have rEq : r = q * d ^ 2 - p ^ 3 := by
    have h := congrArg (fun f : Polynomial K => f.eval x)
      (classical_psi5_identity a b)
    simpa [r, q, d, p] using h
  have sEq : s = p * (r - q ^ 2) := by
    have h := congrArg (fun f : Polynomial K => f.eval x)
      (shortCurve_prePsi_even_host a b 3)
    simp only [Int.reduceMul, Int.reduceSub, Int.reduceAdd,
      WeierstrassCurve.preΨ_one, WeierstrassCurve.preΨ_two,
      WeierstrassCurve.preΨ_three, WeierstrassCurve.preΨ_four,
      Polynomial.eval_mul, Polynomial.eval_pow,
      Polynomial.eval_sub, one_pow, _root_.one_mul] at h
    simpa [s, p, r, q] using h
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
  have v3Eq : v3 = y * s / p ^ 4 := by
    exact Cryptopals.SchoofPsi11TripleY.triple_y_eq_division_formula
      a b x y curve twoNonzero yNonzero psi3Nonzero
  change ((v3 - v2) / (u3 - u2)) ^ 2 - u2 - u3 =
    (W.Φ (5 : ℤ)).eval x / (W.ΨSq (5 : ℤ)).eval x
  rw [u2Eq, v2Eq, u3Eq, v3Eq]
  have algebra := abstract_fifth_x_formula x y n d p q
    yNonzero dNonzero psi3Nonzero (by rw [← rEq]; exact psi5Nonzero)
      dEq pEq qEq
  have polynomial : (W.Φ (5 : ℤ)).eval x /
      (W.ΨSq (5 : ℤ)).eval x =
      (x * r ^ 2 - s * q * d) / r ^ 2 := by
    simp only [WeierstrassCurve.Φ, WeierstrassCurve.ΨSq,
      show ¬Even (5 : ℤ) by decide,
      Int.reduceAdd, Int.reduceSub,
      WeierstrassCurve.preΨ_four,
      ↓reduceIte, Polynomial.eval_sub,
      Polynomial.eval_mul, Polynomial.eval_pow,
      Polynomial.eval_X, _root_.mul_one]
    rfl
  rw [polynomial, sEq, rEq]
  simpa only [r, s] using algebra

end Cryptopals.SchoofPsi11FifthFormula
