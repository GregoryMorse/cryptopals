import SchoofPsi11Sixth

/-! Algebraic doubling identity for the sixth multiplication coordinate. -/
namespace Cryptopals.SchoofPsi11SixthFormula

set_option maxRecDepth 8192
set_option maxHeartbeats 1000000

open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofPsi5Initial
open Cryptopals.SchoofPsi7Initial
open Polynomial

theorem abstract_sixth_x_formula
    {K : Type*} [Field K] (a x y n d p q : K)
    (yNonzero : y ≠ 0) (dNonzero : d ≠ 0)
    (pNonzero : p ≠ 0)
    (sNonzero : p * ((q * d ^ 2 - p ^ 3) - q ^ 2) ≠ 0)
    (dEq : d = 4 * y ^ 2)
    (nEq : n = 3 * x ^ 2 + a)
    (pEq : p = 3 * x * d - n ^ 2)
    (qEq : q = 2 * n * p - d ^ 2) :
    let r := q * d ^ 2 - p ^ 3
    let s := p * (r - q ^ 2)
    let t := r * p ^ 3 - q ^ 3 * d ^ 2
    let u3 := (x * p ^ 2 - q * d) / p ^ 2
    let v3 := y * s / p ^ 4
    ((3 * u3 ^ 2 + a) / (2 * v3)) ^ 2 - 2 * u3 =
      (x * s ^ 2 * d - t * r) / (s ^ 2 * d) := by
  let r := q * d ^ 2 - p ^ 3
  let s := p * (r - q ^ 2)
  let t := r * p ^ 3 - q ^ 3 * d ^ 2
  let u3 := (x * p ^ 2 - q * d) / p ^ 2
  let v3 := y * s / p ^ 4
  change ((3 * u3 ^ 2 + a) / (2 * v3)) ^ 2 - 2 * u3 =
    (x * s ^ 2 * d - t * r) / (s ^ 2 * d)
  have sNe : s ≠ 0 := sNonzero
  have fourNonzero : (4 : K) ≠ 0 := by
    intro fourZero
    rw [fourZero, zero_mul] at dEq
    exact dNonzero dEq
  have twoNonzero : (2 : K) ≠ 0 := by
    intro twoZero
    have four : (4 : K) = 2 * 2 := by ring
    rw [four, twoZero, zero_mul] at fourNonzero
    exact fourNonzero rfl
  have v3Nonzero : v3 ≠ 0 := by
    dsimp [v3]
    exact div_ne_zero (mul_ne_zero yNonzero sNe)
      (pow_ne_zero 4 pNonzero)
  have slopeEq : (3 * u3 ^ 2 + a) / (2 * v3) =
      (3 * (x * p ^ 2 - q * d) ^ 2 + a * p ^ 4) /
        (2 * y * s) := by
    dsimp [u3, v3]
    field_simp [twoNonzero, yNonzero, pNonzero, sNe]
  rw [slopeEq]
  dsimp [u3]
  field_simp [twoNonzero, yNonzero, dNonzero, pNonzero, sNe]
  dsimp [r, s, t]
  have aEq : a = n - 3 * x ^ 2 := by
    linear_combination -nEq
  rw [aEq, qEq, pEq, dEq]
  ring

theorem sixth_double_eq_division_formula
    {K : Type*} [Field K] (a b x y : K)
    (curve : y ^ 2 = x ^ 3 + a * x + b)
    (twoNonzero : (2 : K) ≠ 0) (yNonzero : y ≠ 0)
    (psi3Nonzero : ((shortCurve a b).Ψ₃).eval x ≠ 0)
    (psi6Nonzero : ((shortCurve a b).preΨ (6 : ℤ)).eval x ≠ 0) :
    let u3 := ((shortCurve a b).Φ (3 : ℤ)).eval x /
      ((shortCurve a b).ΨSq (3 : ℤ)).eval x
    let v3 := y * ((shortCurve a b).preΨ (6 : ℤ)).eval x /
      ((shortCurve a b).Ψ₃).eval x ^ 4
    ((3 * u3 ^ 2 + a) / (2 * v3)) ^ 2 - 2 * u3 =
      ((shortCurve a b).Φ (6 : ℤ)).eval x /
        ((shortCurve a b).ΨSq (6 : ℤ)).eval x := by
  let W := shortCurve a b
  let n := 3 * x ^ 2 + a
  let d := W.Ψ₂Sq.eval x
  let p := W.Ψ₃.eval x
  let q := W.preΨ₄.eval x
  let r := (W.preΨ (5 : ℤ)).eval x
  let s := (W.preΨ (6 : ℤ)).eval x
  let t := (W.preΨ (7 : ℤ)).eval x
  let u3 := (W.Φ (3 : ℤ)).eval x / (W.ΨSq (3 : ℤ)).eval x
  let v3 := y * s / p ^ 4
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
  have tEq : t = r * p ^ 3 - q ^ 3 * d ^ 2 := by
    have h := congrArg (fun f : Polynomial K => f.eval x)
      (classical_psi7_identity a b)
    simpa [t, r, p, q, d] using h
  have u3Eq : u3 = (x * p ^ 2 - q * d) / p ^ 2 := by
    dsimp [u3]
    rw [WeierstrassCurve.Φ_three, WeierstrassCurve.ΨSq_three]
    simp only [Polynomial.eval_sub, Polynomial.eval_mul,
      Polynomial.eval_pow, Polynomial.eval_X]
    rfl
  have algebra := abstract_sixth_x_formula a x y n d p q
    yNonzero dNonzero psi3Nonzero
      (by rw [← rEq, ← sEq]; exact psi6Nonzero)
      dEq rfl pEq qEq
  have polynomial : (W.Φ (6 : ℤ)).eval x /
      (W.ΨSq (6 : ℤ)).eval x =
      (x * s ^ 2 * d - t * r) / (s ^ 2 * d) := by
    simp only [WeierstrassCurve.Φ, WeierstrassCurve.ΨSq,
      show Even (6 : ℤ) by decide,
      Int.reduceAdd, Int.reduceSub,
      ↓reduceIte, Polynomial.eval_sub,
      Polynomial.eval_mul, Polynomial.eval_pow,
      Polynomial.eval_X, _root_.mul_one]
    ring
  change ((3 * u3 ^ 2 + a) / (2 * v3)) ^ 2 - 2 * u3 =
    (W.Φ (6 : ℤ)).eval x / (W.ΨSq (6 : ℤ)).eval x
  dsimp [v3]
  rw [u3Eq, polynomial, tEq, sEq, rEq]
  simpa only [r, s, t] using algebra

end Cryptopals.SchoofPsi11SixthFormula
