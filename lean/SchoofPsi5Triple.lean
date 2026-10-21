import SchoofPsi5Double

/-! The rational tripling coordinate and division-polynomial identity. -/
namespace Cryptopals.SchoofPsi5Triple

open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofPsi5Double
open Polynomial

private theorem abstract_triple_x_formula
    {K : Type*} [Field K] (x y n d p q : K)
    (twoNonzero : (2 : K) ≠ 0) (yNonzero : y ≠ 0)
    (pNonzero : p ≠ 0)
    (dEq : d = 4 * y ^ 2)
    (pEq : p = 3 * x * d - n ^ 2)
    (qEq : q = 2 * n * p - d ^ 2) :
    let slope := n / (2 * y)
    let doubleX := slope ^ 2 - 2 * x
    let doubleY := slope * (x - doubleX) - y
    ((y - doubleY) / (x - doubleX)) ^ 2 - doubleX - x =
      (x * p ^ 2 - q * d) / p ^ 2 := by
  dsimp
  have fourNonzero : (4 : K) ≠ 0 := by
    have four : (4 : K) = 2 * 2 := by ring
    rw [four]
    exact mul_ne_zero twoNonzero twoNonzero
  have dNonzero : d ≠ 0 := by
    rw [dEq]
    exact mul_ne_zero fourNonzero (pow_ne_zero 2 yNonzero)
  have doubleXEq : (n / (2 * y)) ^ 2 - 2 * x = x - p / d := by
    rw [pEq, dEq]
    field_simp [twoNonzero, yNonzero, fourNonzero]
    ring
  have deltaNonzero : x - ((n / (2 * y)) ^ 2 - 2 * x) ≠ 0 := by
    rw [doubleXEq]
    have cancel : x - (x - p / d) = p / d := by ring
    rw [cancel]
    exact div_ne_zero pNonzero dNonzero
  rw [doubleXEq]
  have cancel : x - (x - p / d) = p / d := by ring
  rw [cancel]
  have chordSlope :
      (y - (n / (2 * y) * (p / d) - y)) / (p / d) =
        2 * y * d / p - n / (2 * y) := by
    field_simp [twoNonzero, yNonzero, pNonzero, dNonzero]
    ring
  rw [chordSlope]
  have slopeSquare :
      (2 * y * d / p - n / (2 * y)) ^ 2 =
        d ^ 3 / p ^ 2 - 2 * n * d / p + n ^ 2 / d := by
    rw [dEq]
    field_simp [twoNonzero, yNonzero, pNonzero, fourNonzero]
    ring
  rw [slopeSquare]
  have nSquare : n ^ 2 / d = 3 * x - p / d := by
    rw [pEq]
    field_simp [dNonzero]
    ring
  rw [nSquare]
  calc
    d ^ 3 / p ^ 2 - 2 * n * d / p + (3 * x - p / d) -
        (x - p / d) - x =
        x + (d ^ 3 - 2 * n * d * p) / p ^ 2 := by
          field_simp [pNonzero, dNonzero]
          ring
    _ = (x * p ^ 2 - q * d) / p ^ 2 := by
      rw [qEq]
      field_simp [pNonzero]
      ring

/-- The nonexceptional tripling chord has the classical third
    multiplication polynomial as its x-coordinate. -/
theorem triple_x_eq_division_formula
    {K : Type*} [Field K] (a b x y : K)
    (curve : y ^ 2 = x ^ 3 + a * x + b)
    (twoNonzero : (2 : K) ≠ 0) (yNonzero : y ≠ 0)
    (psi3Nonzero :
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₃).eval x ≠ 0) :
    let slope := (3 * x ^ 2 + a) / (2 * y)
    let doubleX := slope ^ 2 - 2 * x
    let doubleY := slope * (x - doubleX) - y
    ((y - doubleY) / (x - doubleX)) ^ 2 - doubleX - x =
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).Φ (3 : ℤ)).eval x /
        (((Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₃).eval x) ^ 2 := by
  let W := Cryptopals.SchoofTorsionRing.shortCurve a b
  let d := W.Ψ₂Sq.eval x
  let p := W.Ψ₃.eval x
  let q := W.preΨ₄.eval x
  let n := 3 * x ^ 2 + a
  have dEq : d = 4 * y ^ 2 := by
    dsimp [d, W]
    simp [Cryptopals.SchoofTorsionRing.shortCurve,
      WeierstrassCurve.Ψ₂Sq, WeierstrassCurve.b₂,
      WeierstrassCurve.b₄, WeierstrassCurve.b₆]
    rw [curve]
    ring
  have pEq : p = 3 * x * d - n ^ 2 := by
    have h := congrArg (fun f : Polynomial K => f.eval x)
      (Cryptopals.SchoofPsi5Initial.classical_psi3_tangent_relation a b)
    simpa [p, d, n] using h
  have qEq : q = 2 * n * p - d ^ 2 := by
    have h := congrArg (fun f : Polynomial K => f.eval x)
      (Cryptopals.SchoofPsi5Initial.classical_psi4_tangent_relation a b)
    simpa [q, p, d, n] using h
  have phiEq : (W.Φ (3 : ℤ)).eval x = x * p ^ 2 - q * d := by
    simp only [WeierstrassCurve.Φ_three, Polynomial.eval_sub,
      Polynomial.eval_mul, Polynomial.eval_pow, Polynomial.eval_X]
    rfl
  have result := abstract_triple_x_formula x y n d p q
    twoNonzero yNonzero psi3Nonzero dEq pEq qEq
  dsimp [n, d, p, q] at result
  rw [← phiEq] at result
  exact result

end Cryptopals.SchoofPsi5Triple
