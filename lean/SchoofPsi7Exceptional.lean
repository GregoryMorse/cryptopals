import SchoofPsi7GroupLaw
import SchoofPsi5GroupLaw

/-! Exceptional-denominator branches of the seventh division polynomial. -/

namespace Cryptopals.SchoofPsi7Exceptional

open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofPsi5Initial
open Cryptopals.SchoofPsi7Initial
open Polynomial

/-- At a vertical curve point, the seventh division polynomial is a
    twelfth power of the tangent numerator, up to sign. -/
theorem psi7_at_vertical
    {K : Type*} [Field K] (a b x : K)
    (curve : x ^ 3 + a * x + b = 0) :
    ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ (7 : ℤ)).eval x =
      -(3 * x ^ 2 + a) ^ 12 := by
  let W := Cryptopals.SchoofTorsionRing.shortCurve a b
  let d := W.Ψ₂Sq.eval x
  let p := W.Ψ₃.eval x
  let q := W.preΨ₄.eval x
  let r := (W.preΨ (5 : ℤ)).eval x
  have dEq : d = 0 := by
    rw [show d = W.Ψ₂Sq.eval x by rfl,
      shortCurve_psi2Squared]
    simp [cubic, curve]
  have pEq : p = 3 * x * d - (3 * x ^ 2 + a) ^ 2 := by
    have h := congrArg (fun f : Polynomial K => f.eval x)
      (classical_psi3_tangent_relation a b)
    simpa [p, d] using h
  have qEq : q = 2 * (3 * x ^ 2 + a) * p - d ^ 2 := by
    have h := congrArg (fun f : Polynomial K => f.eval x)
      (classical_psi4_tangent_relation a b)
    simpa [q, p, d] using h
  have rEq : r = q * d ^ 2 - p ^ 3 := by
    have h := congrArg (fun f : Polynomial K => f.eval x)
      (classical_psi5_identity a b)
    simpa [r, q, d, p] using h
  have sEq : (W.preΨ (7 : ℤ)).eval x =
      r * p ^ 3 - q ^ 3 * d ^ 2 := by
    have h := congrArg (fun f : Polynomial K => f.eval x)
      (classical_psi7_identity a b)
    simpa [r, q, d, p] using h
  rw [sEq, rEq, qEq, pEq, dEq]
  ring

theorem vertical_tangent_nonzero
    {K : Type*} [Field K] [DecidableEq K]
    (a b x : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular x 0) :
    3 * x ^ 2 + a ≠ 0 := by
  have h := ((Cryptopals.QuadraticTwistCount.shortCurve a b).nonsingular_iff'
    x 0).mp onCurve
  have hn : -a + -(3 * x ^ 2) ≠ 0 := by
    simpa [Cryptopals.QuadraticTwistCount.shortCurve] using h.2
  have eq : -a + -(3 * x ^ 2) = -(3 * x ^ 2 + a) := by ring
  rw [eq] at hn
  exact (neg_ne_zero).mp hn

theorem psi7_root_nonvertical
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular x y)
    (root :
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
        (7 : ℤ)).eval x = 0) :
    y ≠ 0 := by
  intro yZero
  subst y
  have curve : x ^ 3 + a * x + b = 0 := by
    have h := onCurve.1
    rw [(Cryptopals.QuadraticTwistCount.shortCurve a b).equation_iff] at h
    simpa [Cryptopals.QuadraticTwistCount.shortCurve] using h.symm
  have tangent := vertical_tangent_nonzero a b x onCurve
  rw [psi7_at_vertical a b x curve] at root
  exact (pow_ne_zero 12 tangent) (neg_eq_zero.mp root)

theorem psi2_nonzero_of_nonvertical
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K)
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0) (yNonzero : y ≠ 0) :
    ((Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₂Sq).eval x ≠ 0 := by
  have curve : y ^ 2 = x ^ 3 + a * x + b := by
    have h := onCurve.1
    rw [(Cryptopals.QuadraticTwistCount.shortCurve a b).equation_iff] at h
    simpa [Cryptopals.QuadraticTwistCount.shortCurve] using h
  have value :
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₂Sq).eval x =
        4 * y ^ 2 := by
    calc
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₂Sq).eval x =
          4 * (x ^ 3 + a * x + b) := by
        rw [shortCurve_psi2Squared]
        simp [cubic]
      _ = 4 * y ^ 2 := by rw [← curve]
  rw [value]
  have four : (4 : K) = 2 * 2 := by ring
  rw [four]
  exact mul_ne_zero (mul_ne_zero twoNonzero twoNonzero)
    (pow_ne_zero 2 yNonzero)

/-- A seventh-division root cannot also be a third-division root unless
    it is a fourth-division root. -/
theorem psi7_psi3_root_implies_psi4_root
    {K : Type*} [Field K] (a b x : K)
    (psi2Nonzero :
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₂Sq).eval x ≠ 0)
    (psi7Zero :
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
        (7 : ℤ)).eval x = 0)
    (psi3Zero :
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₃).eval x = 0) :
    ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ₄).eval x = 0 := by
  have h := congrArg (fun f : Polynomial K => f.eval x)
    (classical_psi7_identity a b)
  simp only [Polynomial.eval_sub, Polynomial.eval_mul,
    Polynomial.eval_pow] at h
  rw [psi7Zero, psi3Zero] at h
  have productZero :
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ₄).eval x ^ 3 *
        ((Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₂Sq).eval x ^ 2 = 0 := by
    simpa using h.symm
  have psi4CubedZero := (mul_eq_zero.mp productZero).resolve_right
    (pow_ne_zero 2 psi2Nonzero)
  by_contra psi4Nonzero
  exact (pow_ne_zero 3 psi4Nonzero) psi4CubedZero

theorem psi3_psi4_not_both_zero
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0) (yNonzero : y ≠ 0)
    (psi3Zero :
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₃).eval x = 0)
    (psi4Zero :
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ₄).eval x = 0) :
    False := by
  let point : (Cryptopals.QuadraticTwistCount.shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y onCurve
  have hostRoot :
      (Cryptopals.SchoofTorsionRing.hostPsi3 a b).eval x = 0 := by
    rwa [Cryptopals.SchoofTorsionRing.hostPsi3_eq_classical]
  have threeZero : 3 • point = 0 :=
    Cryptopals.SchoofProjectiveGroup.three_torsion_of_hostPsi3_root
      a b x y onCurve twoNonzero yNonzero hostRoot
  have fourZero : 4 • point = 0 := by
    apply Cryptopals.SchoofPsi7GroupLaw.psi4_zero_implies_four_torsion
      a b x y onCurve twoNonzero yNonzero
    simpa [Cryptopals.QuadraticTwistCount.shortCurve,
      Cryptopals.SchoofTorsionRing.shortCurve] using psi4Zero
  have pointZero : point = 0 := by
    rw [show (4 : ℕ) = 3 + 1 by decide, add_nsmul,
      threeZero] at fourZero
    simp at fourZero
  exact (WeierstrassCurve.Affine.Point.some_ne_zero onCurve) pointZero

theorem psi7_root_psi3_nonzero
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (root :
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
        (7 : ℤ)).eval x = 0) :
    ((Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₃).eval x ≠ 0 := by
  intro psi3Zero
  have yNonzero := psi7_root_nonvertical a b x y onCurve root
  have psi2Nonzero := psi2_nonzero_of_nonvertical a b x y onCurve
    twoNonzero yNonzero
  have psi4Zero := psi7_psi3_root_implies_psi4_root a b x
    psi2Nonzero root psi3Zero
  exact psi3_psi4_not_both_zero a b x y onCurve
    twoNonzero yNonzero psi3Zero psi4Zero

theorem psi7_psi4_root_implies_psi5_root
    {K : Type*} [Field K] (a b x : K)
    (psi3Nonzero :
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₃).eval x ≠ 0)
    (psi7Zero :
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
        (7 : ℤ)).eval x = 0)
    (psi4Zero :
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ₄).eval x = 0) :
    ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
      (5 : ℤ)).eval x = 0 := by
  have h := congrArg (fun f : Polynomial K => f.eval x)
    (classical_psi7_identity a b)
  simp only [Polynomial.eval_sub, Polynomial.eval_mul,
    Polynomial.eval_pow] at h
  rw [psi7Zero, psi4Zero] at h
  have productZero :
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
        (5 : ℤ)).eval x *
          ((Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₃).eval x ^ 3 = 0 := by
    simpa using h.symm
  exact (mul_eq_zero.mp productZero).resolve_right
    (pow_ne_zero 3 psi3Nonzero)

theorem psi4_psi5_not_both_zero
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0) (yNonzero : y ≠ 0)
    (psi3Nonzero :
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₃).eval x ≠ 0)
    (psi4Zero :
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ₄).eval x = 0)
    (psi5Zero :
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
        (5 : ℤ)).eval x = 0) : False := by
  let point : (Cryptopals.QuadraticTwistCount.shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y onCurve
  have fourZero : 4 • point = 0 := by
    apply Cryptopals.SchoofPsi7GroupLaw.psi4_zero_implies_four_torsion
      a b x y onCurve twoNonzero yNonzero
    simpa [Cryptopals.QuadraticTwistCount.shortCurve,
      Cryptopals.SchoofTorsionRing.shortCurve] using psi4Zero
  have fiveZero : 5 • point = 0 :=
    Cryptopals.SchoofPsi5GroupLaw.psi5_root_implies_five_torsion
      a b x y onCurve twoNonzero yNonzero psi3Nonzero psi5Zero
  have pointZero : point = 0 := by
    rw [show (5 : ℕ) = 4 + 1 by decide, add_nsmul,
      fourZero] at fiveZero
    simp at fiveZero
  exact (WeierstrassCurve.Affine.Point.some_ne_zero onCurve) pointZero

theorem psi7_root_psi4_nonzero
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (root :
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
        (7 : ℤ)).eval x = 0) :
    ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ₄).eval x ≠ 0 := by
  intro psi4Zero
  have yNonzero := psi7_root_nonvertical a b x y onCurve root
  have psi3Nonzero := psi7_root_psi3_nonzero a b x y onCurve
    twoNonzero root
  have psi5Zero := psi7_psi4_root_implies_psi5_root
    a b x psi3Nonzero root psi4Zero
  exact psi4_psi5_not_both_zero a b x y onCurve twoNonzero
    yNonzero psi3Nonzero psi4Zero psi5Zero

/-- Complete seventh division-polynomial law for finite points of every
    elliptic short-Weierstrass curve over a field of characteristic ≠ 2.
    All lower-denominator exceptions are discharged by the recurrence,
    nonsingularity, and the actual three-, four-, and five-torsion laws. -/
theorem psi7_root_iff_seven_torsion
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0) :
    ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
      (7 : ℤ)).eval x = 0 ↔
      7 • WeierstrassCurve.Affine.Point.some x y onCurve = 0 := by
  constructor
  · intro root
    have yNonzero := psi7_root_nonvertical a b x y onCurve root
    have psi3Nonzero := psi7_root_psi3_nonzero a b x y onCurve
      twoNonzero root
    have psi4Nonzero := psi7_root_psi4_nonzero a b x y onCurve
      twoNonzero root
    apply Cryptopals.SchoofPsi7GroupLaw.psi7_root_implies_seven_torsion
      a b x y onCurve twoNonzero yNonzero
    · simpa [Cryptopals.QuadraticTwistCount.shortCurve,
        Cryptopals.SchoofTorsionRing.shortCurve] using psi3Nonzero
    · simpa [Cryptopals.QuadraticTwistCount.shortCurve,
        Cryptopals.SchoofTorsionRing.shortCurve] using psi4Nonzero
    · simpa [Cryptopals.QuadraticTwistCount.shortCurve,
        Cryptopals.SchoofTorsionRing.shortCurve] using root
  · intro torsion
    have root :=
      Cryptopals.SchoofPsi7GroupLaw.seven_torsion_implies_psi7_root
        a b x y onCurve twoNonzero torsion
    simpa [Cryptopals.QuadraticTwistCount.shortCurve,
      Cryptopals.SchoofTorsionRing.shortCurve] using root

end Cryptopals.SchoofPsi7Exceptional
