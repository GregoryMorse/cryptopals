import SchoofPsi13Initial
import SchoofPsi11Exceptional

/-! A classical Ψ₁₃ root cannot be a vertical point on a smooth curve. -/
namespace Cryptopals.SchoofPsi13Exceptional

open Cryptopals.SchoofTorsionRing
open Polynomial

set_option maxHeartbeats 0

theorem psi13_at_vertical
    {K : Type*} [Field K] (a b x : K)
    (curve : x ^ 3 + a * x + b = 0) :
    ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ (13 : ℤ)).eval x =
      (3 * x ^ 2 + a) ^ 42 := by
  let W := Cryptopals.SchoofTorsionRing.shortCurve a b
  have dEq : W.Ψ₂Sq.eval x = 0 := by
    rw [show W = Cryptopals.SchoofTorsionRing.shortCurve a b by rfl,
      shortCurve_psi2Squared]
    simp [cubic, curve]
  have recurrence := congrArg (fun f : Polynomial K => f.eval x)
    (shortCurve_prePsi_odd_host a b 6)
  have h : (W.preΨ (13 : ℤ)).eval x =
      (W.preΨ (8 : ℤ)).eval x * (W.preΨ (6 : ℤ)).eval x ^ 3 *
        (W.Ψ₂Sq.eval x) ^ 2 -
      (W.preΨ (5 : ℤ)).eval x * (W.preΨ (7 : ℤ)).eval x ^ 3 := by
    simpa only [W, Int.reduceAdd, Int.reduceMul, Int.reduceSub,
      show Even (6 : ℤ) by decide, ↓reduceIte,
      shortCurve_psi2Squared, Polynomial.eval_sub,
      Polynomial.eval_mul, Polynomial.eval_pow,
      Polynomial.eval_one, _root_.mul_one] using recurrence
  rw [h,
    Cryptopals.SchoofPsi11Exceptional.psi5_at_vertical a b x curve,
    Cryptopals.SchoofPsi7Exceptional.psi7_at_vertical a b x curve,
    dEq]
  ring

theorem psi13_root_nonvertical
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular x y)
    (root : ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
      (13 : ℤ)).eval x = 0) :
    y ≠ 0 := by
  intro yZero
  subst y
  have curve : x ^ 3 + a * x + b = 0 := by
    have h := onCurve.1
    rw [(Cryptopals.QuadraticTwistCount.shortCurve a b).equation_iff] at h
    simpa [Cryptopals.QuadraticTwistCount.shortCurve] using h.symm
  have tangent :=
    Cryptopals.SchoofPsi7Exceptional.vertical_tangent_nonzero
      a b x onCurve
  rw [psi13_at_vertical a b x curve] at root
  exact (pow_ne_zero 42 tangent) root

theorem psi5_root_psi6_nonzero
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (fiveRoot :
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ (5 : ℤ)).eval x = 0) :
    ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ (6 : ℤ)).eval x ≠ 0 := by
  let W := Cryptopals.SchoofTorsionRing.shortCurve a b
  have threeNonzero :=
    Cryptopals.SchoofPsi11Exceptional.psi5_root_psi3_nonzero
      a b x y onCurve twoNonzero fiveRoot
  have fourNonzero :=
    Cryptopals.SchoofPsi11Exceptional.psi5_root_psi4_nonzero
      a b x y onCurve twoNonzero fiveRoot
  have h6 := congrArg (fun f : Polynomial K => f.eval x)
    (shortCurve_prePsi_even_host a b 3)
  have sixFormula : (W.preΨ (6 : ℤ)).eval x =
      W.Ψ₃.eval x *
        ((W.preΨ (5 : ℤ)).eval x - W.preΨ₄.eval x ^ 2) := by
    simpa only [W, Int.reduceMul, Int.reduceSub, Int.reduceAdd,
      WeierstrassCurve.preΨ_one, WeierstrassCurve.preΨ_two,
      WeierstrassCurve.preΨ_three, WeierstrassCurve.preΨ_four,
      Polynomial.eval_mul, Polynomial.eval_pow,
      Polynomial.eval_sub, one_pow, _root_.one_mul] using h6
  rw [sixFormula, fiveRoot]
  simpa only [zero_sub] using
    (mul_ne_zero threeNonzero
      (neg_ne_zero.mpr (pow_ne_zero 2 fourNonzero)))

theorem psi13_root_psi6_nonzero
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (root :
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ (13 : ℤ)).eval x = 0) :
    ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ (6 : ℤ)).eval x ≠ 0 := by
  let W := Cryptopals.SchoofTorsionRing.shortCurve a b
  intro sixRoot
  have h13 := congrArg (fun f : Polynomial K => f.eval x)
    (shortCurve_prePsi_odd_host a b 6)
  have productZero : (W.preΨ (5 : ℤ)).eval x *
      (W.preΨ (7 : ℤ)).eval x ^ 3 = 0 := by
    simp only [Int.reduceMul, Int.reduceSub, Int.reduceAdd,
      show Even (6 : ℤ) by decide,
      ↓reduceIte, Polynomial.eval_mul, Polynomial.eval_pow,
      Polynomial.eval_sub,
      _root_.mul_one] at h13
    rw [root, sixRoot] at h13
    simpa [W] using h13.symm
  rcases mul_eq_zero.mp productZero with fiveRoot | sevenPowerZero
  · exact (psi5_root_psi6_nonzero a b x y onCurve
      twoNonzero fiveRoot) sixRoot
  · have sevenRoot : (W.preΨ (7 : ℤ)).eval x = 0 := by
      by_contra nonzero
      exact (pow_ne_zero 3 nonzero) sevenPowerZero
    exact (Cryptopals.SchoofPsi11Exceptional.psi7_root_psi6_nonzero
      a b x y onCurve twoNonzero sevenRoot) sixRoot

theorem psi13_root_six_denominator_nonzero
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (root :
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ (13 : ℤ)).eval x = 0) :
    ((Cryptopals.SchoofTorsionRing.shortCurve a b).ΨSq (6 : ℤ)).eval x ≠ 0 := by
  have yNonzero := psi13_root_nonvertical a b x y onCurve root
  have dNonzero :=
    Cryptopals.SchoofPsi7Exceptional.psi2_nonzero_of_nonvertical
      a b x y onCurve twoNonzero yNonzero
  have sixNonzero :=
    psi13_root_psi6_nonzero a b x y onCurve twoNonzero root
  simpa only [WeierstrassCurve.ΨSq,
      show Even (6 : ℤ) by decide,
      ↓reduceIte, Polynomial.eval_mul, Polynomial.eval_pow] using
    mul_ne_zero (pow_ne_zero 2 sixNonzero) dNonzero

theorem psi13_root_psi3_nonzero
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (root :
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ (13 : ℤ)).eval x = 0) :
    ((Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₃).eval x ≠ 0 := by
  let W := Cryptopals.SchoofTorsionRing.shortCurve a b
  have sixNonzero :=
    psi13_root_psi6_nonzero a b x y onCurve twoNonzero root
  intro threeRoot
  have h6 := congrArg (fun f : Polynomial K => f.eval x)
    (shortCurve_prePsi_even_host a b 3)
  simp only [Int.reduceMul, Int.reduceSub, Int.reduceAdd,
    WeierstrassCurve.preΨ_one, WeierstrassCurve.preΨ_two,
    WeierstrassCurve.preΨ_three, WeierstrassCurve.preΨ_four,
    Polynomial.eval_mul, Polynomial.eval_pow,
    Polynomial.eval_sub, one_pow, _root_.one_mul] at h6
  have sixZero : (W.preΨ (6 : ℤ)).eval x = 0 := by
    simpa [W, threeRoot] using h6
  exact sixNonzero sixZero

end Cryptopals.SchoofPsi13Exceptional
