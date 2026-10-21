import SchoofPsi17Initial
import SchoofPsi13Exceptional

/-! Classical Ψ₁₇ does not vanish at a vertical point of a smooth short curve. -/
namespace Cryptopals.SchoofPsi17Exceptional

open Cryptopals.SchoofTorsionRing
open Polynomial

set_option maxHeartbeats 0

theorem psi9_at_vertical
    {K : Type*} [Field K] (a b x : K)
    (curve : x ^ 3 + a * x + b = 0) :
    ((shortCurve a b).preΨ (9 : ℤ)).eval x =
      (3 * x ^ 2 + a) ^ 20 := by
  let W := shortCurve a b
  have dEq : W.Ψ₂Sq.eval x = 0 := by
    rw [show W = shortCurve a b by rfl, shortCurve_psi2Squared]
    simp [cubic, curve]
  have pEq : W.Ψ₃.eval x = -(3 * x ^ 2 + a) ^ 2 := by
    have h := congrArg (fun f : Polynomial K => f.eval x)
      (Cryptopals.SchoofPsi5Initial.classical_psi3_tangent_relation a b)
    have relation : W.Ψ₃.eval x =
        3 * x * W.Ψ₂Sq.eval x - (3 * x ^ 2 + a) ^ 2 := by
      simpa [W] using h
    rw [dEq] at relation
    simpa using relation
  have recurrence := congrArg (fun f : Polynomial K => f.eval x)
    (shortCurve_prePsi_odd_host a b 4)
  have h : (W.preΨ (9 : ℤ)).eval x =
      (W.preΨ (6 : ℤ)).eval x * W.preΨ₄.eval x ^ 3 *
        (W.Ψ₂Sq.eval x) ^ 2 -
      W.Ψ₃.eval x * (W.preΨ (5 : ℤ)).eval x ^ 3 := by
    simpa only [W, Int.reduceAdd, Int.reduceMul, Int.reduceSub,
      WeierstrassCurve.preΨ_three, WeierstrassCurve.preΨ_four,
      show Even (4 : ℤ) by decide, ↓reduceIte,
      _root_.mul_one, _root_.one_mul,
      shortCurve_psi2Squared, Polynomial.eval_sub,
      Polynomial.eval_mul, Polynomial.eval_pow] using recurrence
  rw [h, pEq,
    Cryptopals.SchoofPsi11Exceptional.psi5_at_vertical a b x curve,
    dEq]
  ring

theorem psi17_at_vertical
    {K : Type*} [Field K] (a b x : K)
    (curve : x ^ 3 + a * x + b = 0) :
    ((shortCurve a b).preΨ (17 : ℤ)).eval x =
      (3 * x ^ 2 + a) ^ 72 := by
  let W := shortCurve a b
  have dEq : W.Ψ₂Sq.eval x = 0 := by
    rw [show W = shortCurve a b by rfl, shortCurve_psi2Squared]
    simp [cubic, curve]
  have recurrence := congrArg (fun f : Polynomial K => f.eval x)
    (shortCurve_prePsi_odd_host a b 8)
  have h : (W.preΨ (17 : ℤ)).eval x =
      (W.preΨ (10 : ℤ)).eval x *
        (W.preΨ (8 : ℤ)).eval x ^ 3 *
        (W.Ψ₂Sq.eval x) ^ 2 -
      (W.preΨ (7 : ℤ)).eval x *
        (W.preΨ (9 : ℤ)).eval x ^ 3 := by
    simpa only [W, Int.reduceAdd, Int.reduceMul, Int.reduceSub,
      show Even (8 : ℤ) by decide, ↓reduceIte,
      _root_.mul_one, _root_.one_mul,
      shortCurve_psi2Squared, Polynomial.eval_sub,
      Polynomial.eval_mul, Polynomial.eval_pow] using recurrence
  rw [h, Cryptopals.SchoofPsi7Exceptional.psi7_at_vertical a b x curve,
    psi9_at_vertical a b x curve, dEq]
  ring

theorem psi17_root_nonvertical
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular x y)
    (root : ((shortCurve a b).preΨ (17 : ℤ)).eval x = 0) :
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
  rw [psi17_at_vertical a b x curve] at root
  exact (pow_ne_zero 72 tangent) root

end Cryptopals.SchoofPsi17Exceptional
