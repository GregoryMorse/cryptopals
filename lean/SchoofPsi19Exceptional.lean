import SchoofPsi19Initial
import SchoofPsi17Exceptional

/-! The classical nineteenth division polynomial is nonzero at a vertical
point of a smooth short Weierstrass curve. -/
namespace Cryptopals.SchoofPsi19Exceptional

open Cryptopals.SchoofTorsionRing
open Polynomial

theorem psi19_at_vertical
    {K : Type*} [Field K] (a b x : K)
    (curve : x ^ 3 + a * x + b = 0) :
    ((shortCurve a b).preΨ (19 : ℤ)).eval x =
      -(3 * x ^ 2 + a) ^ 90 := by
  let W := shortCurve a b
  have dEq : W.Ψ₂Sq.eval x = 0 := by
    rw [show W = shortCurve a b by rfl, shortCurve_psi2Squared]
    simp [cubic, curve]
  have recurrence := congrArg (fun f : Polynomial K => f.eval x)
    (shortCurve_prePsi_odd_host a b 9)
  have h : (W.preΨ (19 : ℤ)).eval x =
      (W.preΨ (11 : ℤ)).eval x *
        (W.preΨ (9 : ℤ)).eval x ^ 3 -
      (W.preΨ (8 : ℤ)).eval x *
        (W.preΨ (10 : ℤ)).eval x ^ 3 *
        (W.Ψ₂Sq.eval x) ^ 2 := by
    simpa only [W, Int.reduceAdd, Int.reduceMul, Int.reduceSub,
      show ¬ Even (9 : ℤ) by decide, ↓reduceIte,
      _root_.mul_one, _root_.one_mul,
      shortCurve_psi2Squared, Polynomial.eval_sub,
      Polynomial.eval_mul, Polynomial.eval_pow] using recurrence
  rw [h,
    Cryptopals.SchoofPsi11Exceptional.psi11_at_vertical a b x curve,
    Cryptopals.SchoofPsi17Exceptional.psi9_at_vertical a b x curve,
    dEq]
  ring

theorem psi19_root_nonvertical
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular x y)
    (root : ((shortCurve a b).preΨ (19 : ℤ)).eval x = 0) :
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
  rw [psi19_at_vertical a b x curve] at root
  exact (pow_ne_zero 90 tangent) (neg_eq_zero.mp root)

end Cryptopals.SchoofPsi19Exceptional
