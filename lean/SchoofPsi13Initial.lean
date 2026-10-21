import SchoofPsi11Initial

/-! The universal consecutive-multiple cross-product identity for Ψ₁₃. -/
namespace Cryptopals.SchoofPsi13Initial

open Cryptopals.SchoofTorsionRing
open Polynomial

theorem classical_psi13_six_seven_cross
    {K : Type*} [CommRing K] (a b : K) :
    (shortCurve a b).Φ (6 : ℤ) *
        (shortCurve a b).ΨSq (7 : ℤ) -
      (shortCurve a b).Φ (7 : ℤ) *
        (shortCurve a b).ΨSq (6 : ℤ) =
      (shortCurve a b).preΨ (13 : ℤ) := by
  let W := shortCurve a b
  have recurrence := shortCurve_prePsi_odd_host a b 6
  have thirteen : W.preΨ (13 : ℤ) =
      W.preΨ (8 : ℤ) * W.preΨ (6 : ℤ) ^ 3 * W.Ψ₂Sq ^ 2 -
        W.preΨ (5 : ℤ) * W.preΨ (7 : ℤ) ^ 3 := by
    simpa only [W, Int.reduceAdd, Int.reduceMul, Int.reduceSub,
      show Even (6 : ℤ) by decide, ↓reduceIte,
      shortCurve_psi2Squared, _root_.mul_one] using recurrence
  rw [thirteen]
  simp only [WeierstrassCurve.Φ, WeierstrassCurve.ΨSq,
    Int.reduceAdd, Int.reduceSub,
    show Even (6 : ℤ) by decide,
    show ¬ Even (7 : ℤ) by decide,
    ↓reduceIte, _root_.mul_one]
  ring

theorem classical_psi13_root_iff_six_seven_x
    {K : Type*} [Field K] (a b x : K)
    (sixthDenominator :
      ((shortCurve a b).ΨSq (6 : ℤ)).eval x ≠ 0)
    (seventhDenominator :
      ((shortCurve a b).ΨSq (7 : ℤ)).eval x ≠ 0) :
    ((shortCurve a b).preΨ (13 : ℤ)).eval x = 0 ↔
      ((shortCurve a b).Φ (6 : ℤ)).eval x /
          ((shortCurve a b).ΨSq (6 : ℤ)).eval x =
        ((shortCurve a b).Φ (7 : ℤ)).eval x /
          ((shortCurve a b).ΨSq (7 : ℤ)).eval x := by
  rw [div_eq_div_iff sixthDenominator seventhDenominator]
  have cross := congrArg (fun f : Polynomial K => f.eval x)
    (classical_psi13_six_seven_cross a b)
  simp only [Polynomial.eval_sub, Polynomial.eval_mul] at cross ⊢
  rw [← cross, sub_eq_zero]

theorem psi13_root_implies_thirteen_torsion_of_coordinate_formulas
    {K : Type*} [Field K] [DecidableEq K]
    (a b x : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (point : (Cryptopals.QuadraticTwistCount.shortCurve a b).Point)
    (nonzero : point ≠ 0)
    (sixNonzero : 6 • point ≠ 0)
    (sevenNonzero : 7 • point ≠ 0)
    (sixthDenominator : ((shortCurve a b).ΨSq (6 : ℤ)).eval x ≠ 0)
    (seventhDenominator : ((shortCurve a b).ΨSq (7 : ℤ)).eval x ≠ 0)
    (sixthX : Cryptopals.SchoofTorsionFibers.xCoord a b
        (6 • point) =
      ((shortCurve a b).Φ (6 : ℤ)).eval x /
        ((shortCurve a b).ΨSq (6 : ℤ)).eval x)
    (seventhX : Cryptopals.SchoofTorsionFibers.xCoord a b
        (7 • point) =
      ((shortCurve a b).Φ (7 : ℤ)).eval x /
        ((shortCurve a b).ΨSq (7 : ℤ)).eval x)
    (root : ((shortCurve a b).preΨ (13 : ℤ)).eval x = 0) :
    13 • point = 0 := by
  have sameFractions :=
    (classical_psi13_root_iff_six_seven_x a b x
      sixthDenominator seventhDenominator).mp root
  have sameX : Cryptopals.SchoofTorsionFibers.xCoord a b
      (6 • point) =
      Cryptopals.SchoofTorsionFibers.xCoord a b (7 • point) := by
    rw [sixthX, seventhX]
    exact sameFractions
  simpa using
    (Cryptopals.SchoofConsecutiveTorsion.consecutive_same_x_implies_odd_torsion
      a b 6 point nonzero sixNonzero sevenNonzero sameX)

end Cryptopals.SchoofPsi13Initial
