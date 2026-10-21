import SchoofPsi19Formula
import SchoofConsecutiveTorsion

/-! The consecutive-multiple cross-product identity for the nineteenth
division polynomial, and its exact geometric consequence. -/
namespace Cryptopals.SchoofPsi19Initial

open Cryptopals.SchoofTorsionRing
open Polynomial

theorem classical_psi19_nine_ten_cross
    {K : Type*} [CommRing K] (a b : K) :
    (shortCurve a b).Φ (9 : ℤ) *
        (shortCurve a b).ΨSq (10 : ℤ) -
      (shortCurve a b).Φ (10 : ℤ) *
        (shortCurve a b).ΨSq (9 : ℤ) =
      (shortCurve a b).preΨ (19 : ℤ) := by
  let W := shortCurve a b
  have recurrence := shortCurve_prePsi_odd_host a b 9
  have nineteen : W.preΨ (19 : ℤ) =
      W.preΨ (11 : ℤ) * W.preΨ (9 : ℤ) ^ 3 -
        W.preΨ (8 : ℤ) * W.preΨ (10 : ℤ) ^ 3 * W.Ψ₂Sq ^ 2 := by
    simpa only [W, Int.reduceAdd, Int.reduceMul, Int.reduceSub,
      show ¬ Even (9 : ℤ) by decide, ↓reduceIte,
      shortCurve_psi2Squared, _root_.mul_one] using recurrence
  rw [nineteen]
  simp only [WeierstrassCurve.Φ, WeierstrassCurve.ΨSq,
    Int.reduceAdd, Int.reduceSub,
    show ¬ Even (9 : ℤ) by decide,
    show Even (10 : ℤ) by decide,
    ↓reduceIte, _root_.mul_one]
  ring

theorem classical_psi19_root_iff_nine_ten_x
    {K : Type*} [Field K] (a b x : K)
    (ninthDenominator :
      ((shortCurve a b).ΨSq (9 : ℤ)).eval x ≠ 0)
    (tenthDenominator :
      ((shortCurve a b).ΨSq (10 : ℤ)).eval x ≠ 0) :
    ((shortCurve a b).preΨ (19 : ℤ)).eval x = 0 ↔
      ((shortCurve a b).Φ (9 : ℤ)).eval x /
          ((shortCurve a b).ΨSq (9 : ℤ)).eval x =
        ((shortCurve a b).Φ (10 : ℤ)).eval x /
          ((shortCurve a b).ΨSq (10 : ℤ)).eval x := by
  rw [div_eq_div_iff ninthDenominator tenthDenominator]
  have cross := congrArg (fun f : Polynomial K => f.eval x)
    (classical_psi19_nine_ten_cross a b)
  simp only [Polynomial.eval_sub, Polynomial.eval_mul] at cross ⊢
  rw [← cross, sub_eq_zero]

theorem psi19_root_implies_nineteen_torsion_of_coordinate_formulas
    {K : Type*} [Field K] [DecidableEq K]
    (a b x : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (point : (Cryptopals.QuadraticTwistCount.shortCurve a b).Point)
    (nonzero : point ≠ 0)
    (nineNonzero : 9 • point ≠ 0)
    (tenNonzero : 10 • point ≠ 0)
    (ninthDenominator : ((shortCurve a b).ΨSq (9 : ℤ)).eval x ≠ 0)
    (tenthDenominator : ((shortCurve a b).ΨSq (10 : ℤ)).eval x ≠ 0)
    (ninthX : Cryptopals.SchoofTorsionFibers.xCoord a b
        (9 • point) =
      ((shortCurve a b).Φ (9 : ℤ)).eval x /
        ((shortCurve a b).ΨSq (9 : ℤ)).eval x)
    (tenthX : Cryptopals.SchoofTorsionFibers.xCoord a b
        (10 • point) =
      ((shortCurve a b).Φ (10 : ℤ)).eval x /
        ((shortCurve a b).ΨSq (10 : ℤ)).eval x)
    (root : ((shortCurve a b).preΨ (19 : ℤ)).eval x = 0) :
    19 • point = 0 := by
  have sameFractions :=
    (classical_psi19_root_iff_nine_ten_x a b x
      ninthDenominator tenthDenominator).mp root
  have sameX : Cryptopals.SchoofTorsionFibers.xCoord a b
      (9 • point) =
      Cryptopals.SchoofTorsionFibers.xCoord a b (10 • point) := by
    rw [ninthX, tenthX]
    exact sameFractions
  simpa using
    (Cryptopals.SchoofConsecutiveTorsion.consecutive_same_x_implies_odd_torsion
      a b 9 point nonzero nineNonzero tenNonzero sameX)

end Cryptopals.SchoofPsi19Initial
