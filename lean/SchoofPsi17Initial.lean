import SchoofPsi13Initial

/-! The universal consecutive-multiple cross-product identity for Ψ₁₇.
    It reduces the geometric root law to the x-coordinate formulas for
    the actual eighth and ninth multiples of a point. -/
namespace Cryptopals.SchoofPsi17Initial

open Cryptopals.SchoofTorsionRing
open Polynomial

theorem classical_psi17_eight_nine_cross
    {K : Type*} [CommRing K] (a b : K) :
    (shortCurve a b).Φ (8 : ℤ) *
        (shortCurve a b).ΨSq (9 : ℤ) -
      (shortCurve a b).Φ (9 : ℤ) *
        (shortCurve a b).ΨSq (8 : ℤ) =
      (shortCurve a b).preΨ (17 : ℤ) := by
  let W := shortCurve a b
  have recurrence := shortCurve_prePsi_odd_host a b 8
  have seventeen : W.preΨ (17 : ℤ) =
      W.preΨ (10 : ℤ) * W.preΨ (8 : ℤ) ^ 3 * W.Ψ₂Sq ^ 2 -
        W.preΨ (7 : ℤ) * W.preΨ (9 : ℤ) ^ 3 := by
    simpa only [W, Int.reduceAdd, Int.reduceMul, Int.reduceSub,
      show Even (8 : ℤ) by decide, ↓reduceIte,
      shortCurve_psi2Squared, _root_.mul_one] using recurrence
  rw [seventeen]
  simp only [WeierstrassCurve.Φ, WeierstrassCurve.ΨSq,
    Int.reduceAdd, Int.reduceSub,
    show Even (8 : ℤ) by decide,
    show ¬ Even (9 : ℤ) by decide,
    ↓reduceIte, _root_.mul_one]
  ring

theorem classical_psi17_root_iff_eight_nine_x
    {K : Type*} [Field K] (a b x : K)
    (eighthDenominator :
      ((shortCurve a b).ΨSq (8 : ℤ)).eval x ≠ 0)
    (ninthDenominator :
      ((shortCurve a b).ΨSq (9 : ℤ)).eval x ≠ 0) :
    ((shortCurve a b).preΨ (17 : ℤ)).eval x = 0 ↔
      ((shortCurve a b).Φ (8 : ℤ)).eval x /
          ((shortCurve a b).ΨSq (8 : ℤ)).eval x =
        ((shortCurve a b).Φ (9 : ℤ)).eval x /
          ((shortCurve a b).ΨSq (9 : ℤ)).eval x := by
  rw [div_eq_div_iff eighthDenominator ninthDenominator]
  have cross := congrArg (fun f : Polynomial K => f.eval x)
    (classical_psi17_eight_nine_cross a b)
  simp only [Polynomial.eval_sub, Polynomial.eval_mul] at cross ⊢
  rw [← cross, sub_eq_zero]

theorem psi17_root_implies_seventeen_torsion_of_coordinate_formulas
    {K : Type*} [Field K] [DecidableEq K]
    (a b x : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (point : (Cryptopals.QuadraticTwistCount.shortCurve a b).Point)
    (nonzero : point ≠ 0)
    (eightNonzero : 8 • point ≠ 0)
    (nineNonzero : 9 • point ≠ 0)
    (eighthDenominator : ((shortCurve a b).ΨSq (8 : ℤ)).eval x ≠ 0)
    (ninthDenominator : ((shortCurve a b).ΨSq (9 : ℤ)).eval x ≠ 0)
    (eighthX : Cryptopals.SchoofTorsionFibers.xCoord a b
        (8 • point) =
      ((shortCurve a b).Φ (8 : ℤ)).eval x /
        ((shortCurve a b).ΨSq (8 : ℤ)).eval x)
    (ninthX : Cryptopals.SchoofTorsionFibers.xCoord a b
        (9 • point) =
      ((shortCurve a b).Φ (9 : ℤ)).eval x /
        ((shortCurve a b).ΨSq (9 : ℤ)).eval x)
    (root : ((shortCurve a b).preΨ (17 : ℤ)).eval x = 0) :
    17 • point = 0 := by
  have sameFractions :=
    (classical_psi17_root_iff_eight_nine_x a b x
      eighthDenominator ninthDenominator).mp root
  have sameX : Cryptopals.SchoofTorsionFibers.xCoord a b
      (8 • point) =
      Cryptopals.SchoofTorsionFibers.xCoord a b (9 • point) := by
    rw [eighthX, ninthX]
    exact sameFractions
  simpa using
    (Cryptopals.SchoofConsecutiveTorsion.consecutive_same_x_implies_odd_torsion
      a b 8 point nonzero eightNonzero nineNonzero sameX)

end Cryptopals.SchoofPsi17Initial
