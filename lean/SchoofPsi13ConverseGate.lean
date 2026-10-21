import SchoofPsi13ConverseSixth
import SchoofPsi13Initial

/-! The last converse-direction identity is isolated: an actual seventh
    x-coordinate formula on nonzero 13-torsion implies Psi-13 vanishing. -/
namespace Cryptopals.SchoofPsi13ConverseGate

open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofTorsionFibers

theorem thirteen_torsion_implies_psi13_root_of_seventh_formula
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K) [(shortCurve a b).IsElliptic]
    (onCurve : (shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (killed : 13 • WeierstrassCurve.Affine.Point.some x y onCurve = 0)
    (seventhX : xCoord a b
      (7 • WeierstrassCurve.Affine.Point.some x y onCurve) =
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).Φ
        (7 : ℤ)).eval x /
        ((Cryptopals.SchoofTorsionRing.shortCurve a b).ΨSq
          (7 : ℤ)).eval x) :
    ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
      (13 : ℤ)).eval x = 0 := by
  let W := Cryptopals.SchoofTorsionRing.shortCurve a b
  let P : (shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y onCurve
  have yNonzero :=
    Cryptopals.SchoofPsi13ConverseLower.thirteen_torsion_nonvertical
      a b x y onCurve killed
  have psi6Nonzero :=
    Cryptopals.SchoofPsi13ConverseTriple.thirteen_torsion_psi6_nonzero
      a b x y onCurve twoNonzero killed
  have psi7Nonzero :=
    Cryptopals.SchoofPsi13ConverseLower.thirteen_torsion_psi7_nonzero
      a b x y onCurve twoNonzero killed
  have psi2Nonzero :=
    Cryptopals.SchoofPsi7Exceptional.psi2_nonzero_of_nonvertical
      a b x y onCurve twoNonzero yNonzero
  have sixthDenominator : (W.ΨSq (6 : ℤ)).eval x ≠ 0 := by
    simpa only [WeierstrassCurve.ΨSq,
      show Even (6 : ℤ) by decide,
      ↓reduceIte, Polynomial.eval_mul, Polynomial.eval_pow] using
      mul_ne_zero (pow_ne_zero 2 psi6Nonzero) psi2Nonzero
  have seventhDenominator : (W.ΨSq (7 : ℤ)).eval x ≠ 0 := by
    simpa only [WeierstrassCurve.ΨSq,
      show ¬ Even (7 : ℤ) by decide,
      ↓reduceIte, Polynomial.eval_pow, Polynomial.eval_one,
      _root_.mul_one] using pow_ne_zero 2 psi7Nonzero
  have sixthX :=
    Cryptopals.SchoofPsi13ConverseSixth.thirteen_torsion_sixth_x
      a b x y onCurve twoNonzero killed
  have negSeven : (7 • P : (shortCurve a b).Point) = -(6 • P) := by
    have sum : 6 • P + 7 • P = 0 := by
      simpa only [← add_nsmul,
        show (6 : ℕ) + 7 = 13 by decide] using killed
    exact eq_neg_of_add_eq_zero_right sum
  have sameX : xCoord a b (6 • P) = xCoord a b (7 • P) := by
    rw [negSeven, xCoord_neg]
  apply (Cryptopals.SchoofPsi13Initial.classical_psi13_root_iff_six_seven_x
    a b x sixthDenominator seventhDenominator).mpr
  rw [← sixthX, ← seventhX]
  exact sameX

end Cryptopals.SchoofPsi13ConverseGate
