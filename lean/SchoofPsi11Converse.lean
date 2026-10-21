import SchoofPsi11ConverseCoordinates

/-! Every nonidentity eleven-torsion point is a root of the classical
    eleventh division polynomial. -/
namespace Cryptopals.SchoofPsi11Converse

open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofTorsionFibers

theorem eleven_torsion_implies_psi11_root
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K) [(shortCurve a b).IsElliptic]
    (onCurve : (shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (torsion :
      11 • WeierstrassCurve.Affine.Point.some x y onCurve = 0) :
    ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
      (11 : ℤ)).eval x = 0 := by
  let W := Cryptopals.SchoofTorsionRing.shortCurve a b
  let P : (shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y onCurve
  have yNonzero :=
    Cryptopals.SchoofPsi11ConverseLower.eleven_torsion_nonvertical
      a b x y onCurve torsion
  have psi2Nonzero :=
    Cryptopals.SchoofPsi7Exceptional.psi2_nonzero_of_nonvertical
      a b x y onCurve twoNonzero yNonzero
  have psi5Nonzero :=
    Cryptopals.SchoofPsi11ConverseLower.eleven_torsion_psi5_nonzero
      a b x y onCurve twoNonzero torsion
  have psi6Nonzero :=
    Cryptopals.SchoofPsi11ConverseTriple.eleven_torsion_psi6_nonzero
      a b x y onCurve twoNonzero torsion
  have fifthDenominator : (W.ΨSq (5 : ℤ)).eval x ≠ 0 := by
    simpa only [WeierstrassCurve.ΨSq,
      show ¬Even (5 : ℤ) by decide,
      ↓reduceIte, Polynomial.eval_mul, Polynomial.eval_pow,
      Polynomial.eval_one, _root_.mul_one] using
      pow_ne_zero 2 psi5Nonzero
  have sixthDenominator : (W.ΨSq (6 : ℤ)).eval x ≠ 0 := by
    simpa only [WeierstrassCurve.ΨSq,
      show Even (6 : ℤ) by decide,
      ↓reduceIte, Polynomial.eval_mul, Polynomial.eval_pow] using
      mul_ne_zero (pow_ne_zero 2 psi6Nonzero) psi2Nonzero
  have fifthX :=
    Cryptopals.SchoofPsi11ConverseCoordinates.eleven_torsion_fifth_x
      a b x y onCurve twoNonzero torsion
  have sixthX :=
    Cryptopals.SchoofPsi11ConverseCoordinates.eleven_torsion_sixth_x
      a b x y onCurve twoNonzero torsion
  have negSix : (6 • P : (shortCurve a b).Point) =
      - (5 • P : (shortCurve a b).Point) := by
    have sum : 5 • P + 6 • P = 0 := by
      simpa only [← add_nsmul,
        show (5 : ℕ) + 6 = 11 by decide] using torsion
    exact eq_neg_of_add_eq_zero_right sum
  have sameX : xCoord a b (5 • P) = xCoord a b (6 • P) := by
    rw [negSix, xCoord_neg]
  have sameFractions : (W.Φ (5 : ℤ)).eval x /
      (W.ΨSq (5 : ℤ)).eval x =
      (W.Φ (6 : ℤ)).eval x /
        (W.ΨSq (6 : ℤ)).eval x := by
    rw [← fifthX, ← sixthX]
    exact sameX
  exact (Cryptopals.SchoofPsi11Initial.classical_psi11_root_iff_five_six_x
    a b x fifthDenominator sixthDenominator).mpr sameFractions

end Cryptopals.SchoofPsi11Converse
