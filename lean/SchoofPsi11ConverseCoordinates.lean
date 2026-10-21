import SchoofPsi11ConverseFifth

/-! Division-polynomial coordinates of the actual fifth and sixth multiples
    for nonzero eleven-torsion points. -/
namespace Cryptopals.SchoofPsi11ConverseCoordinates

open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofProjectiveGroup
open Cryptopals.SchoofTorsionFibers

theorem eleven_torsion_fifth_x
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K) [(shortCurve a b).IsElliptic]
    (onCurve : (shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (torsion :
      11 • WeierstrassCurve.Affine.Point.some x y onCurve = 0) :
    xCoord a b (5 • WeierstrassCurve.Affine.Point.some x y onCurve) =
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).Φ (5 : ℤ)).eval x /
        ((Cryptopals.SchoofTorsionRing.shortCurve a b).ΨSq (5 : ℤ)).eval x := by
  have curve : y ^ 2 = x ^ 3 + a * x + b := by
    have h := onCurve.1
    rw [(shortCurve a b).equation_iff] at h
    simpa [shortCurve] using h
  have yNonzero :=
    Cryptopals.SchoofPsi11ConverseLower.eleven_torsion_nonvertical
      a b x y onCurve torsion
  have psi3Nonzero :=
    Cryptopals.SchoofPsi11ConverseLower.eleven_torsion_psi3_nonzero
      a b x y onCurve twoNonzero torsion
  have psi5Nonzero :=
    Cryptopals.SchoofPsi11ConverseLower.eleven_torsion_psi5_nonzero
      a b x y onCurve twoNonzero torsion
  have chord :=
    Cryptopals.SchoofPsi11ConverseFifth.eleven_torsion_fifth_chord_x
      a b x y onCurve twoNonzero torsion
  have formula :=
    Cryptopals.SchoofPsi11FifthFormula.fifth_chord_eq_division_formula
      a b x y curve twoNonzero yNonzero psi3Nonzero psi5Nonzero
  exact chord.trans formula

theorem eleven_torsion_sixth_x
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K) [(shortCurve a b).IsElliptic]
    (onCurve : (shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (torsion :
      11 • WeierstrassCurve.Affine.Point.some x y onCurve = 0) :
    xCoord a b (6 • WeierstrassCurve.Affine.Point.some x y onCurve) =
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).Φ (6 : ℤ)).eval x /
        ((Cryptopals.SchoofTorsionRing.shortCurve a b).ΨSq (6 : ℤ)).eval x := by
  let P : (shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y onCurve
  have curve : y ^ 2 = x ^ 3 + a * x + b := by
    have h := onCurve.1
    rw [(shortCurve a b).equation_iff] at h
    simpa [shortCurve] using h
  have yNonzero :=
    Cryptopals.SchoofPsi11ConverseLower.eleven_torsion_nonvertical
      a b x y onCurve torsion
  have psi3Nonzero :=
    Cryptopals.SchoofPsi11ConverseLower.eleven_torsion_psi3_nonzero
      a b x y onCurve twoNonzero torsion
  have psi6Nonzero :=
    Cryptopals.SchoofPsi11ConverseTriple.eleven_torsion_psi6_nonzero
      a b x y onCurve twoNonzero torsion
  obtain ⟨u, v, tripleOnCurve, triplePoint, uEq, vEq⟩ :=
    Cryptopals.SchoofPsi11ConverseTriple.triple_ordinate_of_lower_denominators
        a b x y onCurve twoNonzero yNonzero psi3Nonzero
  have vNonzero : v ≠ 0 := by
    rw [vEq]
    exact div_ne_zero (mul_ne_zero yNonzero psi6Nonzero)
      (pow_ne_zero 4 psi3Nonzero)
  let u6 := ((3 * u ^ 2 + a) / (2 * v)) ^ 2 - 2 * u
  let v6 := (3 * u ^ 2 + a) / (2 * v) * (u - u6) - v
  have sixthAffine : groupAffine a b (6 • P) = some (u6, v6) := by
    have six : 6 • P = (3 • P) + (3 • P) := by
      rw [show (6 : ℕ) = 3 + 3 by decide, add_nsmul]
    rw [six, triplePoint]
    exact group_double_nonvertical a b u v tripleOnCurve
      twoNonzero vNonzero
  have sixthX : xCoord a b (6 • P) = u6 := by
    simp [xCoord, pointX, sixthAffine]
  have formula :=
    Cryptopals.SchoofPsi11SixthFormula.sixth_double_eq_division_formula
      a b x y curve twoNonzero yNonzero psi3Nonzero psi6Nonzero
  rw [sixthX]
  dsimp [u6]
  rw [uEq, vEq]
  exact formula

end Cryptopals.SchoofPsi11ConverseCoordinates
