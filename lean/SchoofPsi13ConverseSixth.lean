import SchoofPsi13ConverseTriple
import SchoofPsi11SixthFormula

/-! The actual sixth multiple of a nonzero 13-torsion point has the
    classical sixth division-polynomial x-coordinate. -/
namespace Cryptopals.SchoofPsi13ConverseSixth

open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofProjectiveGroup
open Cryptopals.SchoofTorsionFibers

theorem thirteen_torsion_sixth_x
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K) [(shortCurve a b).IsElliptic]
    (onCurve : (shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (killed : 13 • WeierstrassCurve.Affine.Point.some x y onCurve = 0) :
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
    Cryptopals.SchoofPsi13ConverseLower.thirteen_torsion_nonvertical
      a b x y onCurve killed
  have psi3Nonzero :=
    Cryptopals.SchoofPsi13ConverseLower.thirteen_torsion_psi3_nonzero
      a b x y onCurve twoNonzero killed
  have psi6Nonzero :=
    Cryptopals.SchoofPsi13ConverseTriple.thirteen_torsion_psi6_nonzero
      a b x y onCurve twoNonzero killed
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

end Cryptopals.SchoofPsi13ConverseSixth
