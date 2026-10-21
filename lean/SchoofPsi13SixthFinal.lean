import SchoofPsi13Sixth
import SchoofPsi11SixthFormula

/-! The geometric sixth multiple agrees with the classical division-polynomial
    x-coordinate at every thirteenth-division root. -/
namespace Cryptopals.SchoofPsi13SixthFinal

open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofTorsionFibers

theorem psi13_root_sixth_x_eq_actual_division_formula
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K) [(shortCurve a b).IsElliptic]
    (onCurve : (shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (root : ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
      (13 : ℤ)).eval x = 0) :
    xCoord a b (6 • WeierstrassCurve.Affine.Point.some x y onCurve) =
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).Φ (6 : ℤ)).eval x /
        ((Cryptopals.SchoofTorsionRing.shortCurve a b).ΨSq (6 : ℤ)).eval x := by
  obtain ⟨u, v, uEq, vEq, _, _, sixthX⟩ :=
    Cryptopals.SchoofPsi13Sixth.psi13_root_sixth_affine
      a b x y onCurve twoNonzero root
  have curve : y ^ 2 = x ^ 3 + a * x + b := by
    have h := onCurve.1
    rw [(shortCurve a b).equation_iff] at h
    simpa [shortCurve] using h
  have yNonzero :=
    Cryptopals.SchoofPsi13Exceptional.psi13_root_nonvertical
      a b x y onCurve root
  have psi3Nonzero :=
    Cryptopals.SchoofPsi13Exceptional.psi13_root_psi3_nonzero
      a b x y onCurve twoNonzero root
  have psi6Nonzero :=
    Cryptopals.SchoofPsi13Exceptional.psi13_root_psi6_nonzero
      a b x y onCurve twoNonzero root
  have formula :=
    Cryptopals.SchoofPsi11SixthFormula.sixth_double_eq_division_formula
      a b x y curve twoNonzero yNonzero psi3Nonzero psi6Nonzero
  rw [sixthX, uEq, vEq]
  exact formula

end Cryptopals.SchoofPsi13SixthFinal
