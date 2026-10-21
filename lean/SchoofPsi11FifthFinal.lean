import SchoofPsi11FifthFormula

/-! The actual fifth multiple has Mathlib's division-polynomial
    x-coordinate on every nonexceptional Ψ₁₁ root. -/
namespace Cryptopals.SchoofPsi11FifthFinal

open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofTorsionFibers

theorem psi11_root_fifth_x_eq_actual_division_formula
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K) [(shortCurve a b).IsElliptic]
    (onCurve : (shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (root : ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
      (11 : ℤ)).eval x = 0) :
    xCoord a b (5 • WeierstrassCurve.Affine.Point.some x y onCurve) =
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).Φ (5 : ℤ)).eval x /
        ((Cryptopals.SchoofTorsionRing.shortCurve a b).ΨSq (5 : ℤ)).eval x := by
  have curve : y ^ 2 = x ^ 3 + a * x + b := by
    have h := onCurve.1
    rw [(shortCurve a b).equation_iff] at h
    simpa [shortCurve] using h
  have yNonzero :=
    Cryptopals.SchoofPsi11Exceptional.psi11_root_nonvertical
      a b x y onCurve root
  have psi3Nonzero :=
    Cryptopals.SchoofPsi11Lower.psi11_root_psi3_nonzero
      a b x y onCurve twoNonzero root
  have psi5Nonzero :=
    Cryptopals.SchoofPsi11Exceptional.psi11_root_psi5_nonzero
      a b x y onCurve twoNonzero root
  have chord := Cryptopals.SchoofPsi11Fifth.psi11_root_fifth_chord_x
    a b x y onCurve twoNonzero root
  have formula := Cryptopals.SchoofPsi11FifthFormula.fifth_chord_eq_division_formula
    a b x y curve twoNonzero yNonzero psi3Nonzero psi5Nonzero
  exact chord.trans formula

end Cryptopals.SchoofPsi11FifthFinal
