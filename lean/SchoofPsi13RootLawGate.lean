import SchoofPsi13SixthFinal
import SchoofPsi13Initial
import SchoofPsi13Exceptional
import SchoofPsi7GroupLaw

/-! The only outstanding geometric ingredient for the Ψ₁₃ root law is
    identifying the actual 7P x-coordinate with its classical fraction.
    All exceptional denominators and the actual 6P formula are discharged. -/
namespace Cryptopals.SchoofPsi13RootLawGate

open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofTorsionFibers

theorem psi13_root_implies_thirteen_torsion_of_seventh_formula
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K) [(shortCurve a b).IsElliptic]
    (onCurve : (shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (root : ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
      (13 : ℤ)).eval x = 0)
    (seventhDenominator :
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).ΨSq
        (7 : ℤ)).eval x ≠ 0)
    (seventhX : xCoord a b
      (7 • WeierstrassCurve.Affine.Point.some x y onCurve) =
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).Φ
        (7 : ℤ)).eval x /
        ((Cryptopals.SchoofTorsionRing.shortCurve a b).ΨSq
          (7 : ℤ)).eval x) :
    13 • WeierstrassCurve.Affine.Point.some x y onCurve = 0 := by
  let P : (shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y onCurve
  have pNonzero : P ≠ 0 := by simp [P]
  obtain ⟨_, _, _, _, _, sixNonzero, _⟩ :=
    Cryptopals.SchoofPsi13Sixth.psi13_root_sixth_affine
      a b x y onCurve twoNonzero root
  have sevenNonzero : 7 • P ≠ 0 := by
    intro sevenZero
    have psi7Root :=
      Cryptopals.SchoofPsi7GroupLaw.seven_torsion_implies_psi7_root
        a b x y onCurve twoNonzero sevenZero
    have classical7 :
        ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
          (7 : ℤ)).eval x = 0 := by
      simpa [Cryptopals.QuadraticTwistCount.shortCurve,
        Cryptopals.SchoofTorsionRing.shortCurve] using psi7Root
    have denominatorZero :
        ((Cryptopals.SchoofTorsionRing.shortCurve a b).ΨSq
          (7 : ℤ)).eval x = 0 := by
      simp only [WeierstrassCurve.ΨSq,
        show ¬ Even (7 : ℤ) by decide,
        ↓reduceIte, Polynomial.eval_pow, _root_.mul_one]
      rw [classical7]
      simp
    exact seventhDenominator denominatorZero
  have sixthDenominator :=
    Cryptopals.SchoofPsi13Exceptional.psi13_root_six_denominator_nonzero
      a b x y onCurve twoNonzero root
  have sixthX :=
    Cryptopals.SchoofPsi13SixthFinal.psi13_root_sixth_x_eq_actual_division_formula
      a b x y onCurve twoNonzero root
  exact Cryptopals.SchoofPsi13Initial.psi13_root_implies_thirteen_torsion_of_coordinate_formulas
    a b x P pNonzero sixNonzero sevenNonzero
    sixthDenominator seventhDenominator sixthX seventhX root

end Cryptopals.SchoofPsi13RootLawGate
