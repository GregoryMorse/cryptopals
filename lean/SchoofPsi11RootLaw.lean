import SchoofPsi11FifthFinal
import SchoofPsi11SixthFinal
import SchoofPsi11Initial

/-! A root of the eleventh division polynomial is genuine eleven-torsion.
    Both fifth and sixth coordinates are proved from the actual group law. -/
namespace Cryptopals.SchoofPsi11RootLaw

open Cryptopals.QuadraticTwistCount

theorem psi11_root_implies_eleven_torsion
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K) [(shortCurve a b).IsElliptic]
    (onCurve : (shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (root : ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
      (11 : ℤ)).eval x = 0) :
    11 • WeierstrassCurve.Affine.Point.some x y onCurve = 0 := by
  let P : (shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y onCurve
  have pNonzero : P ≠ 0 := by simp [P]
  have fiveNonzero :=
    Cryptopals.SchoofPsi11Initial.psi11_root_fifth_point_nonzero
      a b x y onCurve twoNonzero root
  obtain ⟨_, _, _, _, _, sixNonzero, _⟩ :=
    Cryptopals.SchoofPsi11Sixth.psi11_root_sixth_affine
      a b x y onCurve twoNonzero root
  obtain ⟨fifthDenominator, sixthDenominator⟩ :=
    Cryptopals.SchoofPsi11Initial.psi11_root_five_six_denominators
      a b x y onCurve twoNonzero root
  have fifthX :=
    Cryptopals.SchoofPsi11FifthFinal.psi11_root_fifth_x_eq_actual_division_formula
      a b x y onCurve twoNonzero root
  have sixthX :=
    Cryptopals.SchoofPsi11SixthFinal.psi11_root_sixth_x_eq_actual_division_formula
      a b x y onCurve twoNonzero root
  exact Cryptopals.SchoofPsi11Initial.psi11_root_implies_eleven_torsion_of_coordinate_formulas
      a b x P pNonzero fiveNonzero sixNonzero
      fifthDenominator sixthDenominator fifthX sixthX root

/-- Over an algebraic closure, each eleventh-division root supplies an
    actual nonidentity eleven-torsion point with that x-coordinate. -/
theorem psi11_root_lifts_to_eleven_torsion
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    (a b x : K) [(shortCurve a b).IsElliptic]
    (twoNonzero : (2 : K) ≠ 0)
    (root : ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
      (11 : ℤ)).eval x = 0) :
    ∃ point : (shortCurve a b).Point,
      point ≠ 0 ∧ 11 • point = 0 ∧
        Cryptopals.SchoofTorsionFibers.xCoord a b point = x := by
  obtain ⟨y, square⟩ :=
    IsAlgClosed.exists_pow_nat_eq (x ^ 3 + a * x + b) (by decide : 0 < 2)
  have onCurve : (shortCurve a b).Nonsingular x y := by
    apply (shortCurve a b).equation_iff_nonsingular.mp
    rw [(shortCurve a b).equation_iff]
    simpa [shortCurve] using square
  let P : (shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y onCurve
  refine ⟨P, ?_, ?_, ?_⟩
  · simp [P]
  · exact psi11_root_implies_eleven_torsion
      a b x y onCurve twoNonzero root
  · simp [P, Cryptopals.SchoofTorsionFibers.xCoord,
      Cryptopals.SchoofTorsionFibers.pointX,
      Cryptopals.SchoofProjectiveGroup.groupAffine]

end Cryptopals.SchoofPsi11RootLaw
