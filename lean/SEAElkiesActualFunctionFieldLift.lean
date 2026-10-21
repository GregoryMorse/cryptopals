import SEAElkiesActualZTranscendence
import SEAElkiesActualZCurve
import TauCeti.AlgebraicGeometry.EllipticCurve.Affine.FunctionField.Lift

set_option autoImplicit false

/-! Embed the source curve's function field into the completed Laurent
field at its true invariant parameter. The generic abscissa maps to the
proved source stream; the ordinate maps to its odd companion. -/
namespace Cryptopals.SEAElkiesActualFunctionFieldLift

open QuadraticTwistCount WeierstrassCurve.Affine
open SEAElkiesInvariantXUnit SEAElkiesInvariantCurveEquation
open SEAElkiesActualZCurve SEAElkiesActualZTranscendence
open SEAElkiesActualWpUnit SEAElkiesEvenLaurent

noncomputable def sourceX
    (p d : ℕ) [Fact (Nat.Prime p)] (a b : ZMod p) :
    LaurentSeries (ZMod p) :=
  HahnSeries.single (-2) 1 *
    (invariantXUnit a b (2 * d + 1) (by omega) : LaurentSeries (ZMod p))

noncomputable def sourceY
    (p d : ℕ) [Fact (Nat.Prime p)] (a b : ZMod p) :
    LaurentSeries (ZMod p) :=
  -(HahnSeries.single (-3) 1 *
    (invariantYUnit a b (2 * d + 1) (by omega) : LaurentSeries (ZMod p)))

theorem source_equation
    (p d : ℕ) [Fact (Nat.Prime p)] (a b : ZMod p) :
    (((shortCurve a b)⁄(LaurentSeries (ZMod p))).toAffine).Equation
      (sourceX p d a b) (sourceY p d a b) := by
  rw [WeierstrassCurve.Affine.equation_baseChange_iff]
  simpa [shortCurve, sourceX, sourceY, LaurentSeries.algebraMap_apply]
    using actual_z_coordinates_on_curve p d a b

theorem source_x_transcendental
    (p d : ℕ) [Fact (Nat.Prime p)] (characteristic : 3 < p)
    (a b : ZMod p) :
    Transcendental (ZMod p) (sourceX p d a b) :=
  actual_source_z_x_transcendental p d characteristic a b

noncomputable def sourceFunctionFieldLift
    (p d : ℕ) [Fact (Nat.Prime p)] (characteristic : 3 < p)
    (a b : ZMod p) :
    (shortCurve a b).FunctionField →ₐ[ZMod p] LaurentSeries (ZMod p) :=
  functionFieldLift (source_equation p d a b)
    (source_x_transcendental p d characteristic a b)

theorem sourceFunctionFieldLift_genericX
    (p d : ℕ) [Fact (Nat.Prime p)] (characteristic : 3 < p)
    (a b : ZMod p) :
    sourceFunctionFieldLift p d characteristic a b
        (shortCurve a b).genericX = sourceX p d a b := by
  exact functionFieldLift_genericX _ _

theorem sourceFunctionFieldLift_genericY
    (p d : ℕ) [Fact (Nat.Prime p)] (characteristic : 3 < p)
    (a b : ZMod p) :
    sourceFunctionFieldLift p d characteristic a b
        (shortCurve a b).genericY = sourceY p d a b := by
  exact functionFieldLift_genericY _ _

theorem sourceFunctionFieldLift_polynomial
    (p d : ℕ) [Fact (Nat.Prime p)] (characteristic : 3 < p)
    (a b : ZMod p) (P : Polynomial (ZMod p)) :
    sourceFunctionFieldLift p d characteristic a b
        (Polynomial.aeval (shortCurve a b).genericX P) =
      Polynomial.aeval (sourceX p d a b) P := by
  simpa only [sourceFunctionFieldLift_genericX] using
    (Polynomial.aeval_algHom_apply
      (sourceFunctionFieldLift p d characteristic a b)
      (shortCurve a b).genericX P).symm

theorem sourceFunctionFieldLift_polynomial_even
    (p d : ℕ) [Fact (Nat.Prime p)] (characteristic : 3 < p)
    (a b : ZMod p) (P : Polynomial (ZMod p)) :
    sourceFunctionFieldLift p d characteristic a b
        (Polynomial.aeval (shortCurve a b).genericX P) =
      evenLaurent (ZMod p)
        (Polynomial.aeval
          ((HahnSeries.single (-1) 1 : LaurentSeries (ZMod p)) *
            (actualWpUnit a b (2 * d + 1) (by omega) :
              LaurentSeries (ZMod p))) P) := by
  rw [sourceFunctionFieldLift_polynomial]
  rw [show sourceX p d a b =
      evenLaurent (ZMod p)
        ((HahnSeries.single (-1) 1 : LaurentSeries (ZMod p)) *
          (actualWpUnit a b (2 * d + 1) (by omega) :
            LaurentSeries (ZMod p))) from
      actual_source_z_x_eq_even_laurent p d characteristic a b]
  exact (Polynomial.aeval_algHom_apply (evenLaurent (ZMod p))
    ((HahnSeries.single (-1) 1 : LaurentSeries (ZMod p)) *
      (actualWpUnit a b (2 * d + 1) (by omega) :
        LaurentSeries (ZMod p))) P)

end Cryptopals.SEAElkiesActualFunctionFieldLift
