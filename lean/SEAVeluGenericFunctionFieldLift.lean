import SEAVeluGenericZTranscendence
import SEAElkiesActualZCurve
import TauCeti.AlgebraicGeometry.EllipticCurve.Affine.FunctionField.Lift

set_option autoImplicit false

/-! A source-curve function-field lift into its invariant-parameter Laurent
completion over an arbitrary field of characteristic different from two.
The same construction previously existed only over `ZMod p`. -/
namespace Cryptopals.SEAVeluGenericFunctionFieldLift

open QuadraticTwistCount WeierstrassCurve.Affine
open SEAElkiesInvariantXUnit SEAElkiesInvariantCurveEquation
open SEAElkiesActualZCurve SEAVeluGenericZTranscendence

variable {F : Type*} [Field F]

noncomputable def sourceX (a b : F) (limit : Nat)
    (positive : 1 ≤ limit) : LaurentSeries F :=
  HahnSeries.single (-2) 1 *
    (invariantXUnit a b limit positive : LaurentSeries F)

noncomputable def sourceY (a b : F) (limit : Nat)
    (positive : 1 ≤ limit) : LaurentSeries F :=
  -(HahnSeries.single (-3) 1 *
    (invariantYUnit a b limit positive : LaurentSeries F))

theorem generic_z_coordinates_on_curve
    (a b : F) (limit : Nat) (positive : 1 ≤ limit) :
    (sourceY a b limit positive) ^ 2 =
      (sourceX a b limit positive) ^ 3 +
        HahnSeries.C a * sourceX a b limit positive + HahnSeries.C b := by
  have equation := actual_invariant_power_series_curve a b limit positive
  dsimp only at equation
  have mapped := congrArg
    (fun q : PowerSeries F => (q : LaurentSeries F)) equation
  have normalized :
      (invariantYUnit a b limit positive : LaurentSeries F) ^ 2 =
      (invariantXUnit a b limit positive : LaurentSeries F) ^ 3 +
        HahnSeries.C a *
          (HahnSeries.single 1 1 : LaurentSeries F) ^ 4 *
          (invariantXUnit a b limit positive : LaurentSeries F) +
        HahnSeries.C b *
          (HahnSeries.single 1 1 : LaurentSeries F) ^ 6 := by
    simpa only [PowerSeries.coe_add, PowerSeries.coe_mul,
      PowerSeries.coe_pow, PowerSeries.coe_C, PowerSeries.coe_X] using mapped
  exact normalized_z_coordinates_on_curve a b _ _ normalized

theorem source_equation (a b : F) (limit : Nat)
    (positive : 1 ≤ limit) :
    (((shortCurve a b)⁄(LaurentSeries F)).toAffine).Equation
      (sourceX a b limit positive) (sourceY a b limit positive) := by
  rw [WeierstrassCurve.Affine.equation_baseChange_iff]
  simpa [shortCurve, sourceX, sourceY, LaurentSeries.algebraMap_apply]
    using generic_z_coordinates_on_curve a b limit positive

theorem source_x_transcendental (a b : F) (limit : Nat)
    (twoNonzero : (2 : F) ≠ 0) (positive : 1 ≤ limit) :
    Transcendental F (sourceX a b limit positive) :=
  generic_source_z_x_transcendental a b limit twoNonzero positive

noncomputable def sourceFunctionFieldLift
    (a b : F) (limit : Nat)
    (twoNonzero : (2 : F) ≠ 0) (positive : 1 ≤ limit) :
    (shortCurve a b).FunctionField →ₐ[F] LaurentSeries F :=
  functionFieldLift (source_equation a b limit positive)
    (source_x_transcendental a b limit twoNonzero positive)

theorem sourceFunctionFieldLift_genericX
    (a b : F) (limit : Nat)
    (twoNonzero : (2 : F) ≠ 0) (positive : 1 ≤ limit) :
    sourceFunctionFieldLift a b limit twoNonzero positive
      (shortCurve a b).genericX = sourceX a b limit positive := by
  exact functionFieldLift_genericX _ _

theorem sourceFunctionFieldLift_genericY
    (a b : F) (limit : Nat)
    (twoNonzero : (2 : F) ≠ 0) (positive : 1 ≤ limit) :
    sourceFunctionFieldLift a b limit twoNonzero positive
      (shortCurve a b).genericY = sourceY a b limit positive := by
  exact functionFieldLift_genericY _ _

theorem sourceFunctionFieldLift_polynomial
    (a b : F) (limit : Nat)
    (twoNonzero : (2 : F) ≠ 0) (positive : 1 ≤ limit)
    (P : Polynomial F) :
    sourceFunctionFieldLift a b limit twoNonzero positive
      (Polynomial.aeval (shortCurve a b).genericX P) =
        Polynomial.aeval (sourceX a b limit positive) P := by
  simpa only [sourceFunctionFieldLift_genericX] using
    (Polynomial.aeval_algHom_apply
      (sourceFunctionFieldLift a b limit twoNonzero positive)
      (shortCurve a b).genericX P).symm

end Cryptopals.SEAVeluGenericFunctionFieldLift
