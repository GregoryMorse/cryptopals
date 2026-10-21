import SEAElkiesRawFormalEquation
import SEAElkiesRawDifferentialAlgebra
import Mathlib.RingTheory.LaurentSeries

set_option autoImplicit false

/-! Map the actual TauCeti raw formal solution into the Laurent field.
The resulting coordinates lie on the actual short Weierstrass equation.
This establishes the source curve at the raw parameter before its finite
invariant-parameter change. -/
namespace Cryptopals.SEAElkiesRawLaurentCurve

open SEAElkiesRawFormalEquation SEAElkiesRawDifferentialAlgebra

noncomputable def rawS (F : Type*) [Field F] : LaurentSeries F :=
  HahnSeries.single 1 1

noncomputable def rawU {F : Type*} [Field F] (a b : F) : LaurentSeries F :=
  ((shortFormalCurve a b).formalU : LaurentSeries F)

theorem raw_unit_equation
    {F : Type*} [Field F] (a b : F) :
    rawU a b = 1 + HahnSeries.C a * rawS F ^ 4 * rawU a b ^ 2 +
      HahnSeries.C b * rawS F ^ 6 * rawU a b ^ 3 := by
  have eq := short_formal_u_equation a b
  dsimp only at eq
  have mapped := congrArg (fun q : PowerSeries F => (q : LaurentSeries F)) eq
  simpa [rawU, rawS, PowerSeries.coe_add, PowerSeries.coe_mul,
    PowerSeries.coe_pow, PowerSeries.coe_C, PowerSeries.coe_X] using mapped

theorem raw_s_nonzero {F : Type*} [Field F] : rawS F ≠ 0 := by
  simp [rawS]

theorem raw_u_nonzero {F : Type*} [Field F] (a b : F) : rawU a b ≠ 0 := by
  intro hz
  have h := congrArg (fun q : LaurentSeries F => q.coeff 0) hz
  simp [rawU, PowerSeries.coeff_coe] at h

theorem raw_laurent_coordinates_on_curve
    {F : Type*} [Field F] (a b : F) :
    (-1 / (rawS F ^ 3 * rawU a b)) ^ 2 =
      (1 / (rawS F ^ 2 * rawU a b)) ^ 3 +
        HahnSeries.C a * (1 / (rawS F ^ 2 * rawU a b)) + HahnSeries.C b := by
  exact raw_coordinates_satisfy_short_curve
    (HahnSeries.C a) (HahnSeries.C b) (rawS F) (rawU a b)
    raw_s_nonzero (raw_u_nonzero a b) (raw_unit_equation a b)

theorem raw_laurent_parameter_identity
    {F : Type*} [Field F] (a b : F) :
    -(1 / (rawS F ^ 2 * rawU a b)) /
        (-1 / (rawS F ^ 3 * rawU a b)) = rawS F := by
  have hs := raw_s_nonzero (F := F)
  have hu := raw_u_nonzero a b
  field_simp [hs, hu]

theorem raw_laurent_w_identity
    {F : Type*} [Field F] (a b : F) :
    -1 / (-1 / (rawS F ^ 3 * rawU a b)) =
      rawS F ^ 3 * rawU a b := by
  have hs := raw_s_nonzero (F := F)
  have hu := raw_u_nonzero a b
  field_simp [hs, hu]

end Cryptopals.SEAElkiesRawLaurentCurve
