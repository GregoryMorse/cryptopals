import SEAElkiesInvariantCurveEquation
import Mathlib.Tactic

set_option autoImplicit false

/-! Exact derivative ingredients for the actual reparameterized short curve:
the x-unit derivative, inverse-parameter derivative, and transported raw
invariant-density identity. The final bounded differential and host
coefficient recurrence are separate remaining obligations. -/
namespace Cryptopals.SEAElkiesInvariantDerivative

open SEAElkiesInvariantXUnit SEAElkiesFiniteInvariantParameter
open SEAElkiesRawFormalEquation

theorem normalized_differential_algebra
    {F : Type*} [Field F] (z v w vp up q qd : F)
    (hv : v ≠ 0) (hw : w ≠ 0) (h2 : (2 : F) ≠ 0)
    (hq : q = z * v) (hqd : qd = v + z * vp) :
    z * (-2 * v⁻¹ ^ 3 * vp * w⁻¹ -
        v⁻¹ ^ 2 * w⁻¹ ^ 2 * up * qd) -
      2 * v⁻¹ ^ 2 * w⁻¹ =
      -2 * (v⁻¹ ^ 3 * w⁻¹) *
        (1 + q * up / (2 * w)) * qd := by
  rw [hq, hqd]
  field_simp [hv, hw, h2]
  ring

theorem derivative_invariant_x_unit
    {F : Type*} [Field F] (a b : F) (limit : ℕ)
    (positive : 1 ≤ limit) :
    let Q := inverseFiniteParameter a b limit positive
    let V := parameterUnit a b limit positive
    let U := (shortFormalCurve a b).formalU
    let W := PowerSeries.subst Q U
    PowerSeries.derivative (invariantXUnit a b limit positive) =
      -(PowerSeries.C (2 : F) * V⁻¹ ^ 3 *
          PowerSeries.derivative V * W⁻¹) -
        V⁻¹ ^ 2 * W⁻¹ ^ 2 *
          PowerSeries.subst Q (PowerSeries.derivative U) *
            PowerSeries.derivative Q := by
  dsimp only
  let Q := inverseFiniteParameter a b limit positive
  let V := parameterUnit a b limit positive
  let U := (shortFormalCurve a b).formalU
  let W := PowerSeries.subst Q U
  have hq0 : PowerSeries.constantCoeff Q = 0 := by
    simp [Q, inverseFiniteParameter]
  have hq : PowerSeries.HasSubst Q :=
    PowerSeries.HasSubst.of_constantCoeff_zero' hq0
  change PowerSeries.derivative (V⁻¹ ^ 2 * W⁻¹) = _
  rw [PowerSeries.derivative.leibniz,
    PowerSeries.derivative_pow,
    PowerSeries.derivative_inv',
    PowerSeries.derivative_inv',
    PowerSeries.derivative_subst hq]
  simp only [smul_eq_mul, map_ofNat]
  ring

theorem inverse_parameter_derivative
    {F : Type*} [Field F] (a b : F) (limit : ℕ)
    (positive : 1 ≤ limit) :
    let Q := inverseFiniteParameter a b limit positive
    let V := parameterUnit a b limit positive
    PowerSeries.derivative Q =
      V + PowerSeries.X * PowerSeries.derivative V := by
  dsimp only
  have hQ := inverse_parameter_eq_X_mul_unit a b limit positive
  have hd := congrArg PowerSeries.derivative hQ
  rw [PowerSeries.derivative.leibniz, PowerSeries.derivative_X] at hd
  simpa only [one_smul, smul_eq_mul, mul_one, add_comm] using hd

theorem substituted_density_identity
    {F : Type*} [Field F] (a b : F) (limit : ℕ)
    (h2 : (2 : F) ≠ 0) (positive : 1 ≤ limit) :
    let Q := inverseFiniteParameter a b limit positive
    let U := (shortFormalCurve a b).formalU
    let W := PowerSeries.subst Q U
    (PowerSeries.C (2 : F) * W) *
      PowerSeries.subst Q (SEAElkiesRawInvariantDensity.rawDensity a b) =
      PowerSeries.C (2 : F) * W +
        Q * PowerSeries.subst Q (PowerSeries.derivative U) := by
  dsimp only
  let Q := inverseFiniteParameter a b limit positive
  have hq0 : PowerSeries.constantCoeff Q = 0 := by
    simp [Q, inverseFiniteParameter]
  have hq : PowerSeries.HasSubst Q :=
    PowerSeries.HasSubst.of_constantCoeff_zero' hq0
  have raw := SEAElkiesRawInvariantDensity.raw_density_identity a b h2
  dsimp only at raw
  have mapped := congrArg (PowerSeries.subst Q) raw
  simp only [PowerSeries.subst_add hq, PowerSeries.subst_mul hq,
    PowerSeries.subst_C,
    PowerSeries.subst_X (R := F) (S := F) (a := Q) hq] at mapped
  simpa only [Q, PowerSeries.C_apply] using mapped

end Cryptopals.SEAElkiesInvariantDerivative
