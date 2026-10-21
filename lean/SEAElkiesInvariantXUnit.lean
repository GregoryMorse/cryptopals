import SEAElkiesFiniteParameterParity
import Mathlib.RingTheory.PowerSeries.Inverse

set_option autoImplicit false

/-! The unit factor of the inverse invariant parameter. The raw x-coordinate
is `s⁻²u(s)⁻¹`; after `s=Q(z)=z V(z)`, its pole-cleared unit is
`V(z)⁻² u(Q(z))⁻¹`. -/
namespace Cryptopals.SEAElkiesInvariantXUnit

open SEAElkiesFiniteInvariantParameter SEAElkiesFiniteParameterParity
open SEAElkiesRawFormalEquation

noncomputable def parameterUnit
    {F : Type*} [Field F] (a b : F) (limit : ℕ)
    (positive : 1 ≤ limit) : PowerSeries F :=
  PowerSeries.mk fun n => PowerSeries.coeff (n + 1)
    (inverseFiniteParameter a b limit positive)

theorem inverse_parameter_eq_X_mul_unit
    {F : Type*} [Field F] (a b : F) (limit : ℕ)
    (positive : 1 ≤ limit) :
    inverseFiniteParameter a b limit positive =
      PowerSeries.X * parameterUnit a b limit positive := by
  have h := PowerSeries.eq_X_mul_shift_add_const
    (inverseFiniteParameter a b limit positive)
  have h0 : PowerSeries.constantCoeff
      (inverseFiniteParameter a b limit positive) = 0 := by
    simp [inverseFiniteParameter]
  rw [h0] at h
  simpa [parameterUnit] using h

theorem parameter_unit_constant
    {F : Type*} [Field F] (a b : F) (limit : ℕ)
    (positive : 1 ≤ limit) :
    PowerSeries.constantCoeff (parameterUnit a b limit positive) = 1 := by
  simp [parameterUnit, inverseFiniteParameter,
    finite_parameter_linear a b limit positive]

theorem parameter_unit_even
    {F : Type*} [Field F] (a b : F) (limit : ℕ)
    (h2 : (2 : F) ≠ 0) (positive : 1 ≤ limit) :
    PowerSeries.rescale (-1 : F) (parameterUnit a b limit positive) =
      parameterUnit a b limit positive := by
  have hodd := inverse_parameter_odd a b limit h2 positive
  rw [inverse_parameter_eq_X_mul_unit a b limit positive] at hodd
  rw [map_mul, PowerSeries.rescale_neg_one_X] at hodd
  have shifted : PowerSeries.X *
      PowerSeries.rescale (-1 : F) (parameterUnit a b limit positive) =
        PowerSeries.X * parameterUnit a b limit positive := by
    calc
      _ = -((-PowerSeries.X) *
          PowerSeries.rescale (-1 : F) (parameterUnit a b limit positive)) := by ring
      _ = _ := by rw [hodd]; ring
  exact PowerSeries.X_mul_injective shifted

noncomputable def invariantXUnit
    {F : Type*} [Field F] (a b : F) (limit : ℕ)
    (positive : 1 ≤ limit) : PowerSeries F :=
  let Q := inverseFiniteParameter a b limit positive
  (parameterUnit a b limit positive)⁻¹ ^ 2 *
    (PowerSeries.subst Q (shortFormalCurve a b).formalU)⁻¹

theorem inverse_even
    {F : Type*} [Field F] (V : PowerSeries F)
    (hconstant : PowerSeries.constantCoeff V ≠ 0)
    (heven : PowerSeries.rescale (-1 : F) V = V) :
    PowerSeries.rescale (-1 : F) V⁻¹ = V⁻¹ := by
  have hmul := congrArg (PowerSeries.rescale (-1 : F))
    (PowerSeries.mul_inv_cancel V hconstant)
  rw [map_mul, map_one, heven] at hmul
  calc
    PowerSeries.rescale (-1 : F) V⁻¹ =
        (V⁻¹ * V) * PowerSeries.rescale (-1 : F) V⁻¹ := by
          rw [PowerSeries.inv_mul_cancel V hconstant, one_mul]
    _ = V⁻¹ := by rw [mul_assoc, hmul, mul_one]

theorem invariant_x_unit_constant
    {F : Type*} [Field F] (a b : F) (limit : ℕ)
    (positive : 1 ≤ limit) :
    PowerSeries.constantCoeff (invariantXUnit a b limit positive) = 1 := by
  let Q := inverseFiniteParameter a b limit positive
  have hQ0 : PowerSeries.constantCoeff Q = 0 := by
    simp [Q, inverseFiniteParameter]
  have hU0 : PowerSeries.constantCoeff
      (PowerSeries.subst Q (shortFormalCurve a b).formalU) = 1 := by
    rw [PowerSeries.constantCoeff_eq]
    simpa using (PowerSeries.constantCoeff_subst_of_constantCoeff_zero
      hQ0 (shortFormalCurve a b).formalU)
  change PowerSeries.constantCoeff
    ((parameterUnit a b limit positive)⁻¹ ^ 2 *
      (PowerSeries.subst Q (shortFormalCurve a b).formalU)⁻¹) = 1
  simp [parameter_unit_constant a b limit positive, hU0]

theorem invariant_x_unit_even
    {F : Type*} [Field F] (a b : F) (limit : ℕ)
    (h2 : (2 : F) ≠ 0) (positive : 1 ≤ limit) :
    PowerSeries.rescale (-1 : F) (invariantXUnit a b limit positive) =
      invariantXUnit a b limit positive := by
  let Q := inverseFiniteParameter a b limit positive
  let V := parameterUnit a b limit positive
  let U := PowerSeries.subst Q (shortFormalCurve a b).formalU
  have hv0 : PowerSeries.constantCoeff V ≠ 0 := by
    rw [parameter_unit_constant a b limit positive]
    exact one_ne_zero
  have hv : PowerSeries.rescale (-1 : F) V = V :=
    parameter_unit_even a b limit h2 positive
  have hu0 : PowerSeries.constantCoeff U ≠ 0 := by
    have hq0 : PowerSeries.constantCoeff Q = 0 := by
      simp [Q, inverseFiniteParameter]
    dsimp only [U]
    have h := PowerSeries.constantCoeff_subst_of_constantCoeff_zero
      hq0 (shortFormalCurve a b).formalU
    rw [PowerSeries.constantCoeff_eq]
    rw [h]
    simp
  have hu : PowerSeries.rescale (-1 : F) U = U :=
    reparameterized_raw_unit_even a b limit h2 positive
  change PowerSeries.rescale (-1 : F) (V⁻¹ ^ 2 * U⁻¹) = V⁻¹ ^ 2 * U⁻¹
  rw [map_mul, map_pow, inverse_even V hv0 hv,
    inverse_even U hu0 hu]

end Cryptopals.SEAElkiesInvariantXUnit
