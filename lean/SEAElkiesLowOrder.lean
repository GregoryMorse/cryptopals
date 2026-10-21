import SEAElkiesActualWpUnit
import Mathlib.Tactic

set_option autoImplicit false

/-! Low-order consequences of the actual short-curve formal expansion.
These establish the `1, 0` prefix required by the SEA host's `wpUnit` stream,
without assuming that the remaining coefficients satisfy its recurrence. -/
namespace Cryptopals.SEAElkiesLowOrder
open SEAElkiesRawFormalEquation
open SEAElkiesFiniteInvariantParameter
open SEAElkiesInvariantXUnit
open SEAElkiesActualWpUnit SEAElkiesReparameterizedEvenUnit


theorem raw_u_low_zero {F : Type*} [Field F] (a b : F)
    (n : ℕ) (positive : 0 < n) (low : n < 4) :
    PowerSeries.coeff n (shortFormalCurve a b).formalU = 0 := by
  have heq := short_formal_u_equation a b
  dsimp only at heq
  have hc := congrArg (PowerSeries.coeff n) heq
  simp only [map_add, PowerSeries.coeff_one] at hc
  rw [show PowerSeries.C a * PowerSeries.X ^ 4 *
      (shortFormalCurve a b).formalU ^ 2 =
      PowerSeries.X ^ 4 * (PowerSeries.C a * (shortFormalCurve a b).formalU ^ 2) by ring,
    show PowerSeries.C b * PowerSeries.X ^ 6 *
      (shortFormalCurve a b).formalU ^ 3 =
      PowerSeries.X ^ 6 * (PowerSeries.C b * (shortFormalCurve a b).formalU ^ 3) by ring] at hc
  simp only [PowerSeries.coeff_X_pow_mul'] at hc
  have hn0 : n ≠ 0 := by omega
  have hn4 : ¬ 4 ≤ n := by omega
  have hn6 : ¬ 6 ≤ n := by omega
  simpa only [ite_eq_right hn0, ite_eq_right hn4,
    ite_eq_right hn6, add_zero, zero_add] using hc

theorem derivative_order {F : Type*} [Field F] (a b : F) :
    (3 : ℕ∞) ≤ PowerSeries.order
      (PowerSeries.derivative (shortFormalCurve a b).formalU) := by
  apply PowerSeries.nat_le_order_iff.mpr
  intro n hn
  rw [PowerSeries.coeff_derivative,
    raw_u_low_zero a b (n + 1) (by omega) (by
      have : n < 3 := hn
      omega)]
  simp

theorem raw_density_low_zero {F : Type*} [Field F] (a b : F)
    (n : ℕ) (positive : 0 < n) (low : n < 4) :
    PowerSeries.coeff n (SEAElkiesRawInvariantDensity.rawDensity a b) = 0 := by
  let U := (shortFormalCurve a b).formalU
  let D := PowerSeries.derivative U
  have hd : (3 : ℕ∞) ≤ PowerSeries.order D := derivative_order a b
  have hdu : (3 : ℕ∞) ≤ PowerSeries.order (D * U⁻¹) := by
    calc
      (3 : ℕ∞) ≤ PowerSeries.order D + PowerSeries.order U⁻¹ :=
        hd.trans (le_add_of_nonneg_right (by exact bot_le))
      _ ≤ PowerSeries.order (D * U⁻¹) := PowerSeries.le_order_mul _ _
  have hx : (4 : ℕ∞) ≤ PowerSeries.order
      (PowerSeries.X * (D * U⁻¹)) := by
    calc
      (4 : ℕ∞) = 1 + 3 := by norm_num
      _ ≤ PowerSeries.order PowerSeries.X + PowerSeries.order (D * U⁻¹) := by
        rw [PowerSeries.order_X]
        simpa only [add_comm] using (add_le_add_left hdu 1)
      _ ≤ PowerSeries.order (PowerSeries.X * (D * U⁻¹)) :=
        PowerSeries.le_order_mul _ _
  have hterm : PowerSeries.coeff n (PowerSeries.X * (D * U⁻¹)) = 0 :=
    (PowerSeries.nat_le_order_iff.mp hx) n low
  change PowerSeries.coeff n
    (1 + PowerSeries.C ((2 : F)⁻¹) * PowerSeries.X * D * U⁻¹) = 0
  rw [show PowerSeries.C ((2 : F)⁻¹) * PowerSeries.X * D * U⁻¹ =
    PowerSeries.C ((2 : F)⁻¹) * (PowerSeries.X * (D * U⁻¹)) by ring]
  rw [map_add, PowerSeries.coeff_C_mul, hterm]
  simp [Nat.ne_of_gt positive]

theorem finite_parameter_low_zero {F : Type*} [Field F] (a b : F)
    (limit n : ℕ) (above : 1 < n) (low : n < 5) :
    PowerSeries.coeff n (finiteInvariantParameter a b limit) = 0 := by
  by_cases within : n ≤ limit
  · rw [finite_parameter_coefficient a b limit n (by omega) within]
    rw [raw_density_low_zero a b (n - 1) (by omega) (by omega)]
    simp
  · simp [finiteInvariantParameter, show n ≠ 0 by omega, within]

theorem finite_parameter_close {F : Type*} [Field F] (a b : F)
    (limit : ℕ) (positive : 1 ≤ limit) :
    (5 : ℕ∞) ≤ PowerSeries.order
      (finiteInvariantParameter a b limit - PowerSeries.X) := by
  apply PowerSeries.nat_le_order_iff.mpr
  intro n hn
  rw [map_sub]
  by_cases h0 : n = 0
  · subst n
    simp [finite_parameter_constant]
  by_cases h1 : n = 1
  · subst n
    simp [finite_parameter_linear a b limit positive]
  rw [finite_parameter_low_zero a b limit n (by omega) (by omega)]
  simp only [PowerSeries.coeff_X, ite_eq_right h1, sub_zero]

theorem inverse_parameter_close {F : Type*} [Field F] (a b : F)
    (limit : ℕ) (positive : 1 ≤ limit) :
    (5 : ℕ∞) ≤ PowerSeries.order
      (inverseFiniteParameter a b limit positive - PowerSeries.X) := by
  let P := finiteInvariantParameter a b limit
  let Q := inverseFiniteParameter a b limit positive
  have hq0 : PowerSeries.constantCoeff Q = 0 := by
    simp [Q, inverseFiniteParameter]
  have hsubst : (5 : ℕ∞) ≤
      PowerSeries.order (PowerSeries.subst Q (P - PowerSeries.X)) :=
    (finite_parameter_close a b limit positive).trans
      (PowerSeries.le_order_subst_left' hq0)
  have hEq : PowerSeries.subst Q (P - PowerSeries.X) =
      -(Q - PowerSeries.X) := by
    rw [PowerSeries.subst_sub
      (PowerSeries.HasSubst.of_constantCoeff_zero' hq0),
      finite_parameter_inverse_right a b limit positive]
    rw [PowerSeries.subst_X (R := F) (S := F) (a := Q)
      (PowerSeries.HasSubst.of_constantCoeff_zero' hq0)]
    ring
  rw [hEq] at hsubst
  simpa only [PowerSeries.order_neg] using hsubst

theorem parameter_unit_close {F : Type*} [Field F] (a b : F)
    (limit : ℕ) (positive : 1 ≤ limit) :
    (4 : ℕ∞) ≤ PowerSeries.order
      (parameterUnit a b limit positive - 1) := by
  apply PowerSeries.nat_le_order_iff.mpr
  intro n hn
  rw [map_sub]
  by_cases h0 : n = 0
  · subst n
    simp [parameter_unit_constant a b limit positive]
  have hnNat : n < 4 := hn
  have hnext : n + 1 < 5 := by omega
  have hq := (PowerSeries.nat_le_order_iff.mp
    (inverse_parameter_close a b limit positive)) (n + 1) hnext
  rw [map_sub, PowerSeries.coeff_X] at hq
  have hn1 : n + 1 ≠ 1 := by omega
  simp only [ite_eq_right hn1, sub_zero] at hq
  change PowerSeries.coeff (n + 1)
    (inverseFiniteParameter a b limit positive) = 0 at hq
  simp only [parameterUnit, PowerSeries.coeff_mk]
  simp [h0, hq]

theorem raw_unit_close {F : Type*} [Field F] (a b : F) :
    (4 : ℕ∞) ≤ PowerSeries.order
      ((shortFormalCurve a b).formalU - 1) := by
  apply PowerSeries.nat_le_order_iff.mpr
  intro n hn
  rw [map_sub]
  by_cases h0 : n = 0
  · subst n
    simp
  rw [raw_u_low_zero a b n (by omega) (by omega)]
  simp [h0]

theorem reparameterized_unit_close {F : Type*} [Field F] (a b : F)
    (limit : ℕ) (positive : 1 ≤ limit) :
    (4 : ℕ∞) ≤ PowerSeries.order
      (PowerSeries.subst (inverseFiniteParameter a b limit positive)
        (shortFormalCurve a b).formalU - 1) := by
  let Q := inverseFiniteParameter a b limit positive
  have hq0 : PowerSeries.constantCoeff Q = 0 := by
    simp [Q, inverseFiniteParameter]
  have h := (raw_unit_close a b).trans
    (PowerSeries.le_order_subst_left' hq0)
  have heq : PowerSeries.subst Q ((shortFormalCurve a b).formalU - 1) =
      PowerSeries.subst Q (shortFormalCurve a b).formalU - 1 := by
    rw [PowerSeries.subst_sub
      (PowerSeries.HasSubst.of_constantCoeff_zero' hq0)]
    rw [show PowerSeries.subst Q (1 : PowerSeries F) = 1 from by
      simpa only [map_one] using
        (PowerSeries.subst_C (a := Q) (1 : F))]
  rw [heq] at h
  exact h

theorem inverse_preserves_close {F : Type*} [Field F]
    (V : PowerSeries F) (constant : PowerSeries.constantCoeff V = 1)
    (close : (4 : ℕ∞) ≤ PowerSeries.order (V - 1)) :
    (4 : ℕ∞) ≤ PowerSeries.order (V⁻¹ - 1) := by
  have hv : PowerSeries.constantCoeff V ≠ 0 := by
    rw [constant]
    exact one_ne_zero
  have hmul := PowerSeries.inv_mul_cancel V hv
  have heq : V⁻¹ - 1 = -(V⁻¹ * (V - 1)) := by
    rw [mul_sub, hmul]
    ring
  rw [heq, PowerSeries.order_neg]
  calc
    (4 : ℕ∞) ≤ PowerSeries.order V⁻¹ + PowerSeries.order (V - 1) :=
      close.trans (le_add_of_nonneg_left (by exact bot_le))
    _ ≤ PowerSeries.order (V⁻¹ * (V - 1)) :=
      PowerSeries.le_order_mul _ _

theorem mul_preserves_close {F : Type*} [Field F]
    (V W : PowerSeries F)
    (vclose : (4 : ℕ∞) ≤ PowerSeries.order (V - 1))
    (wclose : (4 : ℕ∞) ≤ PowerSeries.order (W - 1)) :
    (4 : ℕ∞) ≤ PowerSeries.order (V * W - 1) := by
  have hv : (4 : ℕ∞) ≤ PowerSeries.order ((V - 1) * W) := by
    calc
      (4 : ℕ∞) ≤ PowerSeries.order (V - 1) + PowerSeries.order W :=
        vclose.trans (le_add_of_nonneg_right (by exact bot_le))
      _ ≤ PowerSeries.order ((V - 1) * W) := PowerSeries.le_order_mul _ _
  have heq : V * W - 1 = (V - 1) * W + (W - 1) := by ring
  rw [heq]
  exact (le_min hv wclose).trans (PowerSeries.min_order_le_order_add _ _)

theorem invariant_x_unit_close {F : Type*} [Field F] (a b : F)
    (limit : ℕ) (positive : 1 ≤ limit) :
    (4 : ℕ∞) ≤ PowerSeries.order
      (invariantXUnit a b limit positive - 1) := by
  let Q := inverseFiniteParameter a b limit positive
  let V := parameterUnit a b limit positive
  let W := PowerSeries.subst Q (shortFormalCurve a b).formalU
  have hv0 : PowerSeries.constantCoeff V = 1 :=
    parameter_unit_constant a b limit positive
  have hq0 : PowerSeries.constantCoeff Q = 0 := by
    simp [Q, inverseFiniteParameter]
  have hw0 : PowerSeries.constantCoeff W = 1 := by
    dsimp [W]
    rw [PowerSeries.constantCoeff_eq]
    rw [PowerSeries.constantCoeff_subst_of_constantCoeff_zero hq0]
    simp
  have hv : (4 : ℕ∞) ≤ PowerSeries.order (V⁻¹ - 1) :=
    inverse_preserves_close V hv0 (parameter_unit_close a b limit positive)
  have hw : (4 : ℕ∞) ≤ PowerSeries.order (W⁻¹ - 1) :=
    inverse_preserves_close W hw0 (reparameterized_unit_close a b limit positive)
  have hvv := mul_preserves_close V⁻¹ V⁻¹ hv hv
  have h := mul_preserves_close (V⁻¹ * V⁻¹) W⁻¹ hvv hw
  simpa only [pow_two, invariantXUnit] using h

theorem actual_wp_unit_first_zero {F : Type*} [Field F] (a b : F)
    (limit : ℕ) (positive : 1 ≤ limit) :
    PowerSeries.coeff 1 (actualWpUnit a b limit positive) = 0 := by
  have h := (PowerSeries.nat_le_order_iff.mp
    (invariant_x_unit_close a b limit positive)) 2 (by decide)
  rw [map_sub] at h
  have hone : PowerSeries.coeff 2 (1 : PowerSeries F) = 0 := by simp
  rw [hone, sub_zero] at h
  simpa only [actualWpUnit, evenCompression, PowerSeries.coeff_mk] using h

end Cryptopals.SEAElkiesLowOrder
