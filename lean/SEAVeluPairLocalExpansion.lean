import SEAVeluTargetLocalAlgebra
import Mathlib.RingTheory.PowerSeries.Inverse

set_option autoImplicit false

/-! The normalized local x-expansion of one opposite-point Vélu pair.
The rational pair formula is already proved for the actual curve in
`SEAElkiesVeluPair`; this module computes its first two regular terms
after writing the source abscissa as `U/t`. -/
namespace Cryptopals.SEAVeluPairLocalExpansion

open PowerSeries

noncomputable def denominator
    {F : Type*} [Field F] (U : PowerSeries F) (u : F) : PowerSeries F :=
  U - C u * X

private theorem denominator_low
    {F : Type*} [Field F] (U : PowerSeries F) (u : F)
    (zero : coeff 0 U = 1) (first : coeff 1 U = 0) :
    coeff 0 (denominator U u) = 1 ∧
      coeff 1 (denominator U u) = -u := by
  constructor
  · have hc : constantCoeff U = 1 := by
      simpa only [PowerSeries.coeff_zero_eq_constantCoeff_apply] using zero
    simp [denominator, PowerSeries.coeff_zero_eq_constantCoeff_apply, hc]
  · simp [denominator, first]

private theorem inverse_denominator_low
    {F : Type*} [Field F] (U : PowerSeries F) (u : F)
    (zero : coeff 0 U = 1) (first : coeff 1 U = 0) :
    coeff 0 (denominator U u)⁻¹ = 1 ∧
      coeff 1 (denominator U u)⁻¹ = u := by
  obtain ⟨h0, h1⟩ := denominator_low U u zero first
  have hconstant : constantCoeff (denominator U u) = 1 := by
    simpa only [PowerSeries.coeff_zero_eq_constantCoeff_apply] using h0
  have hunit : constantCoeff (denominator U u) ≠ 0 := by
    rw [hconstant]
    exact one_ne_zero
  have hi0 : coeff 0 (denominator U u)⁻¹ = 1 := by
    simp [PowerSeries.coeff_zero_eq_constantCoeff_apply, hconstant]
  constructor
  · exact hi0
  · have hmul := congrArg (coeff 1)
      (PowerSeries.mul_inv_cancel (denominator U u) hunit)
    rw [PowerSeries.coeff_one_mul, hconstant,
      PowerSeries.constantCoeff_inv, hconstant, h1] at hmul
    simp at hmul
    linear_combination hmul

noncomputable def pairNormalizedX
    {F : Type*} [Field F] (a b u : F) (U : PowerSeries F) :
    PowerSeries F :=
  U + C (2 * (3 * u ^ 2 + a)) * X ^ 2 * (denominator U u)⁻¹ +
    C (4 * (u ^ 3 + a * u + b)) * X ^ 3 * ((denominator U u)⁻¹) ^ 2

theorem pair_normalized_second
    {F : Type*} [Field F] (a b u : F) (U : PowerSeries F)
    (zero : coeff 0 U = 1) (first : coeff 1 U = 0) :
    coeff 2 (pairNormalizedX a b u U) =
      coeff 2 U + 2 * (3 * u ^ 2 + a) := by
  obtain ⟨hi0, _⟩ := inverse_denominator_low U u zero first
  have hfirst :
      coeff 2 (C (2 * (3 * u ^ 2 + a)) * X ^ 2 * (denominator U u)⁻¹) =
        2 * (3 * u ^ 2 + a) := by
    rw [mul_assoc, PowerSeries.coeff_C_mul,
      PowerSeries.coeff_X_pow_mul', hi0]
    simp
  have hsecond :
      coeff 2 (C (4 * (u ^ 3 + a * u + b)) * X ^ 3 *
        ((denominator U u)⁻¹) ^ 2) = 0 := by
    rw [mul_assoc, PowerSeries.coeff_C_mul,
      PowerSeries.coeff_X_pow_mul']
    simp
  simp only [pairNormalizedX, map_add, hfirst, hsecond, add_zero]

theorem pair_normalized_third
    {F : Type*} [Field F] (a b u : F) (U : PowerSeries F)
    (zero : coeff 0 U = 1) (first : coeff 1 U = 0) :
    coeff 3 (pairNormalizedX a b u U) =
      coeff 3 U + 10 * u ^ 3 + 6 * a * u + 4 * b := by
  obtain ⟨hi0, hi1⟩ := inverse_denominator_low U u zero first
  have hi20 : coeff 0 ((denominator U u)⁻¹ ^ 2) = 1 := by
    have hc : constantCoeff (denominator U u)⁻¹ = 1 := by
      simpa only [PowerSeries.coeff_zero_eq_constantCoeff_apply] using hi0
    rw [pow_two]
    simp [PowerSeries.coeff_zero_eq_constantCoeff_apply, hc]
  have hfirst :
      coeff 3 (C (2 * (3 * u ^ 2 + a)) * X ^ 2 * (denominator U u)⁻¹) =
        2 * (3 * u ^ 2 + a) * u := by
    rw [mul_assoc, PowerSeries.coeff_C_mul,
      PowerSeries.coeff_X_pow_mul', hi1]
    simp
  have hsecond :
      coeff 3 (C (4 * (u ^ 3 + a * u + b)) * X ^ 3 *
        ((denominator U u)⁻¹) ^ 2) =
        4 * (u ^ 3 + a * u + b) := by
    rw [mul_assoc, PowerSeries.coeff_C_mul,
      PowerSeries.coeff_X_pow_mul', hi20]
    simp
  simp only [pairNormalizedX, map_add, hfirst, hsecond]
  ring

/-- Add each opposite-point correction once to the source coordinate.
The source term is not multiplied by the number of kernel roots. -/
noncomputable def normalizedVeluX
    {F : Type*} [Field F] (a b : F) (U : PowerSeries F) :
    List F → PowerSeries F
  | [] => U
  | u :: rest => pairNormalizedX a b u U - U + normalizedVeluX a b U rest

theorem normalized_velu_second
    {F : Type*} [Field F] (a b : F) (U : PowerSeries F)
    (zero : coeff 0 U = 1) (first : coeff 1 U = 0)
    (roots : List F) :
    coeff 2 (normalizedVeluX a b U roots) =
      coeff 2 U +
        (roots.map fun u => 2 * (3 * u ^ 2 + a)).sum := by
  induction roots with
  | nil => simp [normalizedVeluX]
  | cons u rest ih =>
      simp only [normalizedVeluX, map_add, map_sub,
        pair_normalized_second a b u U zero first, ih,
        List.map_cons, List.sum_cons]
      ring

theorem normalized_velu_third
    {F : Type*} [Field F] (a b : F) (U : PowerSeries F)
    (zero : coeff 0 U = 1) (first : coeff 1 U = 0)
    (roots : List F) :
    coeff 3 (normalizedVeluX a b U roots) =
      coeff 3 U +
        (roots.map fun u => 10 * u ^ 3 + 6 * a * u + 4 * b).sum := by
  induction roots with
  | nil => simp [normalizedVeluX]
  | cons u rest ih =>
      simp only [normalizedVeluX, map_add, map_sub,
        pair_normalized_third a b u U zero first, ih,
        List.map_cons, List.sum_cons]
      ring

theorem normalized_velu_second_power_sum
    {F : Type*} [Field F] (a b : F) (U : PowerSeries F)
    (zero : coeff 0 U = 1) (first : coeff 1 U = 0)
    (roots : List F) :
    coeff 2 (normalizedVeluX a b U roots) =
      coeff 2 U +
        6 * (roots.map (· ^ 2)).sum + 2 * a * roots.length := by
  rw [normalized_velu_second a b U zero first roots]
  induction roots with
  | nil => simp
  | cons u rest ih =>
      simp only [List.map_cons, List.sum_cons, List.length_cons, Nat.cast_add,
        Nat.cast_one]
      linear_combination ih

theorem normalized_velu_third_power_sum
    {F : Type*} [Field F] (a b : F) (U : PowerSeries F)
    (zero : coeff 0 U = 1) (first : coeff 1 U = 0)
    (roots : List F) :
    coeff 3 (normalizedVeluX a b U roots) =
      coeff 3 U + 10 * (roots.map (· ^ 3)).sum +
        6 * a * roots.sum + 4 * b * roots.length := by
  rw [normalized_velu_third a b U zero first roots]
  induction roots with
  | nil => simp
  | cons u rest ih =>
      simp only [List.map_cons, List.sum_cons, List.length_cons, Nat.cast_add,
        Nat.cast_one]
      linear_combination ih

end Cryptopals.SEAVeluPairLocalExpansion
