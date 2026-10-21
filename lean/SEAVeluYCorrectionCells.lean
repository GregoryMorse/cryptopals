import SEAVeluYRegularSeries
import SEAVeluTargetLocalAlgebra
import Mathlib.Tactic

set_option autoImplicit false

/-! The first two even cells of an opposite-point correction to the
normalized Vélu ordinate. These cells are the local counterpart of the
invariant differential identity. -/
namespace Cryptopals.SEAVeluYCorrectionCells

open PowerSeries
open SEAVeluYLocalRegular

noncomputable def denominator
    {F : Type*} [Field F] (B : PowerSeries F) (u : F) : PowerSeries F :=
  B - C u * X ^ 2

noncomputable def pairedUnit
    {F : Type*} [Field F] (B C₀ : PowerSeries F) (u g h : F) :
    PowerSeries F :=
  C g * C₀ * (denominator B u)⁻¹ ^ 2 +
    X ^ 2 * C h * C₀ * (denominator B u)⁻¹ ^ 3

private theorem denominator_low
    {F : Type*} [Field F] (B : PowerSeries F) (u : F)
    (h0 : coeff 0 B = 1) (h1 : coeff 1 B = 0)
    (h2 : coeff 2 B = 0) :
    coeff 0 (denominator B u) = 1 ∧
      coeff 1 (denominator B u) = 0 ∧
      coeff 2 (denominator B u) = -u := by
  have hb0 : constantCoeff B = 1 := by simpa using h0
  simp [denominator, hb0, h1, h2, coeff_C_mul,
    coeff_X_pow]

private theorem inverse_denominator_low
    {F : Type*} [Field F] (B : PowerSeries F) (u : F)
    (h0 : coeff 0 B = 1) (h1 : coeff 1 B = 0)
    (h2 : coeff 2 B = 0) :
    coeff 0 (denominator B u)⁻¹ = 1 ∧
      coeff 1 (denominator B u)⁻¹ = 0 ∧
      coeff 2 (denominator B u)⁻¹ = u := by
  obtain ⟨s0, s1, s2⟩ := denominator_low B u h0 h1 h2
  let S := denominator B u
  have hs0 : constantCoeff S = 1 := by
    simpa only [S, coeff_zero_eq_constantCoeff_apply] using s0
  have hsunit : constantCoeff S ≠ 0 := by rw [hs0]; exact one_ne_zero
  have hi0 : coeff 0 S⁻¹ = 1 := by
    simp [coeff_zero_eq_constantCoeff_apply, hs0]
  have hm := PowerSeries.mul_inv_cancel S hsunit
  have hm1 := congrArg (coeff 1) hm
  rw [PowerSeries.coeff_one_mul] at hm1
  have hi1 : coeff 1 S⁻¹ = 0 := by
    have hs1 : coeff 1 S = 0 := s1
    simpa [hs0, hs1] using hm1
  have hm2 := congrArg (coeff 2) hm
  rw [SEAVeluTargetLocalAlgebra.coeff_two_mul] at hm2
  have hi2 : coeff 2 S⁻¹ = u := by
    have hs1 : coeff 1 S = 0 := s1
    have hs2 : coeff 2 S = -u := s2
    simp [hs0, hs1, hs2, hi0, hi1] at hm2
    linear_combination hm2
  exact ⟨hi0, hi1, hi2⟩

theorem paired_unit_first_cells
    {F : Type*} [Field F] (B C₀ : PowerSeries F) (u g h : F)
    (b0 : coeff 0 B = 1) (b1 : coeff 1 B = 0)
    (b2 : coeff 2 B = 0)
    (c0 : coeff 0 C₀ = 1) (c1 : coeff 1 C₀ = 0)
    (c2 : coeff 2 C₀ = 0) :
    coeff 0 (pairedUnit B C₀ u g h) = g ∧
      coeff 2 (pairedUnit B C₀ u g h) = 2 * g * u + h := by
  let S := denominator B u
  obtain ⟨hi0, hi1, hi2⟩ :=
    inverse_denominator_low B u b0 b1 b2
  have hinv0 : coeff 0 S⁻¹ = 1 := hi0
  have hinv1 : coeff 1 S⁻¹ = 0 := hi1
  have hinv2 : coeff 2 S⁻¹ = u := hi2
  have hinvConst : constantCoeff S⁻¹ = 1 := by
    simpa only [coeff_zero_eq_constantCoeff_apply] using hinv0
  have hisq0 : coeff 0 (S⁻¹ ^ 2) = 1 := by
    simp only [pow_two, coeff_zero_eq_constantCoeff_apply, map_mul, hinvConst, one_mul]
  have hisq1 : coeff 1 (S⁻¹ ^ 2) = 0 := by
    rw [pow_two, PowerSeries.coeff_one_mul]
    simp only [hinvConst, hinv1, zero_mul, add_zero]
  have hisq2 : coeff 2 (S⁻¹ ^ 2) = 2 * u := by
    rw [pow_two, SEAVeluTargetLocalAlgebra.coeff_two_mul]
    rw [hinv0, hinv1, hinv2]
    ring
  have hicube0 : coeff 0 (S⁻¹ ^ 3) = 1 := by
    simp only [coeff_zero_eq_constantCoeff_apply, map_pow, hinvConst, one_pow]
  have hc0 : constantCoeff C₀ = 1 := by simpa using c0
  have hfirst0 : coeff 0 (C g * C₀ * S⁻¹ ^ 2) = g := by
    simp only [coeff_zero_eq_constantCoeff_apply, map_mul, map_pow,
      constantCoeff_C, hc0, hinvConst, one_pow, mul_one]
  have hfirst2 : coeff 2 (C g * C₀ * S⁻¹ ^ 2) = 2 * g * u := by
    rw [SEAVeluTargetLocalAlgebra.coeff_two_mul]
    simp only [coeff_C_mul, c0, c1, c2, hisq0, hisq1, hisq2,
      mul_one, mul_zero, add_zero]
    ring
  have hsecond0 : coeff 0 (X ^ 2 * C h * C₀ * S⁻¹ ^ 3) = 0 := by
    rw [show X ^ 2 * C h * C₀ * S⁻¹ ^ 3 =
      X ^ 2 * (C h * C₀ * S⁻¹ ^ 3) by ring,
      coeff_X_pow_mul']
    simp
  have hsecond2 : coeff 2 (X ^ 2 * C h * C₀ * S⁻¹ ^ 3) = h := by
    rw [show X ^ 2 * C h * C₀ * S⁻¹ ^ 3 =
      X ^ 2 * (C h * C₀ * S⁻¹ ^ 3) by ring,
      coeff_X_pow_mul']
    simp only [Nat.reduceLeDiff, ite_true, Nat.reduceSub,
      coeff_zero_eq_constantCoeff_apply, map_mul, map_pow,
      constantCoeff_C, hc0, hinvConst, one_pow, mul_one]
  constructor
  · change coeff 0 (C g * C₀ * S⁻¹ ^ 2 +
        X ^ 2 * C h * C₀ * S⁻¹ ^ 3) = g
    rw [map_add, hfirst0, hsecond0, add_zero]
  · change coeff 2 (C g * C₀ * S⁻¹ ^ 2 +
        X ^ 2 * C h * C₀ * S⁻¹ ^ 3) = 2 * g * u + h
    rw [map_add, hfirst2, hsecond2]

/-- The explicit regular witness, rather than an unspecified existential,
for one opposite-point correction in the actual Laurent parameter. -/
theorem paired_y_correction_explicit
    {F : Type*} [Field F] (B C₀ : PowerSeries F) (u g h : F)
    (b0 : constantCoeff B = 1) :
    let z : LaurentSeries F := HahnSeries.single 1 1
    let x := z⁻¹ ^ 2 * (B : LaurentSeries F)
    let y := -(z⁻¹ ^ 3 * (C₀ : LaurentSeries F))
    y * (-HahnSeries.C g / (x - HahnSeries.C u) ^ 2 -
      HahnSeries.C h / (x - HahnSeries.C u) ^ 3) =
      z * (pairedUnit B C₀ u g h : LaurentSeries F) := by
  dsimp only
  let z : LaurentSeries F := HahnSeries.single 1 1
  let S := denominator B u
  have hs0 : constantCoeff S = 1 := by simp [S, denominator, b0]
  have hsunit : constantCoeff S ≠ 0 := by rw [hs0]; exact one_ne_zero
  have hsinverse : ((S⁻¹ : PowerSeries F) : LaurentSeries F) =
      (S : LaurentSeries F)⁻¹ := by
    have hm := congrArg (fun q : PowerSeries F =>
      (q : LaurentSeries F)) (PowerSeries.mul_inv_cancel S hsunit)
    simp only [PowerSeries.coe_mul, PowerSeries.coe_one] at hm
    exact eq_inv_of_mul_eq_one_right hm
  have hs : (S : LaurentSeries F) =
      (B : LaurentSeries F) - HahnSeries.C u * z ^ 2 := by
    simp [S, denominator, z, PowerSeries.coe_sub,
      PowerSeries.coe_mul, PowerSeries.coe_pow]
  have hz : z ≠ 0 := by simp [z]
  have hv : (pairedUnit B C₀ u g h : LaurentSeries F) =
      HahnSeries.C g * (C₀ : LaurentSeries F) /
          (S : LaurentSeries F) ^ 2 +
        z ^ 2 * HahnSeries.C h * (C₀ : LaurentSeries F) /
          (S : LaurentSeries F) ^ 3 := by
    change ((C g * C₀ * S⁻¹ ^ 2 +
      X ^ 2 * C h * C₀ * S⁻¹ ^ 3 : PowerSeries F) : LaurentSeries F) = _
    simp only [PowerSeries.coe_add, PowerSeries.coe_mul,
      PowerSeries.coe_pow, PowerSeries.coe_C, PowerSeries.coe_X,
      hsinverse]
    dsimp only [z]
    simp only [div_eq_mul_inv, ← inv_pow]
  have hfactor := paired_y_correction_factor z
    (B : LaurentSeries F) (C₀ : LaurentSeries F)
    (HahnSeries.C u) (HahnSeries.C g) (HahnSeries.C h) hz
  dsimp only at hfactor
  rw [← hs] at hfactor
  exact hfactor.trans (congrArg (z * ·) hv.symm)

end Cryptopals.SEAVeluYCorrectionCells
