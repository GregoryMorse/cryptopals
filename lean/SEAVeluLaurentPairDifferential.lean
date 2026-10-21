import SEAElkiesLaurentDerivation
import Mathlib.Tactic

set_option autoImplicit false

/-! The local derivative of a Vélu pair differs from twice its ordinate
by precisely the source differential residual times the pair's x-Jacobian.
No assumption that the truncated source parameter is an exact invariant
parameter is used. -/
namespace Cryptopals.SEAVeluLaurentPairDifferential

open SEAElkiesLaurentDerivation SEAElkiesLaurentDerivative

theorem derivative_constant
    {F : Type*} [Field F] (c : F) :
    LaurentSeries.derivative F (HahnSeries.C c) = 0 := by
  rw [show (HahnSeries.C c : LaurentSeries F) =
    ((PowerSeries.C c : PowerSeries F) : LaurentSeries F) by
      simp only [PowerSeries.coe_C]]
  rw [derivative_coe_power_series]
  simp

theorem pair_differential_residual
    {F : Type*} [Field F]
    (X Y u g h : LaurentSeries F)
    (du : LaurentSeries.derivative F u = 0)
    (dg : LaurentSeries.derivative F g = 0)
    (dh : LaurentSeries.derivative F h = 0)
    (distinct : X ≠ u) :
    let D := LaurentSeries.derivative F
    D (X + g / (X - u) + h / (X - u) ^ 2) -
        2 * (Y + Y * (-g / (X - u) ^ 2 - 2 * h / (X - u) ^ 3)) =
      (D X - 2 * Y) *
        (1 - g / (X - u) ^ 2 - 2 * h / (X - u) ^ 3) := by
  dsimp only
  have ht : X - u ≠ 0 := sub_ne_zero.mpr distinct
  have hdt : LaurentSeries.derivative F (X - u) =
      LaurentSeries.derivative F X := by
    rw [map_sub, du, sub_zero]
  have hdt2 : LaurentSeries.derivative F ((X - u) ^ 2) =
      2 * (X - u) * LaurentSeries.derivative F X := by
    rw [pow_two, derivative_mul, hdt]
    ring
  rw [map_add, map_add, derivative_div _ _ ht,
    derivative_div _ _ (pow_ne_zero 2 ht), dg, dh, hdt, hdt2]
  field_simp
  ring

theorem finite_pair_differential_residual
    {F : Type*} [Field F] (d : ℕ)
    (X Y : LaurentSeries F)
    (u g h : Fin d → LaurentSeries F)
    (du : ∀ i, LaurentSeries.derivative F (u i) = 0)
    (dg : ∀ i, LaurentSeries.derivative F (g i) = 0)
    (dh : ∀ i, LaurentSeries.derivative F (h i) = 0)
    (distinct : ∀ i, X ≠ u i) :
    let D := LaurentSeries.derivative F
    D (X + ∑ i : Fin d,
        (g i / (X - u i) + h i / (X - u i) ^ 2)) -
        2 * (Y + ∑ i : Fin d,
          Y * (-g i / (X - u i) ^ 2 -
            2 * h i / (X - u i) ^ 3)) =
      (D X - 2 * Y) *
        (1 - ∑ i : Fin d,
          (g i / (X - u i) ^ 2 +
            2 * h i / (X - u i) ^ 3)) := by
  dsimp only
  let D : LaurentSeries F → LaurentSeries F := LaurentSeries.derivative F
  let P (i : Fin d) := g i / (X - u i) + h i / (X - u i) ^ 2
  let Q (i : Fin d) := Y * (-g i / (X - u i) ^ 2 -
    2 * h i / (X - u i) ^ 3)
  let T (i : Fin d) := g i / (X - u i) ^ 2 +
    2 * h i / (X - u i) ^ 3
  have hi (i : Fin d) : D (P i) - 2 * Q i =
      -(D X - 2 * Y) * T i := by
    have hp := pair_differential_residual X Y (u i) (g i) (h i)
      (du i) (dg i) (dh i) (distinct i)
    dsimp only at hp
    rw [map_add, map_add] at hp
    dsimp only [P, Q, T]
    dsimp only [D]
    rw [map_add]
    linear_combination hp
  change D (X + ∑ i, P i) - 2 * (Y + ∑ i, Q i) =
    (D X - 2 * Y) * (1 - ∑ i, T i)
  dsimp only [D]
  rw [map_add, map_sum]
  have hall : (∑ i : Fin d, D (P i)) - 2 * (∑ i : Fin d, Q i) =
      -(D X - 2 * Y) * (∑ i : Fin d, T i) := by
    rw [Finset.mul_sum, Finset.mul_sum, ← Finset.sum_sub_distrib]
    apply Finset.sum_congr rfl
    intro i _
    simpa only [neg_mul] using hi i
  linear_combination hall

end Cryptopals.SEAVeluLaurentPairDifferential
