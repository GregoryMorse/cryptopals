import SEAElkiesActualYResidual
import SEAElkiesVeluDerivativeResidual
import Mathlib.Tactic

set_option autoImplicit false

/-! Specialize the exact Vélu derivative residual to Laurent-series
differentiation, retaining the finite source-parameter errors explicitly. -/
namespace Cryptopals.SEAElkiesLaurentVeluResidual

open SEAElkiesLaurentDerivative SEAElkiesLaurentDerivation
open SEAElkiesVeluDerivativeResidual

theorem derivative_constant
    {F : Type*} [Field F] (c : F) :
    LaurentSeries.derivative F (HahnSeries.C c) = 0 := by
  rw [show (HahnSeries.C c : LaurentSeries F) =
    ((PowerSeries.C c : PowerSeries F) : LaurentSeries F) by
      simp only [PowerSeries.coe_C]]
  rw [derivative_coe_power_series]
  simp

theorem laurent_pair_derivative_residual
    {F : Type*} [Field F] (a b u : F)
    (X Y : LaurentSeries F)
    (curve : Y ^ 2 = X ^ 3 + HahnSeries.C a * X + HahnSeries.C b)
    (distinct : X ≠ HahnSeries.C u) :
    let D := LaurentSeries.derivative F
    D (2 * Y / (X - HahnSeries.C u)) =
      (6 * X ^ 2 + 2 * HahnSeries.C a) / (X - HahnSeries.C u) -
        4 * (X ^ 3 + HahnSeries.C a * X + HahnSeries.C b) /
          (X - HahnSeries.C u) ^ 2 +
      (2 * (D Y - (3 * X ^ 2 + HahnSeries.C a)) /
          (X - HahnSeries.C u) -
        2 * Y * (D X - 2 * Y) / (X - HahnSeries.C u) ^ 2) := by
  dsimp only
  have hsub : X - HahnSeries.C u ≠ 0 := sub_ne_zero.mpr distinct
  have htwo : LaurentSeries.derivative F (2 : LaurentSeries F) = 0 := by
    rw [show (2 : LaurentSeries F) = 1 + 1 by ring,
      map_add, derivative_one]
    simp
  rw [derivative_div _ _ hsub]
  rw [derivative_mul, map_sub, derivative_constant, htwo]
  simp only [sub_zero]
  convert rational_pair_derivative_residual
    (HahnSeries.C a) (HahnSeries.C b) X Y (HahnSeries.C u)
    (LaurentSeries.derivative F X) (LaurentSeries.derivative F Y)
    curve distinct using 1
  field_simp
  ring

theorem laurent_kernel_derivative_residual
    {F : Type*} [Field F] (a b : F)
    (X Y : LaurentSeries F) (d : ℕ) (u : Fin d → F)
    (curve : Y ^ 2 = X ^ 3 + HahnSeries.C a * X + HahnSeries.C b)
    (distinct : ∀ i, X ≠ HahnSeries.C (u i)) :
    let D := LaurentSeries.derivative F
    D (∑ i : Fin d, 2 * Y / (X - HahnSeries.C (u i))) =
      (∑ i : Fin d,
        ((6 * X ^ 2 + 2 * HahnSeries.C a) /
            (X - HahnSeries.C (u i)) -
          4 * (X ^ 3 + HahnSeries.C a * X + HahnSeries.C b) /
            (X - HahnSeries.C (u i)) ^ 2)) +
      ∑ i : Fin d,
        (2 * (D Y - (3 * X ^ 2 + HahnSeries.C a)) /
            (X - HahnSeries.C (u i)) -
          2 * Y * (D X - 2 * Y) /
            (X - HahnSeries.C (u i)) ^ 2) := by
  dsimp only
  rw [map_sum]
  calc
    (∑ i : Fin d, LaurentSeries.derivative F
      (2 * Y / (X - HahnSeries.C (u i)))) =
        ∑ i : Fin d, (
          (6 * X ^ 2 + 2 * HahnSeries.C a) /
            (X - HahnSeries.C (u i)) -
          4 * (X ^ 3 + HahnSeries.C a * X + HahnSeries.C b) /
            (X - HahnSeries.C (u i)) ^ 2 +
          (2 * (LaurentSeries.derivative F Y -
              (3 * X ^ 2 + HahnSeries.C a)) /
              (X - HahnSeries.C (u i)) -
            2 * Y * (LaurentSeries.derivative F X - 2 * Y) /
              (X - HahnSeries.C (u i)) ^ 2)) := by
        apply Finset.sum_congr rfl
        intro i _
        exact laurent_pair_derivative_residual a b (u i) X Y curve
          (distinct i)
    _ = _ := Finset.sum_add_distrib

end Cryptopals.SEAElkiesLaurentVeluResidual
