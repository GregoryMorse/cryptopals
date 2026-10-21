import SEAVeluLaurentRegularFactor
import SEAElkiesActualFunctionFieldLift
import SEAElkiesActualYUnit
import SEAElkiesCyclicKernel

set_option autoImplicit false

/-! Every actual cyclic Vélu pair's differential Jacobian is regular
at the invariant Laurent parameter; finite summation preserves this. -/
namespace Cryptopals.SEAElkiesActualVeluRegularJacobian

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesActualFunctionFieldLift SEAElkiesInvariantXUnit
open SEAElkiesInvariantCurveEquation SEAElkiesActualYUnit
open SEAVeluLaurentRegularFactor WeierstrassCurve.Affine

theorem actual_velu_jacobian_regular
    (p d : ℕ) [Fact (Nat.Prime p)]
    (a b : ZMod p)
    (point : ((shortCurve a b)⁄(ZMod p)).toAffine.Point) :
    let X := sourceX p d a b
    let u : Fin d → ZMod p := fun i => Point.xCoord (halfPoint point d i)
    ∃ U : PowerSeries (ZMod p),
      1 - ∑ i : Fin d,
          (2 * (3 * (HahnSeries.C (u i) : LaurentSeries (ZMod p)) ^ 2 +
              HahnSeries.C a) /
              (X - HahnSeries.C (u i)) ^ 2 +
            8 * ((HahnSeries.C (u i) : LaurentSeries (ZMod p)) ^ 3 +
              HahnSeries.C a * HahnSeries.C (u i) + HahnSeries.C b) /
              (X - HahnSeries.C (u i)) ^ 3) =
        (U : LaurentSeries (ZMod p)) := by
  dsimp only
  let B := invariantXUnit a b (2 * d + 1) (by omega)
  let C := invariantYUnit a b (2 * d + 1) (by omega)
  let u : Fin d → ZMod p := fun i => Point.xCoord (halfPoint point d i)
  have hB : PowerSeries.constantCoeff B = 1 :=
    invariant_x_unit_constant a b (2 * d + 1) (by omega)
  have hC : PowerSeries.constantCoeff C ≠ 0 := by
    rw [invariant_y_unit_constant a b (2 * d + 1) (by omega)]
    exact one_ne_zero
  have hz2 :
      (HahnSeries.single 1 (1 : ZMod p) : LaurentSeries (ZMod p))⁻¹ ^ 2 =
        HahnSeries.single (-2) 1 := by
    simp [HahnSeries.inv_single, HahnSeries.single_pow]
  let T (i : Fin d) : LaurentSeries (ZMod p) :=
    2 * (3 * (HahnSeries.C (u i) : LaurentSeries (ZMod p)) ^ 2 +
        HahnSeries.C a) /
        (sourceX p d a b - HahnSeries.C (u i)) ^ 2 +
      8 * ((HahnSeries.C (u i) : LaurentSeries (ZMod p)) ^ 3 +
        HahnSeries.C a * HahnSeries.C (u i) + HahnSeries.C b) /
        (sourceX p d a b - HahnSeries.C (u i)) ^ 3
  have each (i : Fin d) :
      ∃ V : PowerSeries (ZMod p), 1 - T i =
        (V : LaurentSeries (ZMod p)) := by
    have h := paired_factor_regular B C (u i)
      (2 * (3 * (u i) ^ 2 + a))
      (8 * ((u i) ^ 3 + a * (u i) + b)) hB hC
    dsimp only at h
    rw [hz2] at h
    obtain ⟨V, hV⟩ := h
    refine ⟨V, ?_⟩
    simp only [map_mul, map_add, map_pow, map_ofNat] at hV
    dsimp only [T, sourceX, B]
    linear_combination hV
  classical
  choose V hV using each
  refine ⟨1 - ∑ i : Fin d, (1 - V i), ?_⟩
  change 1 - ∑ i : Fin d, T i =
    ((1 - ∑ i : Fin d, (1 - V i) : PowerSeries (ZMod p)) :
      LaurentSeries (ZMod p))
  simp only [PowerSeries.coe_sub, PowerSeries.coe_one, map_sum]
  congr 1
  apply Finset.sum_congr rfl
  intro i _
  linear_combination -(hV i)

end Cryptopals.SEAElkiesActualVeluRegularJacobian
