import SEAElkiesActualVeluYExplicit
import SEAElkiesCyclicKernel
import SEAElkiesLowOrder
import SEAElkiesActualYLow
import SEAElkiesActualYUnit

set_option autoImplicit false

/-! The full cyclic ordinate correction is an explicit finite sum of
regular pair witnesses. -/
namespace Cryptopals.SEAElkiesActualVeluYExplicitSum

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesActualFunctionFieldLift SEAElkiesActualVeluYExplicit
open SEAElkiesInvariantXUnit SEAElkiesInvariantCurveEquation
open SEAElkiesActualYLow SEAElkiesActualYUnit
open SEAElkiesLowOrder SEAVeluYCorrectionCells
open WeierstrassCurve.Affine

noncomputable def actualKernelYUnitCorrection
    (p d : ℕ) [Fact (Nat.Prime p)] (a b : ZMod p)
    (point : ((shortCurve a b)⁄(ZMod p)).toAffine.Point) :
    PowerSeries (ZMod p) :=
  let B := invariantXUnit a b (2 * d + 1) (by omega)
  let C₀ := invariantYUnit a b (2 * d + 1) (by omega)
  ∑ i : Fin d,
    pairedUnit B C₀ (Point.xCoord (halfPoint point d i))
      (2 * (3 * (Point.xCoord (halfPoint point d i)) ^ 2 + a))
      (8 * ((Point.xCoord (halfPoint point d i)) ^ 3 +
        a * Point.xCoord (halfPoint point d i) + b))

theorem actual_kernel_y_correction_explicit
    (p d : ℕ) [Fact (Nat.Prime p)]
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄(ZMod p)).toAffine.Point) :
    let X := sourceX p d a b
    let Y := sourceY p d a b
    let u : Fin d → ZMod p := fun i => Point.xCoord (halfPoint point d i)
    (∑ i : Fin d,
      Y *
        (-(2 * (3 * (HahnSeries.C (u i) : LaurentSeries (ZMod p)) ^ 2 +
              HahnSeries.C a) / (X - HahnSeries.C (u i)) ^ 2) -
          8 * ((HahnSeries.C (u i) : LaurentSeries (ZMod p)) ^ 3 +
              HahnSeries.C a * HahnSeries.C (u i) + HahnSeries.C b) /
              (X - HahnSeries.C (u i)) ^ 3)) =
      HahnSeries.single 1 1 *
        (actualKernelYUnitCorrection p d a b point :
          LaurentSeries (ZMod p)) := by
  dsimp only
  let u : Fin d → ZMod p := fun i => Point.xCoord (halfPoint point d i)
  let B := invariantXUnit a b (2 * d + 1) (by omega)
  let C₀ := invariantYUnit a b (2 * d + 1) (by omega)
  calc
    (∑ i : Fin d,
      sourceY p d a b *
        (-(2 * (3 * (HahnSeries.C (u i) : LaurentSeries (ZMod p)) ^ 2 +
              HahnSeries.C a) /
              (sourceX p d a b - HahnSeries.C (u i)) ^ 2) -
          8 * ((HahnSeries.C (u i) : LaurentSeries (ZMod p)) ^ 3 +
              HahnSeries.C a * HahnSeries.C (u i) + HahnSeries.C b) /
              (sourceX p d a b - HahnSeries.C (u i)) ^ 3)) =
        ∑ i : Fin d,
          HahnSeries.single 1 1 *
            (pairedUnit B C₀ (u i) (2 * (3 * (u i) ^ 2 + a))
              (8 * ((u i) ^ 3 + a * (u i) + b)) :
              LaurentSeries (ZMod p)) := by
      apply Finset.sum_congr rfl
      intro i _
      exact actual_pair_y_correction_explicit p d a b (u i)
    _ = HahnSeries.single 1 1 *
        (∑ i : Fin d,
          (pairedUnit B C₀ (u i) (2 * (3 * (u i) ^ 2 + a))
            (8 * ((u i) ^ 3 + a * (u i) + b)) :
            LaurentSeries (ZMod p))) := by rw [Finset.mul_sum]
    _ = HahnSeries.single 1 1 *
        (actualKernelYUnitCorrection p d a b point :
          LaurentSeries (ZMod p)) := by
      simp only [actualKernelYUnitCorrection, u, B, C₀, map_sum]

theorem actual_kernel_y_correction_first_cells
    (p d : ℕ) [Fact (Nat.Prime p)] (a b : ZMod p)
    (point : ((shortCurve a b)⁄(ZMod p)).toAffine.Point) :
    let u : Fin d → ZMod p := fun i => Point.xCoord (halfPoint point d i)
    PowerSeries.coeff 0 (actualKernelYUnitCorrection p d a b point) =
        (∑ i : Fin d, 2 * (3 * (u i) ^ 2 + a)) ∧
      PowerSeries.coeff 2 (actualKernelYUnitCorrection p d a b point) =
        (∑ i : Fin d,
          (2 * (2 * (3 * (u i) ^ 2 + a)) * (u i) +
            8 * ((u i) ^ 3 + a * (u i) + b))) := by
  let u : Fin d → ZMod p := fun i => Point.xCoord (halfPoint point d i)
  let B := invariantXUnit a b (2 * d + 1) (by omega)
  let C₀ := invariantYUnit a b (2 * d + 1) (by omega)
  have hb0 : PowerSeries.coeff 0 B = 1 := by
    simpa only [PowerSeries.coeff_zero_eq_constantCoeff_apply] using
      invariant_x_unit_constant a b (2 * d + 1) (by omega)
  have hc0 : PowerSeries.coeff 0 C₀ = 1 := by
    simpa only [PowerSeries.coeff_zero_eq_constantCoeff_apply] using
      invariant_y_unit_constant a b (2 * d + 1) (by omega)
  have hb1 : PowerSeries.coeff 1 B = 0 := by
    have h := (PowerSeries.nat_le_order_iff.mp
      (invariant_x_unit_close a b (2 * d + 1) (by omega))) 1 (by decide)
    simpa [B] using h
  have hb2 : PowerSeries.coeff 2 B = 0 := by
    have h := (PowerSeries.nat_le_order_iff.mp
      (invariant_x_unit_close a b (2 * d + 1) (by omega))) 2 (by decide)
    simpa [B] using h
  have hc1 : PowerSeries.coeff 1 C₀ = 0 :=
    invariant_y_unit_low_zero a b (2 * d + 1) 1
      (by omega) (by decide) (by decide)
  have hc2 : PowerSeries.coeff 2 C₀ = 0 :=
    invariant_y_unit_low_zero a b (2 * d + 1) 2
      (by omega) (by decide) (by decide)
  have hpair (i : Fin d) := paired_unit_first_cells B C₀ (u i)
    (2 * (3 * (u i) ^ 2 + a))
    (8 * ((u i) ^ 3 + a * (u i) + b))
    hb0 hb1 hb2 hc0 hc1 hc2
  dsimp only
  constructor
  · change PowerSeries.coeff 0
      (∑ i : Fin d,
        pairedUnit B C₀ (u i) (2 * (3 * (u i) ^ 2 + a))
          (8 * ((u i) ^ 3 + a * (u i) + b))) = _
    rw [map_sum]
    apply Finset.sum_congr rfl
    intro i _
    exact (hpair i).1
  · change PowerSeries.coeff 2
      (∑ i : Fin d,
        pairedUnit B C₀ (u i) (2 * (3 * (u i) ^ 2 + a))
          (8 * ((u i) ^ 3 + a * (u i) + b))) = _
    rw [map_sum]
    apply Finset.sum_congr rfl
    intro i _
    exact (hpair i).2

end Cryptopals.SEAElkiesActualVeluYExplicitSum
