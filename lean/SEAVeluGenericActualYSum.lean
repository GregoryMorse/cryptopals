import SEAVeluGenericActualYPair
import SEAElkiesActualYLow
import SEAElkiesActualYUnit
import SEAElkiesLowOrder
import SEAElkiesCyclicKernel

set_option autoImplicit false

/-! The full extension-field cyclic ordinate correction is an exact finite
sum of regular opposite-point witnesses. Its first two cells are the
quantities needed to identify the actual quotient coefficients. -/
namespace Cryptopals.SEAVeluGenericActualYSum

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAVeluGenericFunctionFieldLift SEAVeluGenericActualYPair
open SEAElkiesInvariantXUnit SEAElkiesInvariantCurveEquation
open SEAElkiesActualYLow SEAElkiesActualYUnit
open SEAElkiesLowOrder SEAVeluYCorrectionCells
open WeierstrassCurve.Affine

variable {F : Type*} [Field F] [DecidableEq F]

noncomputable def actualKernelYUnitCorrectionAtLimit
    (a b : F) (point : ((shortCurve a b)⁄F).toAffine.Point)
    (d limit : Nat) (positive : 1 ≤ limit) : PowerSeries F :=
  let B := invariantXUnit a b limit positive
  let C0 := invariantYUnit a b limit positive
  ∑ i : Fin d,
    pairedUnit B C0 (Point.xCoord (halfPoint point d i))
      (2 * (3 * (Point.xCoord (halfPoint point d i)) ^ 2 + a))
      (8 * ((Point.xCoord (halfPoint point d i)) ^ 3 +
        a * Point.xCoord (halfPoint point d i) + b))

noncomputable def actualKernelYUnitCorrection
    (a b : F) (point : ((shortCurve a b)⁄F).toAffine.Point)
    (d : Nat) : PowerSeries F :=
  actualKernelYUnitCorrectionAtLimit a b point d (2 * d + 1) (by omega)

theorem actual_kernel_y_correction_explicit_at_limit
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄F).toAffine.Point)
    (d limit : Nat) (positive : 1 ≤ limit) :
    let X := sourceX a b limit positive
    let Y := sourceY a b limit positive
    let u : Fin d → F := fun i => Point.xCoord (halfPoint point d i)
    (∑ i : Fin d,
      Y *
        (-(2 * (3 * (HahnSeries.C (u i) : LaurentSeries F) ^ 2 +
              HahnSeries.C a) / (X - HahnSeries.C (u i)) ^ 2) -
          8 * ((HahnSeries.C (u i) : LaurentSeries F) ^ 3 +
              HahnSeries.C a * HahnSeries.C (u i) + HahnSeries.C b) /
              (X - HahnSeries.C (u i)) ^ 3)) =
      HahnSeries.single 1 1 *
        (actualKernelYUnitCorrectionAtLimit a b point d limit positive : LaurentSeries F) := by
  dsimp only
  let u : Fin d → F := fun i => Point.xCoord (halfPoint point d i)
  let B := invariantXUnit a b limit positive
  let C0 := invariantYUnit a b limit positive
  calc
    (∑ i : Fin d,
      sourceY a b limit positive *
        (-(2 * (3 * (HahnSeries.C (u i) : LaurentSeries F) ^ 2 +
              HahnSeries.C a) /
              (sourceX a b limit positive - HahnSeries.C (u i)) ^ 2) -
          8 * ((HahnSeries.C (u i) : LaurentSeries F) ^ 3 +
              HahnSeries.C a * HahnSeries.C (u i) + HahnSeries.C b) /
              (sourceX a b limit positive - HahnSeries.C (u i)) ^ 3)) =
        ∑ i : Fin d,
          HahnSeries.single 1 1 *
            (pairedUnit B C0 (u i) (2 * (3 * (u i) ^ 2 + a))
              (8 * ((u i) ^ 3 + a * (u i) + b)) : LaurentSeries F) := by
      apply Finset.sum_congr rfl
      intro i _
      exact actual_pair_y_correction_explicit a b (u i)
        limit positive
    _ = HahnSeries.single 1 1 *
        (∑ i : Fin d,
          (pairedUnit B C0 (u i) (2 * (3 * (u i) ^ 2 + a))
            (8 * ((u i) ^ 3 + a * (u i) + b)) : LaurentSeries F)) := by
      rw [Finset.mul_sum]
    _ = HahnSeries.single 1 1 *
        (actualKernelYUnitCorrectionAtLimit a b point d limit positive : LaurentSeries F) := by
      simp only [actualKernelYUnitCorrectionAtLimit, u, B, C0, map_sum]

theorem actual_kernel_y_correction_explicit
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄F).toAffine.Point)
    (d : Nat) :
    let X := sourceX a b (2 * d + 1) (by omega)
    let Y := sourceY a b (2 * d + 1) (by omega)
    let u : Fin d → F := fun i => Point.xCoord (halfPoint point d i)
    (∑ i : Fin d,
      Y *
        (-(2 * (3 * (HahnSeries.C (u i) : LaurentSeries F) ^ 2 +
              HahnSeries.C a) / (X - HahnSeries.C (u i)) ^ 2) -
          8 * ((HahnSeries.C (u i) : LaurentSeries F) ^ 3 +
              HahnSeries.C a * HahnSeries.C (u i) + HahnSeries.C b) /
              (X - HahnSeries.C (u i)) ^ 3)) =
      HahnSeries.single 1 1 *
        (actualKernelYUnitCorrection a b point d : LaurentSeries F) := by
  exact actual_kernel_y_correction_explicit_at_limit a b point d
    (2 * d + 1) (by omega)

theorem actual_kernel_y_correction_first_cells_at_limit
    (a b : F)
    (point : ((shortCurve a b)⁄F).toAffine.Point)
    (d limit : Nat) (positive : 1 ≤ limit) :
    let u : Fin d → F := fun i => Point.xCoord (halfPoint point d i)
    PowerSeries.coeff 0 (actualKernelYUnitCorrectionAtLimit a b point d limit positive) =
        (∑ i : Fin d, 2 * (3 * (u i) ^ 2 + a)) ∧
      PowerSeries.coeff 2 (actualKernelYUnitCorrectionAtLimit a b point d limit positive) =
        (∑ i : Fin d,
          (2 * (2 * (3 * (u i) ^ 2 + a)) * (u i) +
            8 * ((u i) ^ 3 + a * (u i) + b))) := by
  let u : Fin d → F := fun i => Point.xCoord (halfPoint point d i)
  let B := invariantXUnit a b limit positive
  let C0 := invariantYUnit a b limit positive
  have hb0 : PowerSeries.coeff 0 B = 1 := by
    simpa only [PowerSeries.coeff_zero_eq_constantCoeff_apply] using
      invariant_x_unit_constant a b limit positive
  have hc0 : PowerSeries.coeff 0 C0 = 1 := by
    simpa only [PowerSeries.coeff_zero_eq_constantCoeff_apply] using
      invariant_y_unit_constant a b limit positive
  have hb1 : PowerSeries.coeff 1 B = 0 := by
    have h := (PowerSeries.nat_le_order_iff.mp
      (invariant_x_unit_close a b limit positive)) 1 (by decide)
    simpa [B] using h
  have hb2 : PowerSeries.coeff 2 B = 0 := by
    have h := (PowerSeries.nat_le_order_iff.mp
      (invariant_x_unit_close a b limit positive)) 2 (by decide)
    simpa [B] using h
  have hc1 : PowerSeries.coeff 1 C0 = 0 :=
    invariant_y_unit_low_zero a b limit 1
      positive (by decide) (by decide)
  have hc2 : PowerSeries.coeff 2 C0 = 0 :=
    invariant_y_unit_low_zero a b limit 2
      positive (by decide) (by decide)
  have hpair (i : Fin d) := paired_unit_first_cells B C0 (u i)
    (2 * (3 * (u i) ^ 2 + a))
    (8 * ((u i) ^ 3 + a * (u i) + b))
    hb0 hb1 hb2 hc0 hc1 hc2
  dsimp only
  constructor
  · change PowerSeries.coeff 0
      (∑ i : Fin d,
        pairedUnit B C0 (u i) (2 * (3 * (u i) ^ 2 + a))
          (8 * ((u i) ^ 3 + a * (u i) + b))) = _
    rw [map_sum]
    apply Finset.sum_congr rfl
    intro i _
    exact (hpair i).1
  · change PowerSeries.coeff 2
      (∑ i : Fin d,
        pairedUnit B C0 (u i) (2 * (3 * (u i) ^ 2 + a))
          (8 * ((u i) ^ 3 + a * (u i) + b))) = _
    rw [map_sum]
    apply Finset.sum_congr rfl
    intro i _
    exact (hpair i).2

theorem actual_kernel_y_correction_first_cells
    (a b : F)
    (point : ((shortCurve a b)⁄F).toAffine.Point)
    (d : Nat) :
    let u : Fin d → F := fun i => Point.xCoord (halfPoint point d i)
    PowerSeries.coeff 0 (actualKernelYUnitCorrection a b point d) =
        (∑ i : Fin d, 2 * (3 * (u i) ^ 2 + a)) ∧
      PowerSeries.coeff 2 (actualKernelYUnitCorrection a b point d) =
        (∑ i : Fin d,
          (2 * (2 * (3 * (u i) ^ 2 + a)) * (u i) +
            8 * ((u i) ^ 3 + a * (u i) + b))) := by
  exact actual_kernel_y_correction_first_cells_at_limit a b point d
    (2 * d + 1) (by omega)

end Cryptopals.SEAVeluGenericActualYSum
