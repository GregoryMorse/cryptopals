import SEAElkiesActualVeluLift
import SEAElkiesLaurentVeluResidual
import Mathlib.Tactic

set_option autoImplicit false

/-! Evaluate the exact cyclic Vélu derivative discrepancy at the genuine
source coordinates. The remaining obligation is its finite-prefix order. -/
namespace Cryptopals.SEAElkiesActualVeluResidual

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesActualFunctionFieldLift SEAElkiesActualZTranscendence
open SEAElkiesLaurentVeluResidual

theorem pair_error_from_x_residual
    {F : Type*} [Field F] (X Y u A RX RY : F)
    (y_nonzero : Y ≠ 0) (distinct : X ≠ u)
    (relation : 2 * Y * RY = A * RX) :
    2 * RY / (X - u) - 2 * Y * RX / (X - u) ^ 2 =
      RX * (A / (Y * (X - u)) - 2 * Y / (X - u) ^ 2) := by
  have hsub : X - u ≠ 0 := sub_ne_zero.mpr distinct
  field_simp
  linear_combination (X - u) * relation

theorem actual_source_x_ne_constant
    (p d : ℕ) [Fact (Nat.Prime p)] (characteristic : 3 < p)
    (a b u : ZMod p) :
    sourceX p d a b ≠ HahnSeries.C u := by
  intro heq
  have ht := source_x_transcendental p d characteristic a b
  have hzero := (transcendental_iff.mp ht)
    (Polynomial.X - Polynomial.C u)
    (by simp [heq, LaurentSeries.algebraMap_apply])
  exact (Polynomial.X_sub_C_ne_zero u) hzero

theorem actual_pair_error_from_x_residual
    (p d : ℕ) [Fact (Nat.Prime p)] (characteristic : 3 < p)
    (a b u : ZMod p) :
    let X := sourceX p d a b
    let Y := sourceY p d a b
    let D := LaurentSeries.derivative (ZMod p)
    let A := 3 * X ^ 2 + HahnSeries.C a
    2 * (D Y - A) / (X - HahnSeries.C u) -
        2 * Y * (D X - 2 * Y) / (X - HahnSeries.C u) ^ 2 =
      (D X - 2 * Y) *
        (A / (Y * (X - HahnSeries.C u)) -
          2 * Y / (X - HahnSeries.C u) ^ 2) := by
  dsimp only
  exact pair_error_from_x_residual
    (sourceX p d a b) (sourceY p d a b) (HahnSeries.C u)
    (3 * (sourceX p d a b) ^ 2 + HahnSeries.C a)
    (LaurentSeries.derivative (ZMod p) (sourceX p d a b) -
      2 * sourceY p d a b)
    (LaurentSeries.derivative (ZMod p) (sourceY p d a b) -
      (3 * (sourceX p d a b) ^ 2 + HahnSeries.C a))
    (SEAElkiesActualYResidual.actual_source_y_ne_zero
      p d characteristic a b)
    (actual_source_x_ne_constant p d characteristic a b u)
    (SEAElkiesActualYResidual.actual_source_y_residual_relation p d a b)

theorem actual_kernel_rational_derivative_residual
    (p d : ℕ) [Fact (Nat.Prime p)] (characteristic : 3 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point) :
    let X := sourceX p d a b
    let Y := sourceY p d a b
    let u : Fin d → ZMod p := fun i =>
      WeierstrassCurve.Affine.Point.xCoord (halfPoint point d i)
    let D := LaurentSeries.derivative (ZMod p)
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
  have curve : (sourceY p d a b) ^ 2 =
      (sourceX p d a b) ^ 3 + HahnSeries.C a * sourceX p d a b +
        HahnSeries.C b := by
    simpa only [sourceX, sourceY] using
      (SEAElkiesActualZCurve.actual_z_coordinates_on_curve p d a b)
  exact laurent_kernel_derivative_residual a b
    (sourceX p d a b) (sourceY p d a b) d
    (fun i => WeierstrassCurve.Affine.Point.xCoord (halfPoint point d i))
    curve (fun i => actual_source_x_ne_constant p d characteristic a b _)

end Cryptopals.SEAElkiesActualVeluResidual
