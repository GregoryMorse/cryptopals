import SEAElkiesActualVeluYLift
import SEAElkiesActualVeluYRegularSum
import SEAElkiesActualVeluYExplicitSum

set_option autoImplicit false

/-! The genuine cyclic Vélu ordinate retains the source's leading Laurent
part: their difference is a positive-order power-series correction. -/
namespace Cryptopals.SEAElkiesActualVeluYNormalized

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesActualFunctionFieldLift SEAElkiesActualVeluYLift
open SEAElkiesActualVeluYRegularSum WeierstrassCurve.Affine
open SEAElkiesActualVeluYExplicitSum

theorem actual_velu_y_positive_correction_explicit
    (p d : ℕ) [Fact (Nat.Prime p)] (characteristic : 3 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄(ZMod p)).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1) :
    letI := cyclicFintype point d order
    sourceFunctionFieldLift p d characteristic a b
        (veluY (shortCurve a b) (AddSubgroup.zmultiples point)) =
      sourceY p d a b + HahnSeries.single 1 1 *
        (actualKernelYUnitCorrection p d a b point :
          LaurentSeries (ZMod p)) := by
  have hV := actual_kernel_y_correction_explicit p d a b point
  dsimp only at hV
  have h := actual_velu_y_laurent_rational_sum
    p d characteristic a b point order
  dsimp only at h
  simp only [LaurentSeries.algebraMap_apply] at h
  rw [hV] at h
  exact h

theorem actual_velu_y_positive_correction
    (p d : ℕ) [Fact (Nat.Prime p)] (characteristic : 3 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄(ZMod p)).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1) :
    let Y := sourceY p d a b
    letI := cyclicFintype point d order
    ∃ V : PowerSeries (ZMod p),
      sourceFunctionFieldLift p d characteristic a b
          (veluY (shortCurve a b) (AddSubgroup.zmultiples point)) =
        Y + HahnSeries.single 1 1 * (V : LaurentSeries (ZMod p)) := by
  dsimp only
  obtain ⟨V, hV⟩ := actual_kernel_y_correction_regular p d a b point
  dsimp only at hV
  have h := actual_velu_y_laurent_rational_sum
    p d characteristic a b point order
  dsimp only at h
  simp only [LaurentSeries.algebraMap_apply] at h
  rw [hV] at h
  exact ⟨V, h⟩

end Cryptopals.SEAElkiesActualVeluYNormalized
