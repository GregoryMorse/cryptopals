import SEAElkiesActualVeluLaurentResidual
import SEAElkiesActualVeluRegularJacobian
import SEAElkiesActualZDifferentialPrefix
import SEAVeluDifferentialOrder

set_option autoImplicit false
set_option linter.style.haveILetI false

/-! The actual cyclic quotient's finite-parameter differential error
begins at Laurent exponent `2d-2`, beyond all retained even target cells. -/
namespace Cryptopals.SEAElkiesActualVeluResidualOrder

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesActualFunctionFieldLift
open SEAElkiesActualVeluLaurentResidual
open SEAElkiesActualVeluRegularJacobian
open SEAElkiesActualZDifferentialPrefix
open SEAVeluDifferentialOrder
open SEAElkiesInvariantXUnit SEAElkiesInvariantCurveEquation
open WeierstrassCurve.Affine

theorem actual_velu_residual_high_order
    (p d : ℕ) [Fact (Nat.Prime p)]
    (degree : 0 < d) (bound : 2 * d + 1 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄(ZMod p)).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1) :
    letI := cyclicFintype point d order
    let φ := sourceFunctionFieldLift p d (by omega) a b
    ∃ V : PowerSeries (ZMod p),
      LaurentSeries.derivative (ZMod p)
          (φ (veluX (shortCurve a b) (AddSubgroup.zmultiples point))) -
        2 * φ (veluY (shortCurve a b) (AddSubgroup.zmultiples point)) =
      HahnSeries.single (((2 * d : ℕ) : ℤ) - 2) 1 *
        (V : LaurentSeries (ZMod p)) := by
  letI := cyclicFintype point d order
  let B := invariantXUnit a b (2 * d + 1) (by omega)
  let C := invariantYUnit a b (2 * d + 1) (by omega)
  let R : PowerSeries (ZMod p) :=
    PowerSeries.X * PowerSeries.derivative B - 2 * B + 2 * C
  have hdiv := actual_source_residual_divisible
    p d degree bound a b
  dsimp only at hdiv
  change (PowerSeries.X : PowerSeries (ZMod p)) ^ (2 * d + 1) ∣ R at hdiv
  obtain ⟨T, hT⟩ := hdiv
  have hsource := normalized_residual B C
  change LaurentSeries.derivative (ZMod p) (sourceX p d a b) -
      2 * sourceY p d a b =
        HahnSeries.single (-3) 1 * (R : LaurentSeries (ZMod p)) at hsource
  obtain ⟨U, hU⟩ := actual_velu_jacobian_regular p d a b point
  dsimp only at hU
  have hactual := actual_velu_laurent_differential_residual
    p d (by omega) a b point order
  dsimp only at hactual
  let u : Fin d → ZMod p := fun i => Point.xCoord (halfPoint point d i)
  have hmatch :
      (1 - ∑ i : Fin d,
          (2 * (3 *
            (algebraMap (ZMod p) (LaurentSeries (ZMod p)) (u i)) ^ 2 +
              HahnSeries.C a) /
              (sourceX p d a b -
                algebraMap (ZMod p) (LaurentSeries (ZMod p)) (u i)) ^ 2 +
            2 * (4 *
              ((algebraMap (ZMod p) (LaurentSeries (ZMod p)) (u i)) ^ 3 +
                HahnSeries.C a *
                  algebraMap (ZMod p) (LaurentSeries (ZMod p)) (u i) +
                HahnSeries.C b)) /
              (sourceX p d a b -
                algebraMap (ZMod p) (LaurentSeries (ZMod p)) (u i)) ^ 3)) =
        (U : LaurentSeries (ZMod p)) := by
    rw [← hU]
    simp only [LaurentSeries.algebraMap_apply]
    congr 1
    apply Finset.sum_congr rfl
    intro i _
    ring
  rw [hmatch, hsource, hT] at hactual
  refine ⟨T * U, ?_⟩
  exact hactual.trans (regular_factor_preserves_residual_order d T U)

theorem actual_velu_residual_prefix_zero
    (p d : ℕ) [Fact (Nat.Prime p)]
    (degree : 0 < d) (bound : 2 * d + 1 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄(ZMod p)).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1)
    (n : ℕ) (within : n < 2 * d + 1) :
    letI := cyclicFintype point d order
    let φ := sourceFunctionFieldLift p d (by omega) a b
    (LaurentSeries.derivative (ZMod p)
        (φ (veluX (shortCurve a b) (AddSubgroup.zmultiples point))) -
      2 * φ (veluY (shortCurve a b) (AddSubgroup.zmultiples point))).coeff
        ((n : ℤ) - 3) = 0 := by
  obtain ⟨V, hV⟩ := actual_velu_residual_high_order
    p d degree bound a b point order
  dsimp only
  rw [hV, HahnSeries.coeff_single_mul, PowerSeries.coeff_coe]
  have hnegative : (n : ℤ) - 3 - (((2 * d : ℕ) : ℤ) - 2) < 0 := by
    omega
  simp
  omega

end Cryptopals.SEAElkiesActualVeluResidualOrder
