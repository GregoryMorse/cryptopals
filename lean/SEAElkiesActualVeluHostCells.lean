import SEAElkiesActualVeluSingleError
import SEAElkiesActualVeluErrorOrder
import SEAElkiesActualKernelPairSum
import SEAElkiesActualVeluHostPrefix

set_option autoImplicit false

/-! The actual finite cyclic Vélu quotient has the host's weighted
second-logarithmic coefficients throughout its retained source prefix. -/
namespace Cryptopals.SEAElkiesActualVeluHostCells

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesActualFunctionFieldLift SEAElkiesActualVeluSingleError
open SEAElkiesActualVeluErrorOrder SEAElkiesActualKernelPairSum
open SEAElkiesActualVeluHostPrefix SEAElkiesActualWpUnit
open SEAElkiesWpHostBridge SEAElkiesCanonicalQuotient
open SEAElkiesDerivativePrefix WeierstrassCurve.Affine

theorem actual_velu_x_host_even_cell
    (p d : ℕ) [Fact (Nat.Prime p)]
    (degree : 0 < d) (bound : 2 * d + 1 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄(ZMod p)).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1)
    (k : ℕ) (within : k < d) :
    let X := sourceX p d a b
    let u : Fin d → ZMod p := fun i => Point.xCoord (halfPoint point d i)
    let U : Fin d → LaurentSeries (ZMod p) := fun i => HahnSeries.C (u i)
    let H := cyclicLogDerivative p d a b point
      (actualSourceCoefficients a b (2 * d + 1) (by omega))
    letI := cyclicFintype point d order
    (sourceFunctionFieldLift p d (by omega) a b
      (veluX (shortCurve a b) (AddSubgroup.zmultiples point))).coeff
        ((2 * k : ℕ) : ℤ) =
      (((((2 * d + 1 : ℕ) : LaurentSeries (ZMod p)) * X) -
          2 * (∑ i : Fin d, U i)) : LaurentSeries (ZMod p)).coeff
        ((2 * k : ℕ) : ℤ) -
        (2 : ZMod p) * PowerSeries.coeff k (evenSecondLogOperator H) := by
  dsimp only
  let _ := cyclicFintype point d order
  have hform := actual_velu_x_single_residual_form
    p d (by omega) a b point order
  have hpair := actual_kernel_pair_sum p d (by omega) a b point
  have hzero := actual_velu_error_even_prefix_zero
    p d degree bound a b point k within
  dsimp only at hform hpair hzero
  have hpairD := congrArg (LaurentSeries.derivative (ZMod p)) hpair
  conv at hform => rhs; rw [hpairD]
  have hcoeff := congrArg
    (fun q : LaurentSeries (ZMod p) => q.coeff ((2 * k : ℕ) : ℤ)) hform
  simp only [HahnSeries.coeff_add, HahnSeries.coeff_sub] at hcoeff
  rw [hzero, add_zero] at hcoeff
  have hhost := actual_kernel_invariant_second_host_even_prefix
    p d degree bound a b point k within
  dsimp only at hhost
  rw [hhost] at hcoeff
  exact hcoeff

end Cryptopals.SEAElkiesActualVeluHostCells
