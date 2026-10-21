import SEAElkiesActualKernelReciprocal

set_option autoImplicit false

/-! Convert the actual finite kernel-point derivative sum into the
evaluated cyclic polynomial's rational logarithmic derivative. -/
namespace Cryptopals.SEAElkiesActualKernelPairSum

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesActualFunctionFieldLift
open SEAElkiesActualKernelReciprocal
open WeierstrassCurve.Affine

theorem actual_kernel_pair_sum
    (p d : ℕ) [Fact (Nat.Prime p)] (characteristic : 3 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄(ZMod p)).toAffine.Point) :
    let X := sourceX p d a b
    let Y := sourceY p d a b
    let P := cyclicKernel WeierstrassCurve.Affine.Point.xCoord point d
    let u : Fin d → ZMod p := fun i =>
      WeierstrassCurve.Affine.Point.xCoord (halfPoint point d i)
    ∑ i : Fin d, 2 * Y / (X - HahnSeries.C (u i)) =
      (2 * Y * Polynomial.aeval X P.derivative) /
        Polynomial.aeval X P := by
  dsimp only
  let X := sourceX p d a b
  let Y := sourceY p d a b
  let P := cyclicKernel WeierstrassCurve.Affine.Point.xCoord point d
  let u : Fin d → ZMod p := fun i =>
    WeierstrassCurve.Affine.Point.xCoord (halfPoint point d i)
  have hrec := actual_kernel_reciprocal_sum
    p d characteristic a b point
  dsimp only at hrec
  calc
    (∑ i : Fin d, 2 * Y / (X - HahnSeries.C (u i))) =
        2 * Y * (∑ i : Fin d, (X - HahnSeries.C (u i))⁻¹) := by
      simp only [div_eq_mul_inv, Finset.mul_sum]
    _ = 2 * Y *
        (Polynomial.aeval X P.derivative / Polynomial.aeval X P) := by
      rw [← hrec]
    _ = (2 * Y * Polynomial.aeval X P.derivative) /
        Polynomial.aeval X P := by ring

end Cryptopals.SEAElkiesActualKernelPairSum
