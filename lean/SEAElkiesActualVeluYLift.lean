import SEAElkiesActualFunctionFieldLift
import SEAElkiesVeluYPair

set_option autoImplicit false

/-! Transport the genuine cyclic Vélu y-coordinate into the source curve's
invariant-parameter Laurent field. Paired kernel points contribute a rational
multiple of the source ordinate, matching the normalized x-transport. -/
namespace Cryptopals.SEAElkiesActualVeluYLift

open QuadraticTwistCount SEAElkiesCyclicKernel SEAElkiesVeluYPair
open SEAElkiesActualFunctionFieldLift WeierstrassCurve.Affine

theorem actual_velu_y_laurent_rational_sum
    (p d : ℕ) [Fact (Nat.Prime p)] (characteristic : 3 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄(ZMod p)).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1) :
    let X := sourceX p d a b
    let Y := sourceY p d a b
    let u : Fin d → LaurentSeries (ZMod p) := fun i =>
      algebraMap (ZMod p) (LaurentSeries (ZMod p))
        (Point.xCoord (halfPoint point d i))
    letI := cyclicFintype point d order
    sourceFunctionFieldLift p d characteristic a b
        (veluY (shortCurve a b) (AddSubgroup.zmultiples point)) =
      Y + ∑ i : Fin d,
        Y *
          (-(2 * (3 * (u i) ^ 2 +
            algebraMap (ZMod p) (LaurentSeries (ZMod p)) a) /
              (X - u i) ^ 2) -
            8 * ((u i) ^ 3 +
              algebraMap (ZMod p) (LaurentSeries (ZMod p)) a * u i +
              algebraMap (ZMod p) (LaurentSeries (ZMod p)) b) /
                (X - u i) ^ 3) := by
  dsimp only
  let W := shortCurve a b
  let L := LaurentSeries (ZMod p)
  let A := algebraMap (ZMod p) W.FunctionField
  let B := algebraMap (ZMod p) L
  let φ := sourceFunctionFieldLift p d characteristic a b
  let u₀ : Fin d → ZMod p := fun i => Point.xCoord (halfPoint point d i)
  have hX : φ W.genericX = sourceX p d a b :=
    sourceFunctionFieldLift_genericX p d characteristic a b
  have hY : φ W.genericY = sourceY p d a b :=
    sourceFunctionFieldLift_genericY p d characteristic a b
  have hconstant (c : ZMod p) : φ (A c) = B c := φ.commutes c
  have hterm (i : Fin d) :
      φ (W.genericY *
        (-(2 * (3 * (A (u₀ i)) ^ 2 + A a) /
            (W.genericX - A (u₀ i)) ^ 2) -
          8 * ((A (u₀ i)) ^ 3 + A a * A (u₀ i) + A b) /
            (W.genericX - A (u₀ i)) ^ 3)) =
        sourceY p d a b *
          (-(2 * (3 * (B (u₀ i)) ^ 2 + B a) /
              (sourceX p d a b - B (u₀ i)) ^ 2) -
            8 * ((B (u₀ i)) ^ 3 + B a * B (u₀ i) + B b) /
              (sourceX p d a b - B (u₀ i)) ^ 3) := by
    simp only [map_mul, map_sub, map_neg, map_div₀, map_pow,
      map_add, map_ofNat, hX, hY, hconstant]
  have h := short_velu_y_rational_kernel_sum a b point d order
  dsimp only at h
  apply_fun φ at h
  simp only [map_add, map_sum] at h
  dsimp only [W, A, B, L, u₀] at hterm hY
  simpa only [hY, hterm] using h

end Cryptopals.SEAElkiesActualVeluYLift
