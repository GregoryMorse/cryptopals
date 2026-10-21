import SEAVeluGenericFunctionFieldLift
import SEAElkiesVeluPair
import SEAElkiesVeluYPair

set_option autoImplicit false
set_option linter.style.haveILetI false

/-! The *actual* finite cyclic Vélu coordinates transported to the generic
extension-field Laurent completion. Both x and y are rational functions of
the lifted source coordinates, with no target-curve assumption. -/
namespace Cryptopals.SEAVeluGenericActualLift

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesVeluPair SEAElkiesVeluYPair
open SEAVeluGenericFunctionFieldLift WeierstrassCurve.Affine

variable {F : Type*} [Field F] [DecidableEq F]

theorem actual_velu_x_laurent_rational_sum_at_limit
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄F).toAffine.Point)
    (d : Nat) (order : addOrderOf point = 2 * d + 1)
    (twoNonzero : (2 : F) ≠ 0)
    (limit : Nat) (positive : 1 ≤ limit) :
    let X := sourceX a b limit positive
    let u : Fin d → LaurentSeries F := fun i =>
      algebraMap F (LaurentSeries F)
        (Point.xCoord (halfPoint point d i))
    letI := cyclicFintype point d order
    sourceFunctionFieldLift a b limit twoNonzero positive
        (veluX (shortCurve a b) (AddSubgroup.zmultiples point)) =
      X + ∑ i : Fin d,
        (2 * (3 * (u i) ^ 2 +
            algebraMap F (LaurentSeries F) a) /
            (X - u i) +
          4 * ((u i) ^ 3 +
            algebraMap F (LaurentSeries F) a * u i +
            algebraMap F (LaurentSeries F) b) /
              (X - u i) ^ 2) := by
  dsimp only
  have h := short_velu_x_rational_kernel_sum a b point d order
  dsimp only at h
  apply_fun (sourceFunctionFieldLift a b limit twoNonzero
    positive) at h
  simpa [sourceFunctionFieldLift_genericX, map_ofNat] using h

theorem actual_velu_x_laurent_rational_sum
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄F).toAffine.Point)
    (d : Nat) (order : addOrderOf point = 2 * d + 1)
    (twoNonzero : (2 : F) ≠ 0) :
    let X := sourceX a b (2 * d + 1) (by omega)
    let u : Fin d → LaurentSeries F := fun i =>
      algebraMap F (LaurentSeries F)
        (Point.xCoord (halfPoint point d i))
    letI := cyclicFintype point d order
    sourceFunctionFieldLift a b (2 * d + 1) twoNonzero (by omega)
        (veluX (shortCurve a b) (AddSubgroup.zmultiples point)) =
      X + ∑ i : Fin d,
        (2 * (3 * (u i) ^ 2 +
            algebraMap F (LaurentSeries F) a) /
            (X - u i) +
          4 * ((u i) ^ 3 +
            algebraMap F (LaurentSeries F) a * u i +
            algebraMap F (LaurentSeries F) b) /
              (X - u i) ^ 2) := by
  exact actual_velu_x_laurent_rational_sum_at_limit a b point d order twoNonzero
    (2 * d + 1) (by omega)

theorem actual_velu_y_laurent_rational_sum_at_limit
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄F).toAffine.Point)
    (d : Nat) (order : addOrderOf point = 2 * d + 1)
    (twoNonzero : (2 : F) ≠ 0)
    (limit : Nat) (positive : 1 ≤ limit) :
    let X := sourceX a b limit positive
    let Y := sourceY a b limit positive
    let u : Fin d → LaurentSeries F := fun i =>
      algebraMap F (LaurentSeries F)
        (Point.xCoord (halfPoint point d i))
    letI := cyclicFintype point d order
    sourceFunctionFieldLift a b limit twoNonzero positive
        (veluY (shortCurve a b) (AddSubgroup.zmultiples point)) =
      Y + ∑ i : Fin d,
        Y *
          (-(2 * (3 * (u i) ^ 2 +
            algebraMap F (LaurentSeries F) a) /
              (X - u i) ^ 2) -
            8 * ((u i) ^ 3 +
              algebraMap F (LaurentSeries F) a * u i +
              algebraMap F (LaurentSeries F) b) /
                (X - u i) ^ 3) := by
  dsimp only
  let W := shortCurve a b
  let L := LaurentSeries F
  let A := algebraMap F W.FunctionField
  let B := algebraMap F L
  let phi := sourceFunctionFieldLift a b limit twoNonzero
    positive
  let u0 : Fin d → F := fun i => Point.xCoord (halfPoint point d i)
  have hX : phi W.genericX = sourceX a b limit positive :=
    sourceFunctionFieldLift_genericX a b limit twoNonzero
      positive
  have hY : phi W.genericY = sourceY a b limit positive :=
    sourceFunctionFieldLift_genericY a b limit twoNonzero
      positive
  have hconstant (c : F) : phi (A c) = B c := phi.commutes c
  have hterm (i : Fin d) :
      phi (W.genericY *
        (-(2 * (3 * (A (u0 i)) ^ 2 + A a) /
            (W.genericX - A (u0 i)) ^ 2) -
          8 * ((A (u0 i)) ^ 3 + A a * A (u0 i) + A b) /
            (W.genericX - A (u0 i)) ^ 3)) =
        sourceY a b limit positive *
          (-(2 * (3 * (B (u0 i)) ^ 2 + B a) /
              (sourceX a b limit positive - B (u0 i)) ^ 2) -
            8 * ((B (u0 i)) ^ 3 + B a * B (u0 i) + B b) /
              (sourceX a b limit positive - B (u0 i)) ^ 3) := by
    simp only [map_mul, map_sub, map_neg, map_div₀, map_pow,
      map_add, map_ofNat, hX, hY, hconstant]
  have h := short_velu_y_rational_kernel_sum a b point d order
  dsimp only at h
  apply_fun phi at h
  simp only [map_add, map_sum] at h
  dsimp only [W, A, B, L, u0] at hterm hY
  simpa only [hY, hterm] using h

theorem actual_velu_y_laurent_rational_sum
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄F).toAffine.Point)
    (d : Nat) (order : addOrderOf point = 2 * d + 1)
    (twoNonzero : (2 : F) ≠ 0) :
    let X := sourceX a b (2 * d + 1) (by omega)
    let Y := sourceY a b (2 * d + 1) (by omega)
    let u : Fin d → LaurentSeries F := fun i =>
      algebraMap F (LaurentSeries F)
        (Point.xCoord (halfPoint point d i))
    letI := cyclicFintype point d order
    sourceFunctionFieldLift a b (2 * d + 1) twoNonzero (by omega)
        (veluY (shortCurve a b) (AddSubgroup.zmultiples point)) =
      Y + ∑ i : Fin d,
        Y *
          (-(2 * (3 * (u i) ^ 2 +
            algebraMap F (LaurentSeries F) a) /
              (X - u i) ^ 2) -
            8 * ((u i) ^ 3 +
              algebraMap F (LaurentSeries F) a * u i +
              algebraMap F (LaurentSeries F) b) /
                (X - u i) ^ 3) := by
  exact actual_velu_y_laurent_rational_sum_at_limit a b point d order twoNonzero
    (2 * d + 1) (by omega)

end Cryptopals.SEAVeluGenericActualLift
