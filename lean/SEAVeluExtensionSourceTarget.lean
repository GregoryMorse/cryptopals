import SEAVeluExtensionTarget
import SEAVeluIntegerTargetBridge
import SchoofIntBridge

set_option autoImplicit false

/-! An integer low-first monic host kernel with checked cyclic closure
has a target whose reduction and extension-field image equal the
complete cyclic kernel root-sum target. -/
namespace Cryptopals.SEAVeluExtensionSourceTarget

open Polynomial QuadraticTwistCount SEAElkiesCyclicKernel
open SchoofIntBridge SEAVeluSourceArrayHead
open SEAVeluTargetMap SEAVeluIntegerTargetBridge SEAVeluExtensionTarget
open WeierstrassCurve.Affine

theorem checked_extension_target_from_integer_array
    (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (initial : List Int)
    {K : Type*} [Field K] [DecidableEq K]
    (hom : RingHom (ZMod p) K)
    [(shortCurve (hom (a : ZMod p)) (hom (b : ZMod p))).IsElliptic]
    (point : (shortCurve (hom (a : ZMod p)) (hom (b : ZMod p))).Point)
    (order : addOrderOf point = 2 * initial.length + 1)
    (closure : forall i : Fin initial.length,
      ((listPolynomial (castCoefficients p (initial ++ [1]))).map hom).eval
        (Point.xCoord (halfPoint point initial.length i)) = 0) :
    let e := Point.equivBaseChangeSelf
      (shortCurve (hom (a : ZMod p)) (hom (b : ZMod p)))
    let roots := (Finset.univ.toList : List (Fin initial.length)).map
      (fun i => Point.xCoord (halfPoint (e point) initial.length i))
    mapTarget hom (castTarget p (integerTarget p a b (initial ++ [1]))) =
      (hom (a : ZMod p) - 5 *
        (6 * (roots.map (fun u => u ^ 2)).sum +
          2 * hom (a : ZMod p) * initial.length),
       hom (b : ZMod p) - 7 *
        (10 * (roots.map (fun u => u ^ 3)).sum +
          6 * hom (a : ZMod p) * roots.sum +
          4 * hom (b : ZMod p) * initial.length),
       roots.sum) := by
  have length : (castCoefficients p (initial ++ [1])).length =
      initial.length + 1 := by
    simp [castCoefficients_length]
  have top : (castCoefficients p (initial ++ [1])).getD
      initial.length 0 = 1 := by
    rw [castCoefficients_append]
    rw [List.getD_append_right (castCoefficients p initial)
      (castCoefficients p [1]) (0 : ZMod p) initial.length
      (by simp [castCoefficients_length])]
    simp [castCoefficients_length, castCoefficients]
  rw [integer_target_cast]
  exact checked_extension_kernel_target_from_array
    p initial.length (a : ZMod p) (b : ZMod p) hom
    point order (castCoefficients p (initial ++ [1]))
    length top closure

end Cryptopals.SEAVeluExtensionSourceTarget
