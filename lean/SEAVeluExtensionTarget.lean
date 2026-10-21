import SEAVeluTargetMap
import SEAVeluCheckedTarget

set_option autoImplicit false

/-! A checked cyclic kernel over an extension field has the root-sum
target obtained by mapping the base-field source array target. This
does not yet identify the extension-field quotient curve. -/
namespace Cryptopals.SEAVeluExtensionTarget

open Polynomial QuadraticTwistCount SEAElkiesCyclicKernel
open SEAVeluSourceArrayHead SEAVeluTargetMap SEAVeluCheckedTarget
open WeierstrassCurve.Affine

theorem checked_extension_kernel_target_from_array
    (p d : Nat) [Fact (Nat.Prime p)]
    (a b : ZMod p)
    {K : Type*} [Field K] [DecidableEq K]
    (hom : RingHom (ZMod p) K)
    [(shortCurve (hom a) (hom b)).IsElliptic]
    (point : (shortCurve (hom a) (hom b)).Point)
    (order : addOrderOf point = 2 * d + 1)
    (coefficients : List (ZMod p))
    (length : coefficients.length = d + 1)
    (top : coefficients.getD d 0 = 1)
    (closure : forall i : Fin d,
      ((listPolynomial coefficients).map hom).eval
        (Point.xCoord (halfPoint point d i)) = 0) :
    let e := Point.equivBaseChangeSelf (shortCurve (hom a) (hom b))
    let roots := (Finset.univ.toList : List (Fin d)).map
      (fun i => Point.xCoord (halfPoint (e point) d i))
    mapTarget hom (sourceArrayTarget a b coefficients) =
      (hom a - 5 * (6 * (roots.map (fun u => u ^ 2)).sum + 2 * hom a * d),
       hom b - 7 * (10 * (roots.map (fun u => u ^ 3)).sum +
         6 * hom a * roots.sum + 4 * hom b * d),
       roots.sum) := by
  have shape := listPolynomial_monic_degree coefficients d length top
  have mappedMonic : ((listPolynomial coefficients).map hom).Monic :=
    shape.1.map hom
  have mappedDegree : ((listPolynomial coefficients).map hom).natDegree = d := by
    rw [Polynomial.natDegree_map_eq_of_injective hom.injective]
    exact shape.2
  have target := checked_kernel_target_from_coefficients
    (hom a) (hom b) point d order
    ((listPolynomial coefficients).map hom)
    mappedMonic mappedDegree closure
  dsimp only at target
  rw [source_array_target_eq_polynomial_target' a b coefficients d length]
  rw [target_from_head_map]
  rw [polynomial_head_map]
  exact target

end Cryptopals.SEAVeluExtensionTarget
