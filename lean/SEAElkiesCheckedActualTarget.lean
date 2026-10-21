import SEAElkiesActualVeluTargetCurve
import SEAVeluCheckedTarget

set_option autoImplicit false
set_option linter.style.haveILetI false

/-! A checked rational cyclic kernel's coefficient-derived target now
matches the coefficients of the *actual* Vélu quotient, rather than
only a candidate with the same root sums. -/
namespace Cryptopals.SEAElkiesCheckedActualTarget

open Polynomial QuadraticTwistCount SEAElkiesCyclicKernel
open SEAVeluCheckedTarget SEAVeluNewtonThree
open SEAElkiesActualVeluTargetCurve
open WeierstrassCurve.Affine

theorem checked_kernel_target_eq_actual_quotient
    (p d : ℕ) [Fact (Nat.Prime p)]
    (degreeMin : 2 < d) (bound : 2 * d + 1 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point)
    (order : addOrderOf point = 2 * d + 1)
    (kernel : (ZMod p)[X]) (monic : kernel.Monic)
    (degree : kernel.natDegree = d)
    (closure : ∀ i : Fin d,
      kernel.eval (Point.xCoord (halfPoint point d i)) = 0) :
    let e := Point.equivBaseChangeSelf (shortCurve a b)
    let point' := e point
    let roots := (Finset.univ.toList : List (Fin d)).map
      fun i => Point.xCoord (halfPoint point' d i)
    let order' : addOrderOf point' = 2 * d + 1 :=
      (AddEquiv.addOrderOf_eq e point).trans order
    letI := cyclicFintype point' d order'
    let W := veluCurve (shortCurve a b) (AddSubgroup.zmultiples point')
    targetFromHead a b d
        ⟨if 1 ≤ d then kernel.coeff (d - 1) else 0,
         if 2 ≤ d then kernel.coeff (d - 2) else 0,
         if 3 ≤ d then kernel.coeff (d - 3) else 0⟩ =
      (W.a₄, W.a₆, roots.sum) := by
  let e := Point.equivBaseChangeSelf (shortCurve a b)
  let point' := e point
  have order' : addOrderOf point' = 2 * d + 1 := by
    rw [show addOrderOf point' = addOrderOf point from
      AddEquiv.addOrderOf_eq e point]
    exact order
  letI := cyclicFintype point' d order'
  have checked := checked_kernel_target_from_coefficients
    a b point d order kernel monic degree closure
  have actual := actual_velu_curve_coefficients
    p d degreeMin bound a b point' order'
  dsimp only at checked actual
  dsimp only
  rw [actual.1, actual.2]
  exact checked

end Cryptopals.SEAElkiesCheckedActualTarget
