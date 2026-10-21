import SEAElkiesCheckedActualTarget
import SEAElkiesActualTargetFullCells

set_option autoImplicit false
set_option linter.style.haveILetI false

/-! A rational, checked cyclic kernel's coefficient-derived Vélu target
feeds the mathematical host recurrence, which recovers every coefficient
of that same kernel. -/
namespace Cryptopals.SEAElkiesCheckedActualHostRecovery

open Polynomial QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesCheckedActualTarget SEAElkiesActualTargetFullCells
open SEAElkiesNormalizedQuotient SEAElkiesHostTargetCells
open SEAElkiesWpHostBridge SEAElkiesKernelSeriesExtraction
open SEAVeluNewtonThree WeierstrassCurve.Affine

theorem checked_rational_kernel_host_recovery
    (p d : ℕ) [Fact (Nat.Prime p)]
    (degreeMin : 2 < d) (bound : 2 * d + 1 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point)
    (order : addOrderOf point = 2 * d + 1)
    (kernel : (ZMod p)[X]) (monic : kernel.Monic)
    (degree : kernel.natDegree = d)
    (closure : ∀ i : Fin d,
      kernel.eval (Point.xCoord (halfPoint point d i)) = 0) :
    let head : Head (ZMod p) :=
      ⟨if 1 ≤ d then kernel.coeff (d - 1) else 0,
       if 2 ≤ d then kernel.coeff (d - 2) else 0,
       if 3 ≤ d then kernel.coeff (d - 3) else 0⟩
    let source := actualSourceCoefficients a b (2 * d + 1) (by omega)
    ∃ targetA targetB coordinateSum : ZMod p,
      targetFromHead a b d head =
        (targetA, targetB, coordinateSum) ∧
      ∀ j ≤ d,
        kernelCoefficient source
            (elkiesLogarithm (2 * d + 1) coordinateSum source
              (hostCurveCoefficient targetA targetB d)) d j =
          kernel.coeff j := by
  let e := Point.equivBaseChangeSelf (shortCurve a b)
  let point' := e point
  have order' : addOrderOf point' = 2 * d + 1 := by
    rw [show addOrderOf point' = addOrderOf point from
      AddEquiv.addOrderOf_eq e point]
    exact order
  letI := cyclicFintype point' d order'
  let W := veluCurve (shortCurve a b) (AddSubgroup.zmultiples point')
  let roots := (Finset.univ.toList : List (Fin d)).map
    fun i => Point.xCoord (halfPoint point' d i)
  have htarget := checked_kernel_target_eq_actual_quotient
    p d degreeMin bound a b point order kernel monic degree closure
  have hkernel := checked_kernel_base_change
    a b point d order kernel monic degree closure
  have hhost := host_actual_quotient_recovers_cyclic_kernel
    p d (by omega) bound a b point' order'
  dsimp only at htarget hhost
  refine ⟨W.a₄, W.a₆, roots.sum, htarget, ?_⟩
  intro j within
  have hj := hhost j within
  rw [← hkernel] at hj
  have hsum : roots.sum =
      ∑ i : Fin d, Point.xCoord (halfPoint point' d i) := by
    simp [roots]
  rw [hsum]
  exact hj

end Cryptopals.SEAElkiesCheckedActualHostRecovery
