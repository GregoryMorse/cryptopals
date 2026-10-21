import SEAElkiesSignedScanLeafReturn

set_option autoImplicit false

/-! An already identified full cyclic x-kernel supplies the scan's
monicity, degree, and every half-multiple root directly. -/
namespace Cryptopals.SEAElkiesSignedScanKernelWitness

open Polynomial SEAElkiesCyclicKernel

theorem full_kernel_supplies_scan
    (p d : Nat) [Fact (Nat.Prime p)]
    (a b : Int)
    {K : Type} [Field K] [Algebra (ZMod p) K] [DecidableEq K]
    [(QuadraticTwistCount.shortCurve
      (a : K) (b : K)).IsElliptic]
    (point : (QuadraticTwistCount.shortCurve
      (a : K) (b : K)).Point)
    (kernel : Polynomial (ZMod p))
    (full : kernel.map (algebraMap (ZMod p) K) =
      cyclicKernel WeierstrassCurve.Affine.Point.xCoord point d) :
    (kernel.map (algebraMap (ZMod p) K)).Monic ∧
    (kernel.map (algebraMap (ZMod p) K)).natDegree = d ∧
    (∀ i : Fin d,
      kernel.eval₂ (algebraMap (ZMod p) K)
        (WeierstrassCurve.Affine.Point.xCoord (halfPoint point d i)) = 0) := by
  refine ⟨?_, ?_, ?_⟩
  · rw [full]
    exact cyclic_kernel_monic _ point d
  · rw [full]
    exact cyclic_kernel_degree _ point d
  · intro i
    have root : (cyclicKernel WeierstrassCurve.Affine.Point.xCoord
        point d).eval
        (WeierstrassCurve.Affine.Point.xCoord (halfPoint point d i)) = 0 := by
      simp [cyclicKernel, Polynomial.eval_prod,
        Finset.prod_eq_zero_iff]
      exact ⟨i, sub_self _⟩
    rw [← full] at root
    simpa only [Polynomial.eval_map] using root

end Cryptopals.SEAElkiesSignedScanKernelWitness
