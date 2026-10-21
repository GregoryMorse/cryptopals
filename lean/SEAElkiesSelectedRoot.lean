import SEAElkiesSignedScanFullKernelReturn

set_option autoImplicit false

/-! A nonzero root of an identified prime-order cyclic kernel is itself
a generator. This is the selected-component-root link needed by the scan. -/
namespace Cryptopals.SEAElkiesSelectedRoot

open Polynomial SEAElkiesCyclicKernel
open WeierstrassCurve.Affine

theorem prime_order_subgroup_member
    {G : Type*} [AddCommGroup G]
    (ell : Nat) (prime : Nat.Prime ell)
    (generator point : G)
    (order : addOrderOf generator = ell)
    (member : point ∈ AddSubgroup.zmultiples generator)
    (nonzero : point ≠ 0) :
    addOrderOf point = ell := by
  apply SchoofTraceCRT.prime_torsion_exact_order ell prime point nonzero
  rcases member with ⟨scalar, rfl⟩
  rw [smul_comm, ← order, addOrderOf_nsmul_eq_zero]
  exact zsmul_zero scalar

theorem selected_root_generates_full_kernel
    (p d : Nat) [Fact (Nat.Prime p)]
    [Fact (Nat.Prime (2 * d + 1))]
    (a b : Int)
    {K : Type} [Field K] [Algebra (ZMod p) K] [DecidableEq K]
    [(QuadraticTwistCount.shortCurve (a : K) (b : K)).IsElliptic]
    (generator point : (QuadraticTwistCount.shortCurve
      (a : K) (b : K)).Point)
    (order : addOrderOf generator = 2 * d + 1)
    (kernel : Polynomial (ZMod p))
    (full : kernel.map (algebraMap (ZMod p) K) =
      cyclicKernel Point.xCoord generator d)
    (nonzero : point ≠ 0)
    (root : kernel.eval₂ (algebraMap (ZMod p) K)
      (Point.xCoord point) = 0) :
    addOrderOf point = 2 * d + 1 ∧
      kernel.map (algebraMap (ZMod p) K) =
        cyclicKernel Point.xCoord point d := by
  have rootMap : (kernel.map (algebraMap (ZMod p) K)).eval
      (Point.xCoord point) = 0 := by
    simpa only [Polynomial.eval_map] using root
  have member : point ∈ AddSubgroup.zmultiples generator := by
    apply (cyclic_kernel_root_iff generator d order Point.xCoord
      Point.xCoord_neg
      (SEAElkiesKernelIdentification.abscissa_fibers (a : K) (b : K))
      point nonzero).mp
    rw [← full]
    exact rootMap
  have pointOrder := prime_order_subgroup_member (2 * d + 1)
    (Fact.out : Nat.Prime (2 * d + 1))
    generator point order member nonzero
  have shape := SEAElkiesSignedScanKernelWitness.full_kernel_supplies_scan
    p d a b generator kernel full
  have closure : ∀ i : Fin d,
      (kernel.map (algebraMap (ZMod p) K)).eval
        (Point.xCoord (halfPoint point d i)) = 0 := by
    intro i
    rw [full]
    apply (cyclic_kernel_root_iff generator d order Point.xCoord
      Point.xCoord_neg
      (SEAElkiesKernelIdentification.abscissa_fibers (a : K) (b : K))
      (halfPoint point d i)
      (half_point_nonzero point d pointOrder i)).mpr
    exact AddSubgroup.nsmul_mem (AddSubgroup.zmultiples generator)
      member (i.val + 1)
  exact ⟨pointOrder,
    SEAElkiesKernelIdentification.checked_kernel_eq
      (a : K) (b : K) point d pointOrder
      (kernel.map (algebraMap (ZMod p) K)) shape.1 shape.2.1
      closure⟩

end Cryptopals.SEAElkiesSelectedRoot
