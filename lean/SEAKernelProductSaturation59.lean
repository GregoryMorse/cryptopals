import SEACyclicKernelProduct59
import SEACyclicKernelFrobenius59

set_option autoImplicit false
set_option maxHeartbeats 1000000

/-! A squarefree division polynomial cannot contain a repeated positive-
degree reconstructed kernel. Thus the complete kernel-product identity
forces injectivity of the eta-root/subgroup map; injectivity is not an
additional geometric hypothesis. -/
namespace Cryptopals.SEAKernelProductSaturation59

open Polynomial SEAElkiesCyclicKernel

theorem positive_factors_injective_of_squarefree_product
    {F I : Type*} [Field F] [Fintype I] (kernels : I → F[X])
    (positive : ∀ i, 0 < (kernels i).natDegree)
    (target : F[X]) (squarefree : Squarefree target) (divides : (∏ i : I, kernels i) ∣ target) :
    Function.Injective kernels := by
  classical
  intro i j equal
  by_contra different
  have pairDivides : kernels i*kernels j ∣ ∏ r : I, kernels r := by
    have subset : ({i,j} : Finset I) ⊆ Finset.univ := Finset.subset_univ _
    have bound := Finset.prod_dvd_prod_of_subset {i,j} Finset.univ kernels subset
    simpa only [Finset.prod_pair different] using bound
  have repeated : kernels i*kernels i ∣ target := by
    rw [equal]
    exact (equal ▸ pairDivides).trans divides
  exact Polynomial.not_isUnit_of_natDegree_pos _ (positive i) (squarefree _ repeated)

theorem cyclic_subgroups_injective_of_product
    {F I : Type} [Field F] [DecidableEq F] [Fintype I]
    (a b : F) [(QuadraticTwistCount.shortCurve a b).IsElliptic]
    (d : Nat) (positive : 0 < d)
    (generators : I → (QuadraticTwistCount.shortCurve a b).Point)
    (orders : ∀ i, addOrderOf (generators i)=2*d+1)
    (target : F[X]) (squarefree : Squarefree target)
    (divides : (∏ i : I, cyclicKernel WeierstrassCurve.Affine.Point.xCoord (generators i) d) ∣ target) :
    Function.Injective (fun i => AddSubgroup.zmultiples (generators i)) := by
  have injective := positive_factors_injective_of_squarefree_product
    (fun i => cyclicKernel WeierstrassCurve.Affine.Point.xCoord (generators i) d)
    (by intro i; simpa only [cyclic_kernel_degree] using positive) target squarefree divides
  intro i j same
  apply injective
  exact (SEACyclicKernelFrobenius59.cyclic_kernel_eq_iff WeierstrassCurve.Affine.Point.xCoord
    WeierstrassCurve.Affine.Point.xCoord_neg (SEAElkiesKernelIdentification.abscissa_fibers a b)
    (generators i) (generators j) d (orders i) (orders j)).mpr same

end Cryptopals.SEAKernelProductSaturation59
