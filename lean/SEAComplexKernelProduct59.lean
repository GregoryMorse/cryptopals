import SEACyclicKernelProduct59
import SEAComplexCanonicalRecovery59
import SEAComplexEllipticKernelComplete

set_option autoImplicit false
set_option maxHeartbeats 1600000
set_option linter.style.haveILetI false

/-! The actual indexed complex quotients have pairwise distinct cyclic
kernels. After the source's canonical scaling their complete kernel
product is the actual odd division polynomial. Eta values themselves
need not be distinct for this identity. -/
namespace Cryptopals.SEAComplexKernelProduct59

open Polynomial WeierstrassCurve WeierstrassCurve.Affine
open SEAComplexCanonicalRecovery59 SEAComplexMarkedIsogeny
open SEAComplexMarkedKernel SEAComplexMarkedKernelIndex SEAComplexEllipticKernelComplete
open SEAComplexTorusAllCyclic SEAEtaPrimeCosets SEAComplexTorusCyclicFiber
open SEAComplexLatticeNormIndex
open SEAComplexWeierstrassCurve SEAComplexKernelCoordinateSum59
open SEACanonicalCurveTransport59 SEACanonicalKernelRecovery59
open SEAElkiesCyclicKernel SEAEtaCanonicalModel59 SEAEtaModularDerivatives59

theorem indexed_kernel_injective (z : UpperHalfPlane) (ell : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] :
    Function.Injective (fun i : Option (Fin ell) => (indexedCurveHom z ell Fact.out i).ker) := by
  have meaning (i : Option (Fin ell)) : (indexedCurveHom z ell Fact.out i).ker =
      ((cosetEllipticKernelEquiv z ell Fact.out) (cosetOfAnalyticIndex ell Fact.out i)).val := by
    rw [indexedCurveHom_ker,analyticSubgroup_eq_coset_kernel]
    rfl
  intro i j same
  apply (negIndexEquiv ell).injective
  apply (primeCosetEquiv ell Fact.out).injective
  apply (cosetEllipticKernelEquiv z ell Fact.out).injective
  apply Subtype.ext
  exact (meaning i).symm.trans (same.trans (meaning j))

theorem canonical_kernel_of_indexed_generator (z : UpperHalfPlane) (ell : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (large : 2 < ell) (index : Option (Fin ell))
    (_four : SEAEtaLogDerivative59.e4 z ≠ 0) (six : e6 z ≠ 0)
    (u : ℂˣ) (root : (u : ℂ)^2 = coordinateScale (sourceA z) (sourceB z))
    (P : (QuadraticTwistCount.shortCurve (sourceA z) (sourceB z)).Point)
    (order : addOrderOf P = ell)
    (kernel : AddSubgroup.zmultiples P = (indexedCurveHom z ell Fact.out index).ker) :
    canonicalIndexedKernel z ell index = cyclicKernel Point.xCoord
      (canonicalPointScale (sourceA z) (sourceB z) (source_smooth z) (source_b_nonzero z six) u root P)
      ((ell-1)/2) := by
  let d := (ell-1)/2
  have positive : 0 < d := by dsimp [d]; omega
  have shape : ell = 2*d+1 := by
    obtain ⟨k,equal⟩ := (Fact.out : Nat.Prime ell).odd_of_ne_two (by omega)
    dsimp [d]
    omega
  have oddOrder : addOrderOf P = 2*d+1 := order.trans shape
  have recovered := canonical_host_kernel_eq (sourceA z) (sourceB z)
    (source_smooth z) (source_b_nonzero z six) u root P d positive oddOrder
  have target := indexed_quotient_from_generator z ell large index P d oddOrder kernel
  have first := actual_half_kernel_x_sum z ell index P d oddOrder kernel
  dsimp only at target recovered
  rw [target] at recovered
  erw [first] at recovered
  dsimp only [canonicalIndexedKernel]
  rw [← source_j z]
  simpa only [← shape,d] using recovered

theorem canonical_indexed_kernel_product (z : UpperHalfPlane) (ell : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (large : 2 < ell)
    (four : SEAEtaLogDerivative59.e4 z ≠ 0) (six : e6 z ≠ 0) :
    (SchoofTorsionRing.shortCurve (canonicalA (jFunction z)) (canonicalB (jFunction z))).preΨ (ell : Int) =
      Polynomial.C (ell : ℂ) * ∏ index : Option (Fin ell), canonicalIndexedKernel z ell index := by
  classical
  obtain ⟨u,root⟩ := canonical_root_unit (sourceA z) (sourceB z)
    (source_a_nonzero z four) (source_b_nonzero z six)
  let e := canonicalPointScale (sourceA z) (sourceB z) (source_smooth z) (source_b_nonzero z six) u root
  let d := (ell-1)/2
  have shape : ell = 2*d+1 := by
    obtain ⟨k,equal⟩ := (Fact.out : Nat.Prime ell).odd_of_ne_two (by omega)
    dsimp [d]
    omega
  have chosen : ∀ i : Option (Fin ell), ∃ P : (QuadraticTwistCount.shortCurve (sourceA z) (sourceB z)).Point,
      addOrderOf P = ell ∧ AddSubgroup.zmultiples P = (indexedCurveHom z ell Fact.out i).ker := by
    intro i
    obtain ⟨_,P,_,_,order,kernel⟩ := indexed_generator z ell large i
    exact ⟨P,order,kernel⟩
  choose generators orders kernels using chosen
  haveI := canonical_is_elliptic (sourceA z) (sourceB z) (source_smooth z)
    (source_b_nonzero z six) u root
  have prime : Nat.Prime (2*d+1) := by rw [← shape]; exact Fact.out
  have auxNZ : (2*d+1 : ℂ) ≠ 0 := by
    exact_mod_cast (show 2*d+1 ≠ 0 by omega)
  have distinct : Function.Injective (fun i => AddSubgroup.zmultiples (e (generators i))) := by
    intro i j same
    apply indexed_kernel_injective z ell
    change (indexedCurveHom z ell Fact.out i).ker = (indexedCurveHom z ell Fact.out j).ker
    rw [← kernels i,← kernels j]
    apply e.mapAddSubgroup.injective
    change AddSubgroup.map e.toAddMonoidHom _ = AddSubgroup.map e.toAddMonoidHom _
    rw [AddMonoidHom.map_zmultiples,AddMonoidHom.map_zmultiples]
    change AddSubgroup.zmultiples (e (generators i)) = AddSubgroup.zmultiples (e (generators j))
    exact same
  have product := SEACyclicKernelProduct59.all_cyclic_kernel_product
    (canonicalA (jInvariant (sourceA z) (sourceB z))) (canonicalB (jInvariant (sourceA z) (sourceB z)))
    d prime auxNZ (fun i => e (generators i))
    (fun i => (e.addOrderOf_eq _).trans ((orders i).trans shape)) distinct
    (by simp only [Fintype.card_option,Fintype.card_fin]; omega)
  rw [← shape] at product
  have shapeCast : (2*d+1 : ℂ) = (ell : ℂ) := by exact_mod_cast shape.symm
  rw [shapeCast] at product
  rw [← source_j z]
  calc
    _ = Polynomial.C (ell : ℂ) * ∏ i : Option (Fin ell), cyclicKernel Point.xCoord (e (generators i)) d := product
    _ = _ := by
      congr 1
      apply Finset.prod_congr rfl
      intro i _
      exact (canonical_kernel_of_indexed_generator z ell large i four six u root
        (generators i) (orders i) (kernels i)).symm

end Cryptopals.SEAComplexKernelProduct59
