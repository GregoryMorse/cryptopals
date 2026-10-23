import SEAAllAcceptedKernelBijection59
import SEASplitFiber59
import SEAEtaAnalyticTwists

set_option autoImplicit false
set_option maxHeartbeats 2200000

/-! A nonvanishing, explicitly defined resultant is enough to construct
the entire actual kernel parametrization. Neither a complex root of unity,
a supplied splitting, nor a supplied root/subgroup bijection is an input. -/
namespace Cryptopals.SEAAcceptedFiberParametrization59

open Polynomial WeierstrassCurve WeierstrassCurve.Affine
open SEAEtaLocalizedNorm59 SEAEtaRationalExpression59 SEAEtaCanonicalModel59
open SEACompiledCanonicalKernel59 SEACompiledSourceCurve59 SEACompiledDivisionTransfer59
open SEACompiledKernelProduct59 SEACompiledNormSpecialization59
open SEAAllAcceptedKernelBijection59 SEAPrimeCyclicKernelExhaustive
open SEAElkiesCyclicKernel SEASplitFiber59

structure CompleteFiber (ell terms : Nat) {F : Type} [Field F] [DecidableEq F]
    (f : Coefficients ell →+* F) (j : F) where
  eta : Fin (ell+1) → F
  injective : Function.Injective eta
  factorization : SEAEtaUniversalNewton59.fiber ell terms j =
    ∏ i : Fin (ell+1), (X-C (eta i))
  accepted : ∀ i, Good (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f j) (eta i))
    (recoveryWitness ell terms)
  generators : Fin (ell+1) → (QuadraticTwistCount.shortCurve (canonicalA j) (canonicalB j)).Point
  orders : ∀ i, addOrderOf (generators i)=ell
  kernels : ∀ i, specializedKernel ell terms f (eta i) j =
    cyclicKernel Point.xCoord (generators i) ((ell-1)/2)
  equivalence : Fin (ell+1) ≃ OrderEllSubgroups
    (AddSubgroup.torsionBy (QuadraticTwistCount.shortCurve (canonicalA j) (canonicalB j)).Point (ell : Int)) ell
  subgroups : ∀ i, AddSubgroup.map
    (AddSubgroup.torsionBy (QuadraticTwistCount.shortCurve (canonicalA j) (canonicalB j)).Point (ell : Int)).subtype
      (equivalence i).val = AddSubgroup.zmultiples (generators i)

theorem complete_fiber_exists {F : Type} [Field F] [IsAlgClosed F] [DecidableEq F]
    (ell terms : Nat) [NeZero ell] [Fact (Nat.Prime ell)] (large : 2<ell)
    (f : Coefficients ell →+* F) (j : F)
    (nonzero : (Polynomial.eval₂RingHom f j) (denominatorNorm ell terms) ≠ 0) :
    Nonempty (CompleteFiber ell terms f j) := by
  classical
  obtain ⟨eta,factorization⟩ := fiber_complete_factorization ell terms f j
  have card : Fintype.card (Fin (ell+1))=ell+1 := Fintype.card_fin _
  have accepted := (denominator_norm_nonzero_iff ell terms f j eta card factorization).mp nonzero
  have primitive : IsPrimitiveRoot (SEAEtaAnalyticTwists.rootUnit ell) ell := by
    apply IsPrimitiveRoot.coe_units_iff.mp
    simpa only [SEAEtaAnalyticTwists.root_unit_val] using
      SEAEtaAnalyticConjugates.root_primitive ell (by omega)
  obtain ⟨generators,shape,e,meaning⟩ := all_accepted_kernel_bijection
    (SEAEtaAnalyticTwists.rootUnit ell) ell terms primitive large f j eta card factorization accepted
  exact ⟨{
    eta := eta
    injective := all_accepted_eta_injective (SEAEtaAnalyticTwists.rootUnit ell)
      ell terms primitive large f j eta card factorization accepted
    factorization := factorization
    accepted := accepted
    generators := generators
    orders := fun i => (shape i).1
    kernels := fun i => (shape i).2
    equivalence := e
    subgroups := meaning
  }⟩

theorem CompleteFiber.root_accepted {F : Type} [Field F] [DecidableEq F]
    {ell terms : Nat} {f : Coefficients ell →+* F} {j : F}
    (data : CompleteFiber ell terms f j) (x : F)
    (root : (SEAEtaUniversalNewton59.fiber ell terms j).IsRoot x) :
    Good (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f j) x) (recoveryWitness ell terms) := by
  obtain ⟨i,rfl⟩ := (root_of_complete_factorization _ data.eta data.factorization x).mp root
  exact data.accepted i

theorem CompleteFiber.separable {F : Type} [Field F] [DecidableEq F]
    {ell terms : Nat} {f : Coefficients ell →+* F} {j : F}
    (data : CompleteFiber ell terms f j) : (SEAEtaUniversalNewton59.fiber ell terms j).Separable := by
  rw [data.factorization]
  exact Polynomial.separable_prod_X_sub_C_iff.mpr data.injective

end Cryptopals.SEAAcceptedFiberParametrization59
