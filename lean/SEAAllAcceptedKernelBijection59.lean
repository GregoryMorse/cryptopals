import SEAAllAcceptedKernelProduct59
import SEATorsionKernelBijection59

set_option autoImplicit false
set_option maxHeartbeats 2000000
set_option linter.style.haveILetI false

/-! On the explicit all-root acceptance domain, the literal eta program
parametrizes every actual order-ell torsion line exactly once. The torsion
basis, root/subgroup injectivity and surjectivity are all derived. -/
namespace Cryptopals.SEAAllAcceptedKernelBijection59

open Polynomial WeierstrassCurve WeierstrassCurve.Affine
open SEAEtaLocalizedNorm59 SEAEtaRationalExpression59 SEAEtaCanonicalModel59
open SEACompiledCanonicalKernel59 SEACompiledSourceCurve59 SEACompiledDivisionTransfer59
open SEAAllAcceptedKernelProduct59 SEAElkiesCyclicKernel
open SEATorsionKernelBijection59 SEAPrimeCyclicKernelExhaustive

theorem all_accepted_kernel_bijection {F I : Type} [Field F] [IsAlgClosed F] [DecidableEq F] [Fintype I]
    (zeta : ℂˣ) (ell terms : Nat) [NeZero ell] [Fact (Nat.Prime ell)]
    (primitive : IsPrimitiveRoot zeta ell) (large : 2 < ell)
    (f : Coefficients ell →+* F) (j : F) (eta : I → F) (card : Fintype.card I=ell+1)
    (factorization : SEAEtaUniversalNewton59.fiber ell terms j = ∏ i : I, (X-C (eta i)))
    (accepted : ∀ i : I, Good (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f j) (eta i))
      (recoveryWitness ell terms)) :
    ∃ generators : I → (QuadraticTwistCount.shortCurve (canonicalA j) (canonicalB j)).Point,
      (∀ i, addOrderOf (generators i)=ell ∧ specializedKernel ell terms f (eta i) j =
        cyclicKernel Point.xCoord (generators i) ((ell-1)/2)) ∧
      ∃ e : I ≃ OrderEllSubgroups
          (AddSubgroup.torsionBy (QuadraticTwistCount.shortCurve (canonicalA j) (canonicalB j)).Point (ell : Int)) ell,
        ∀ i, AddSubgroup.map
          (AddSubgroup.torsionBy (QuadraticTwistCount.shortCurve (canonicalA j) (canonicalB j)).Point (ell : Int)).subtype
            (e i).val = AddSubgroup.zmultiples (generators i) := by
  classical
  obtain ⟨generators,shape,injective⟩ := all_accepted_subgroups_distinct zeta ell terms primitive large
    f j eta card factorization accepted
  haveI : Nonempty I := Fintype.card_pos_iff.mp (by omega)
  let index : I := Classical.choice inferInstance
  let W := SchoofTorsionRing.shortCurve (canonicalA j) (canonicalB j)
  haveI : W.IsElliptic := by
    change (QuadraticTwistCount.shortCurve (canonicalA j) (canonicalB j)).IsElliptic
    exact accepted_canonical_is_elliptic ell terms large f (eta index) j (accepted index)
  have ellNZ : (ell : F) ≠ 0 := mapped_small_integer_nonzero ell f ell (NeZero.pos ell) (by omega)
  let basis := Classical.choice (W.nonempty_basis_torsionBy ell ellNZ)
  let coordinates := basis.repr.trans (Finsupp.linearEquivFunOnFinite (ZMod ell) (ZMod ell) (Fin 2))
  obtain ⟨e,meaning⟩ := torsion_generators_bijection ell coordinates generators
    (fun i => (shape i).1) injective card
  exact ⟨generators,shape,e,meaning⟩

theorem all_accepted_eta_injective {F I : Type} [Field F] [IsAlgClosed F] [DecidableEq F] [Fintype I]
    (zeta : ℂˣ) (ell terms : Nat) [NeZero ell] [Fact (Nat.Prime ell)]
    (primitive : IsPrimitiveRoot zeta ell) (large : 2 < ell)
    (f : Coefficients ell →+* F) (j : F) (eta : I → F) (card : Fintype.card I=ell+1)
    (factorization : SEAEtaUniversalNewton59.fiber ell terms j = ∏ i : I, (X-C (eta i)))
    (accepted : ∀ i : I, Good (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f j) (eta i))
      (recoveryWitness ell terms)) : Function.Injective eta := by
  classical
  haveI : Nonempty I := Fintype.card_pos_iff.mp (by omega)
  let index : I := Classical.choice inferInstance
  haveI := accepted_canonical_is_elliptic ell terms large f (eta index) j (accepted index)
  obtain ⟨generators,shape,injective⟩ := all_accepted_subgroups_distinct zeta ell terms primitive large
    f j eta card factorization accepted
  have orderShape : ell=2*((ell-1)/2)+1 := by
    obtain ⟨d,equal⟩ := (Fact.out : Nat.Prime ell).odd_of_ne_two (by omega)
    omega
  intro first second same
  apply injective
  apply (SEACyclicKernelFrobenius59.cyclic_kernel_eq_iff Point.xCoord Point.xCoord_neg
    (SEAElkiesKernelIdentification.abscissa_fibers (canonicalA j) (canonicalB j))
    (generators first) (generators second) ((ell-1)/2)
      ((shape first).1.trans orderShape) ((shape second).1.trans orderShape)).mp
  rw [← (shape first).2,← (shape second).2,same]

theorem all_accepted_fiber_separable {F I : Type} [Field F] [IsAlgClosed F] [DecidableEq F] [Fintype I]
    (zeta : ℂˣ) (ell terms : Nat) [NeZero ell] [Fact (Nat.Prime ell)]
    (primitive : IsPrimitiveRoot zeta ell) (large : 2 < ell)
    (f : Coefficients ell →+* F) (j : F) (eta : I → F) (card : Fintype.card I=ell+1)
    (factorization : SEAEtaUniversalNewton59.fiber ell terms j = ∏ i : I, (X-C (eta i)))
    (accepted : ∀ i : I, Good (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f j) (eta i))
      (recoveryWitness ell terms)) : (SEAEtaUniversalNewton59.fiber ell terms j).Separable := by
  classical
  rw [factorization]
  exact (Polynomial.separable_prod_X_sub_C_iff).mpr
    (all_accepted_eta_injective zeta ell terms primitive large f j eta card factorization accepted)

end Cryptopals.SEAAllAcceptedKernelBijection59
