import SEAQuotientDomain59
import SEACompiledRecoveryAcceptance59
import SEACompiledNormSpecialization59
import SEASplitFiber59

set_option autoImplicit false
set_option maxHeartbeats 2200000

/-! A successful unit-checked generic proposal in the whole eta quotient
establishes the exact denominator-norm domain required by the actual
finite-field eta/kernel/Frobenius theorem. No root labeling is supplied. -/
namespace Cryptopals.SEAQuotientNormDomain59

open Polynomial SEAEtaLocalizedNorm59 SEACompiledCanonicalKernel59
open SEACompiledKernelProduct59 SEACompiledNormSpecialization59
open SEACompiledRecoveryAcceptance59 SEASplitFiber59
open SEAUnitCheckedExpression59 SEAQuotientDomain59
open SEACompiledDivisionTransfer59

noncomputable local instance polynomialSemiring (ell : Nat) : Semiring (Polynomial (Coefficients ell)) :=
  (Polynomial.commRing (R := Coefficients ell)).toSemiring

theorem coefficient_evaluation_naturality {R F K : Type*} [CommRing R] [Field F] [Field K]
    (f : R →+* F) (g : F →+* K) (j : F) :
    g.comp (Polynomial.eval₂RingHom f j)=Polynomial.eval₂RingHom (g.comp f) (g j) := by
  apply RingHom.ext
  intro p
  exact Polynomial.hom_eval₂ p f g j

theorem fiber_naturality {F K : Type*} [Field F] [Field K]
    (ell terms : Nat) (f : Coefficients ell →+* F) (g : F →+* K) (j : F) :
    (SEAEtaUniversalNewton59.fiber ell terms j).map g=
      SEAEtaUniversalNewton59.fiber ell terms (g j) := by
  rw [← norm_specialization ell terms (inverse ell) f j (mapped_inverse_constraint ell f),
    Polynomial.map_map,coefficient_evaluation_naturality]
  exact norm_specialization ell terms (inverse ell) (g.comp f) (g j)
    (mapped_inverse_constraint ell (g.comp f))

theorem quotient_branch_establishes_norm_domain {F K : Type*} [Field F] [Field K] [IsAlgClosed K]
    (ell terms : Nat) (large : 2 < ell) (f : Coefficients ell →+* F) (g : F →+* K) (j : F)
    (result : AdjoinRoot (SEAEtaUniversalNewton59.fiber ell terms j))
    (accepted : checkedValue (quotientMap f (SEAEtaUniversalNewton59.fiber ell terms j) j)
      (branchWitness ell terms)=some result) :
    (Polynomial.eval₂RingHom f j) (denominatorNorm ell terms)≠0 := by
  classical
  obtain ⟨eta,factor⟩ := fiber_complete_factorization ell terms (g.comp f) (g j)
  have allGood : ∀ i : Fin (ell+1),
      SEAEtaRationalExpression59.Good
        (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom (g.comp f) (g j)) (eta i))
        (recoveryWitness ell terms) := by
    intro i
    have rootK : (SEAEtaUniversalNewton59.fiber ell terms (g j)).IsRoot (eta i) :=
      (root_of_complete_factorization _ eta factor (eta i)).mpr ⟨i,rfl⟩
    have root : (SEAEtaUniversalNewton59.fiber ell terms j).eval₂ g (eta i)=0 := by
      rw [Polynomial.eval₂_eq_eval_map,fiber_naturality ell terms f g j]
      exact rootK
    have good := quotient_checked_guards f g (SEAEtaUniversalNewton59.fiber ell terms j)
      j (branchWitness ell terms) result accepted (eta i) root
    exact (recovery_iff_branch ell terms large (g.comp f) (eta i) (g j)).mpr good
  have imageNZ := (denominator_norm_nonzero_iff ell terms (g.comp f) (g j) eta
    (Fintype.card_fin _) factor).mpr allGood
  intro zero
  have mapped := congrArg g zero
  rw [map_zero] at mapped
  have natural := coefficient_evaluation_naturality f g j
  have same := congrArg (fun h : (Coefficients ell)[X] →+* K => h (denominatorNorm ell terms)) natural
  exact imageNZ (same.symm.trans mapped)

end Cryptopals.SEAQuotientNormDomain59
