import SEAEtaLocalizedNorm59
import Mathlib.FieldTheory.IsAlgClosed.Basic
import Mathlib.Algebra.BigOperators.Fin

set_option autoImplicit false

/-! Enumerate the complete source fiber, with multiplicity, without
assuming separability or a supplied factorization certificate. -/
namespace Cryptopals.SEASplitFiber59

open Polynomial SEAEtaLocalizedNorm59

theorem monic_complete_factorization {F : Type*} [Field F] [IsAlgClosed F]
    (P : F[X]) (monic : P.Monic) :
    ∃ n : Nat, ∃ eta : Fin n → F, n=P.natDegree ∧ P=∏ i : Fin n, (X-C (eta i)) := by
  classical
  let roots := P.roots.toList
  refine ⟨roots.length,roots.get,?_,?_⟩
  · exact (Multiset.length_toList _).trans (IsAlgClosed.splits P).natDegree_eq_card_roots.symm
  · calc
      P = (P.roots.map (fun x => X-C x)).prod :=
        (IsAlgClosed.splits P).eq_prod_roots_of_monic monic
      _ = (roots.map (fun x => X-C x)).prod := (Multiset.prod_map_toList _ _).symm
      _ = (List.ofFn (fun i => X-C (roots.get i))).prod := by
        congr 1
        simpa only [List.ofFn_get,Function.comp_def] using
          (List.map_ofFn (f := roots.get) (g := fun x : F => X-C x))
      _ = _ := List.prod_ofFn

theorem fiber_monic_degree {F : Type*} [Field F]
    (ell terms : Nat) (f : Coefficients ell →+* F) (j : F) :
    (SEAEtaUniversalNewton59.fiber ell terms j).Monic ∧
      (SEAEtaUniversalNewton59.fiber ell terms j).natDegree=ell+1 := by
  let h := Polynomial.eval₂RingHom f j
  have monic := norm_polynomial_monic ell terms (inverse ell)
  have specialized := norm_specialization ell terms (inverse ell) f j (mapped_inverse_constraint ell f)
  refine ⟨?_,?_⟩
  · rw [← specialized]
    exact monic.map h
  · rw [← specialized,monic.natDegree_map,norm_polynomial_degree]

theorem fiber_complete_factorization {F : Type*} [Field F] [IsAlgClosed F]
    (ell terms : Nat) (f : Coefficients ell →+* F) (j : F) :
    ∃ eta : Fin (ell+1) → F,
      SEAEtaUniversalNewton59.fiber ell terms j=∏ i : Fin (ell+1), (X-C (eta i)) := by
  classical
  obtain ⟨n,eta,degree,factor⟩ := monic_complete_factorization _ (fiber_monic_degree ell terms f j).1
  rw [(fiber_monic_degree ell terms f j).2] at degree
  subst n
  exact ⟨eta,factor⟩

theorem root_of_complete_factorization {F I : Type*} [Field F] [Fintype I]
    (P : F[X]) (eta : I → F) (factor : P=∏ i : I, (X-C (eta i))) (x : F) :
    P.IsRoot x ↔ ∃ i, x=eta i := by
  classical
  simp only [factor,Polynomial.IsRoot,Polynomial.eval_prod,Polynomial.eval_sub,
    Polynomial.eval_X,Polynomial.eval_C,Finset.prod_eq_zero_iff,
    Finset.mem_univ,true_and,sub_eq_zero]

end Cryptopals.SEASplitFiber59
