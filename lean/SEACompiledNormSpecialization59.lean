import SEACompiledKernelProduct59

set_option autoImplicit false
set_option maxHeartbeats 1700000

/-! Specialization of the actual compiled kernel resultant and its guard
norm. These equalities cover the complete fiber, with multiplicities and
rejected roots. Nonvanishing of the denominator norm means precisely that
all source branches on the fiber pass their original inverse guards. -/
namespace Cryptopals.SEACompiledNormSpecialization59

open Polynomial SEAEtaLocalizedNorm59 SEACompiledKernelProduct59
open SEACompiledCanonicalKernel59 SEACompiledSourceCurve59 SEACompiledDivisionTransfer59
open SEAEtaRationalExpression59 SEAKernelResultant59

noncomputable local instance polynomialSemiring (ell : Nat) : Semiring (Polynomial (Coefficients ell)) :=
  (Polynomial.commRing (R := Coefficients ell)).toSemiring

theorem kernel_numerator_at {F : Type*} [Field F] (ell terms : Nat)
    (f : Coefficients ell →+* F) (x j : F) :
    (kernelNumerator ell terms).map (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f j) x) =
      C ((Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f j) x) (kernelDenominator ell terms)) *
        specializedKernel ell terms f x j := by
  have result := kernel_numerator_specializes ell terms
    (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f j) x)
  obtain ⟨scalarMap,etaValue,_,aValue,bValue⟩ := specialized_argument_values ell f x j
  rw [scalarMap,etaValue,aValue,bValue] at result
  exact result

theorem kernel_norm_specializes {F I : Type*} [Field F] [Fintype I]
    (ell terms : Nat) (f : Coefficients ell →+* F) (j : F) (eta : I → F)
    (card : Fintype.card I=ell+1)
    (factorization : SEAEtaUniversalNewton59.fiber ell terms j = ∏ i : I, (X-C (eta i))) :
    (kernelNorm ell terms).map (Polynomial.eval₂RingHom f j) =
      C (∏ i : I, (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f j) (eta i))
        (kernelDenominator ell terms)) * ∏ i : I, specializedKernel ell terms f (eta i) j := by
  classical
  have factor : (localizedNorm ell terms).map (Polynomial.eval₂RingHom f j) =
      ∏ i : I, (X-C (eta i)) :=
    (norm_specialization ell terms (inverse ell) f j (mapped_inverse_constraint ell f)).trans factorization
  have result := norm_specializes_to_product (Polynomial.eval₂RingHom f j) (localizedNorm ell terms)
    (kernelNumerator ell terms)
    (Polynomial.Bivariate.swap (R := Polynomial (Coefficients ell)) (kernelNumerator ell terms)).natDegree
    le_rfl eta factor
  rw [card] at result
  calc
    _ = ∏ i : I, (kernelNumerator ell terms).map
        (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f j) (eta i)) := result
    _ = ∏ i : I, C ((Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f j) (eta i))
        (kernelDenominator ell terms)) * specializedKernel ell terms f (eta i) j := by
      apply Finset.prod_congr rfl
      intro i _
      exact kernel_numerator_at ell terms f (eta i) j
    _ = _ := by simp only [Finset.prod_mul_distrib,map_prod]

theorem denominator_norm_specializes {F I : Type*} [Field F] [Fintype I]
    (ell terms : Nat) (f : Coefficients ell →+* F) (j : F) (eta : I → F)
    (card : Fintype.card I=ell+1)
    (factorization : SEAEtaUniversalNewton59.fiber ell terms j = ∏ i : I, (X-C (eta i))) :
    (Polynomial.eval₂RingHom f j) (denominatorNorm ell terms) =
      ∏ i : I, (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f j) (eta i))
        (kernelDenominator ell terms) := by
  have factor : (localizedNorm ell terms).map (Polynomial.eval₂RingHom f j) =
      ∏ i : I, (X-C (eta i)) :=
    (norm_specialization ell terms (inverse ell) f j (mapped_inverse_constraint ell f)).trans factorization
  have result := scalar_resultant_specializes_to_product (Polynomial.eval₂RingHom f j)
    (localizedNorm ell terms) (kernelDenominator ell terms) (kernelDenominator ell terms).natDegree
    le_rfl eta factor
  simpa only [card,denominatorNorm,Polynomial.coe_eval₂RingHom] using result

theorem denominator_norm_nonzero_iff {F I : Type*} [Field F] [Fintype I]
    (ell terms : Nat) (f : Coefficients ell →+* F) (j : F) (eta : I → F)
    (card : Fintype.card I=ell+1)
    (factorization : SEAEtaUniversalNewton59.fiber ell terms j = ∏ i : I, (X-C (eta i))) :
    (Polynomial.eval₂RingHom f j) (denominatorNorm ell terms) ≠ 0 ↔
      ∀ i : I, Good (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f j) (eta i))
        (recoveryWitness ell terms) := by
  classical
  rw [denominator_norm_specializes ell terms f j eta card factorization]
  simp only [Finset.prod_ne_zero_iff,Finset.mem_univ,kernel_denominator_nonzero_iff]
  simp

end Cryptopals.SEACompiledNormSpecialization59
