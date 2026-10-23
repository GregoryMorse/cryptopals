import SEACompiledNormSpecialization59
import SEACanonicalDivisionFraction59
import SEAComplexKernelProduct59

set_option autoImplicit false
set_option maxHeartbeats 2200000

/-! The full compiled kernel resultant satisfies a polynomial identity
over the honest integer localization. Rejected analytic roots are handled
by their vanishing guard norm. No assumption that all analytic conjugates
are accepted is required, and no characteristic-zero field is mapped to
positive characteristic. -/
namespace Cryptopals.SEAAnalyticKernelNorm59

open Polynomial UpperHalfPlane
open SEAEtaLocalizedNorm59 SEAEtaGuardedTransfer59 SEAEtaRationalExpression59
open SEACompiledCanonicalKernel59 SEACompiledSourceCurve59 SEACompiledDivisionTransfer59
open SEACompiledKernelProduct59 SEACompiledNormSpecialization59
open SEACanonicalDivisionFraction59 SEAComplexCanonicalRecovery59 SEAComplexKernelProduct59
open SEAEtaCanonicalModel59 SEAEtaModularDerivatives59 SEACanonicalAcceptedKernel59
open SEAEtaAlgebraicTransfer59

noncomputable local instance polynomialSemiring (ell : Nat) : Semiring (Polynomial (Coefficients ell)) :=
  (Polynomial.commRing (R := Coefficients ell)).toSemiring

theorem accepted_analytic_kernel (zeta : ℂˣ) (ell terms : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (primitive : IsPrimitiveRoot zeta ell)
    (z : UpperHalfPlane) (index : Option (Fin ell))
    (accepted : Good (complexEvaluation ell z (SEAEtaAnalyticNorm.conjugate ell z index))
      (recoveryWitness ell terms)) :
    specializedKernel ell terms (complexEmbedding ell) (SEAEtaAnalyticNorm.conjugate ell z index)
      (SEAEtaJAnalytic.analyticJQuotient z) = canonicalIndexedKernel z ell index := by
  let h := complexEvaluation ell z (SEAEtaAnalyticNorm.conjugate ell z index)
  have branch := ((recovery_witness_good_iff ell terms h).mp accepted).1
  obtain ⟨scalarMap,etaValue,_,aValue,bValue⟩ := specialized_argument_values ell (complexEmbedding ell)
    (SEAEtaAnalyticNorm.conjugate ell z index) (SEAEtaJAnalytic.analyticJQuotient z)
  apply Polynomial.ext
  intro n
  have evaluated := evaluated_kernel_coefficient ell terms n h
  dsimp only [h,complexEvaluation,SEAEtaAlgebraicTransfer59.evaluation] at evaluated
  rw [scalarMap,etaValue,aValue,bValue] at evaluated
  exact evaluated.symm.trans (analytic_kernel_coefficient zeta ell terms primitive index z n branch)

theorem analytic_kernel_norm_identity (zeta : ℂˣ) (ell terms : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (primitive : IsPrimitiveRoot zeta ell) (large : 2 < ell)
    (z : UpperHalfPlane) :
    let h := SEAEtaAlgebraicTransfer59.evaluation (complexEmbedding ell) z
    (kernelNorm ell terms).map h * C (h (divisionDenominator ell)) =
      C (h (denominatorNorm ell terms)) * (divisionNumerator ell).map h := by
  classical
  let j := SEAEtaJAnalytic.analyticJQuotient z
  let eta : Option (Fin ell) → ℂ := SEAEtaAnalyticNorm.conjugate ell z
  let h := SEAEtaAlgebraicTransfer59.evaluation (complexEmbedding ell) z
  change (kernelNorm ell terms).map h*C (h (divisionDenominator ell)) =
    C (h (denominatorNorm ell terms))*(divisionNumerator ell).map h
  have card : Fintype.card (Option (Fin ell))=ell+1 := by simp
  have factorization : SEAEtaUniversalNewton59.fiber ell terms j =
      ∏ i : Option (Fin ell), (Polynomial.X-Polynomial.C (eta i)) :=
    SEAEtaUniversalNewton59.complex_fiber_is_actual_norm zeta ell terms Fact.out primitive z
  have denominator := denominator_norm_specializes ell terms (complexEmbedding ell) j eta card factorization
  have numerator := kernel_norm_specializes ell terms (complexEmbedding ell) j eta card factorization
  have normValue : (kernelNorm ell terms).map h = C (h (denominatorNorm ell terms)) *
      ∏ i : Option (Fin ell), specializedKernel ell terms (complexEmbedding ell) (eta i) j := by
    change (kernelNorm ell terms).map (Polynomial.eval₂RingHom (complexEmbedding ell) j) =
      C ((Polynomial.eval₂RingHom (complexEmbedding ell) j) (denominatorNorm ell terms)) *
        ∏ i : Option (Fin ell), specializedKernel ell terms (complexEmbedding ell) (eta i) j
    rw [denominator]
    exact numerator
  by_cases nonzero : h (denominatorNorm ell terms) ≠ 0
  · have accepted := (denominator_norm_nonzero_iff ell terms (complexEmbedding ell) j eta card factorization).mp nonzero
    have ordinary : h Polynomial.X-1728 ≠ 0 := by
      simpa only [h,SEAEtaAlgebraicTransfer59.evaluation,Polynomial.coe_eval₂RingHom,Polynomial.eval₂_X] using
        (accepted_canonical_parameters ell terms (complexEmbedding ell) (eta none) j (accepted none)).2
    have branch := ((recovery_witness_good_iff ell terms
      (complexEvaluation ell z (eta none))).mp (accepted none)).1
    have guarded := analytic_accepted_guards zeta ell terms primitive none z branch
    obtain ⟨four,six⟩ := canonical_guards_force_source_forms _ ell _ z _ guarded
    have product := canonical_indexed_kernel_product z ell large four six
    rw [j_agrees z] at product
    have ellNZ : (ell : ℂ) ≠ 0 := by exact_mod_cast (NeZero.ne ell)
    have normalized :
        (SchoofTorsionRing.shortCurve (canonicalA j) (canonicalB j)).preΨ (ell : Int)*C (ell : ℂ)⁻¹ =
          ∏ i : Option (Fin ell), canonicalIndexedKernel z ell i := by
      calc
        _ = (C (ell : ℂ)*C (ell : ℂ)⁻¹)*∏ i : Option (Fin ell), canonicalIndexedKernel z ell i := by
          rw [product]
          ring
        _ = _ := by rw [← Polynomial.C_mul,mul_inv_cancel₀ ellNZ,Polynomial.C_1,one_mul]
    have nativeProduct : (∏ i : Option (Fin ell), specializedKernel ell terms (complexEmbedding ell) (eta i) j) =
        ∏ i : Option (Fin ell), canonicalIndexedKernel z ell i := by
      apply Finset.prod_congr rfl
      intro i _
      exact accepted_analytic_kernel zeta ell terms primitive z i (accepted i)
    have odd := Nat.odd_iff.mp ((Fact.out : Nat.Prime ell).odd_of_ne_two (by omega))
    have division := division_numerator_specializes ell h odd ordinary ellNZ
    have hX : h Polynomial.X=j := by
      simp only [h,j,SEAEtaAlgebraicTransfer59.evaluation,Polynomial.coe_eval₂RingHom,Polynomial.eval₂_X]
    rw [hX] at division
    rw [normValue,nativeProduct,← normalized,division]
    ring
  · have zero : h (denominatorNorm ell terms)=0 := not_ne_iff.mp nonzero
    simp only [normValue,zero,Polynomial.C_0,zero_mul]

theorem localized_kernel_norm_identity (zeta : ℂˣ) (ell terms : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (primitive : IsPrimitiveRoot zeta ell) (large : 2 < ell) :
    kernelNorm ell terms * C (divisionDenominator ell) =
      C (denominatorNorm ell terms) * divisionNumerator ell := by
  let difference := kernelNorm ell terms*C (divisionDenominator ell)-
    C (denominatorNorm ell terms)*divisionNumerator ell
  apply sub_eq_zero.mp
  change difference=0
  apply Polynomial.ext
  intro n
  change difference.coeff n=0
  apply Polynomial.map_injective (complexEmbedding ell) (complex_embedding_injective ell)
  rw [Polynomial.map_zero]
  apply polynomial_zero_of_eventual_j_identity
  filter_upwards [] with z
  rw [Polynomial.eval_map]
  have identity := analytic_kernel_norm_identity zeta ell terms primitive large z
  let h := SEAEtaAlgebraicTransfer59.evaluation (complexEmbedding ell) z
  have mappedZero : difference.map h=0 := by
    dsimp only [difference]
    rw [Polynomial.map_sub,Polynomial.map_mul,Polynomial.map_mul,Polynomial.map_C,Polynomial.map_C]
    exact sub_eq_zero.mpr identity
  have coefficient := congrArg (fun P : Polynomial ℂ => P.coeff n) mappedZero
  simpa only [Polynomial.coeff_map,Polynomial.coeff_zero,h,SEAEtaAlgebraicTransfer59.evaluation,
    Polynomial.coe_eval₂RingHom] using coefficient

end Cryptopals.SEAAnalyticKernelNorm59
