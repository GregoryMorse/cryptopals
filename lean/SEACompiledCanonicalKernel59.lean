import SEACanonicalAcceptedKernel59
import SEAElkiesCoefficientMap59
import SEAEtaConditionalTransfer59
import SEAEtaBivariateNorm59

set_option autoImplicit false
set_option maxHeartbeats 1800000

/-! Instantiate the guarded rational compiler at the actual localized
eta norm and canonical source curve. The accepted analytic coefficients
are those of the genuine indexed cyclic kernel, without supplied target,
successful recovery or additional analytic inverse-guard premises. -/
namespace Cryptopals.SEACompiledCanonicalKernel59

open Polynomial UpperHalfPlane
open SEAEtaLocalizedNorm59 SEAEtaBivariateNorm59 SEAEtaGuardedTransfer59
open SEAEtaRationalExpression59 SEAElkiesRationalKernel59
open SEAElkiesProposalProgram59 SEAElkiesProposalGuards59 SEAElkiesCoefficientMap59
open SEAEtaCanonicalModel59 SEAEtaModularDerivatives59 SEAEtaLogDerivative59
open SEAComplexCanonicalRecovery59 SEACanonicalLiteralKernel59 SEACanonicalAcceptedKernel59
open SEAFieldHostKernel59

noncomputable local instance polynomialSemiring (ell : ℕ) : Semiring (Polynomial (Coefficients ell)) :=
  (Polynomial.commRing (R := Coefficients ell)).toSemiring

abbrev SourceRing (ell : ℕ) := Polynomial (Polynomial (Coefficients ell))

noncomputable def liftCoefficients (ell : ℕ) : Coefficients ell →+* SourceRing ell :=
  Polynomial.C.comp Polynomial.C

noncomputable def relation (ell terms : ℕ) : MvPolynomial (Fin 2) (Coefficients ell) :=
  asBivariate (localizedNorm ell terms)

noncomputable def etaArgument (ell : ℕ) : Expr (SourceRing ell) := .atom Polynomial.X
noncomputable def jArgument (ell : ℕ) : Expr (SourceRing ell) := .atom (Polynomial.C Polynomial.X)
noncomputable def sourceAExpression (ell : ℕ) : Expr (SourceRing ell) := -3*jArgument ell/(jArgument ell-1728)
noncomputable def sourceBExpression (ell : ℕ) : Expr (SourceRing ell) := -2*jArgument ell/(jArgument ell-1728)

noncomputable def branchWitness (ell terms : ℕ) : Expr (SourceRing ell) :=
  (genericProposal (expressionArithmetic (liftCoefficients ell) (relation ell terms))
    ell (SEAEtaParameters.sourceS ell) (sourceAExpression ell) (sourceBExpression ell)
      (etaArgument ell)).b

noncomputable def kernelExpression (ell terms degree : ℕ) : Expr (SourceRing ell) :=
  kernelFromProposal (liftCoefficients ell) (relation ell terms) ell (SEAEtaParameters.sourceS ell)
    ((ell-1)/2) degree (sourceAExpression ell) (sourceBExpression ell) (etaArgument ell)

theorem native_kernel_monic_degree {A F : Type*} [CommRing A] [Field F]
    (coefficients : A →+* F) (P : MvPolynomial (Fin 2) A) (ell s : ℕ) (a b g : F) :
    (nativeKernel coefficients P ell s a b g).Monic ∧
      (nativeKernel coefficients P ell s a b g).natDegree=(ell-1)/2 := by
  let K := nativeKernel coefficients P ell s a b g
  let d := (ell-1)/2
  have bound : K.natDegree≤d := by
    dsimp only [K, nativeKernel, hostKernel]
    apply Polynomial.natDegree_sum_le_of_forall_le
    intro j member
    exact (Polynomial.natDegree_monomial_le _).trans
      (by have := Finset.mem_range.mp member; omega)
  have top : K.coeff d=1 := by
    dsimp only [K, nativeKernel]
    rw [host_kernel_coefficient, SEAElkiesKernelSeriesExtraction.kernel_leading_coefficient_one]
  exact ⟨Polynomial.monic_of_natDegree_le_of_coeff_eq_one d bound top,
    Polynomial.natDegree_eq_of_le_of_coeff_ne_zero bound (by rw [top]; exact one_ne_zero)⟩

theorem evaluated_kernel_coefficient {F : Type*} [Field F] (ell terms degree : ℕ)
    (f : SourceRing ell →+* F) :
    value f (kernelExpression ell terms degree) =
      (nativeKernel (f.comp (liftCoefficients ell)) (relation ell terms) ell (SEAEtaParameters.sourceS ell)
        (value f (sourceAExpression ell)) (value f (sourceBExpression ell))
          (value f (etaArgument ell))).coeff degree := by
  unfold kernelExpression
  rw [value_kernel_from_proposal, ← host_kernel_coefficient]
  rfl

theorem complex_coefficients_comp (ell : ℕ) (z : UpperHalfPlane) (x : ℂ) :
    (complexEvaluation ell z x).comp (liftCoefficients ell)=complexEmbedding ell := by
  ext r
  simp [complexEvaluation, liftCoefficients, SEAEtaAlgebraicTransfer59.evaluation]

theorem complex_argument_values (ell : ℕ) [NeZero ell]
    (index : Option (Fin ell)) (z : UpperHalfPlane) :
    let f := complexEvaluation ell z (SEAEtaAnalyticNorm.conjugate ell z index)
    value f (etaArgument ell)=complexConjugate ell index z ∧
      value f (jArgument ell)=jFunction z ∧
      value f (sourceAExpression ell)=canonicalA (jFunction z) ∧
      value f (sourceBExpression ell)=canonicalB (jFunction z) := by
  let f := complexEvaluation ell z (SEAEtaAnalyticNorm.conjugate ell z index)
  have etaValue : value f (etaArgument ell)=complexConjugate ell index z := by
    simp only [etaArgument, value, f, complexEvaluation, Polynomial.eval₂_X,
      Polynomial.coe_eval₂RingHom, complex_conjugate_agrees]
  have jValue : value f (jArgument ell)=jFunction z := by
    simp only [jArgument, value, f, complexEvaluation, Polynomial.coe_eval₂RingHom,
      Polynomial.eval₂_C, SEAEtaAlgebraicTransfer59.evaluation, Polynomial.eval₂_X]
    exact (j_agrees z).symm
  refine ⟨etaValue, jValue, ?_, ?_⟩
  · change -value f (natural 3)*value f (jArgument ell)/
      (value f (jArgument ell)-value f (natural 1728)) = _
    rw [value_natural, value_natural, jValue]
    rfl
  · change -value f (natural 2)*value f (jArgument ell)/
      (value f (jArgument ell)-value f (natural 1728)) = _
    rw [value_natural, value_natural, jValue]
    rfl

theorem complex_field_arithmetic (zeta : ℂˣ) (ell terms : ℕ) [NeZero ell]
    (primitive : IsPrimitiveRoot zeta ell) (z : UpperHalfPlane) (x : ℂ) :
    fieldArithmetic ((complexEvaluation ell z x).comp (liftCoefficients ell)) (relation ell terms) =
      fieldArithmetic (RingHom.id ℂ) (SEAEtaGeneratedRelation59.relation zeta ell terms) := by
  rw [complex_coefficients_comp, field_arithmetic_mapped]
  exact congrArg (fieldArithmetic (RingHom.id ℂ)) (complex_localized_relation zeta ell terms primitive)

theorem analytic_accepted_guards (zeta : ℂˣ) (ell terms : ℕ) [NeZero ell]
    (primitive : IsPrimitiveRoot zeta ell) (index : Option (Fin ell)) (z : UpperHalfPlane)
    (accepted : Good (complexEvaluation ell z (SEAEtaAnalyticNorm.conjugate ell z index))
      (branchWitness ell terms)) :
    Guards (stages (fieldArithmetic (RingHom.id ℂ) (SEAEtaGeneratedRelation59.relation zeta ell terms))
      ell (SEAEtaParameters.sourceS ell) (canonicalA (jFunction z)) (canonicalB (jFunction z))
        (complexConjugate ell index z)) (complexConjugate ell index z) := by
  have guarded := compiled_b_implies_native_guards (liftCoefficients ell)
    (complexEvaluation ell z (SEAEtaAnalyticNorm.conjugate ell z index))
    (relation ell terms) ell (SEAEtaParameters.sourceS ell)
    (sourceAExpression ell) (sourceBExpression ell) (etaArgument ell) accepted
  obtain ⟨etaValue, _, aValue, bValue⟩ := complex_argument_values ell index z
  rw [complex_field_arithmetic zeta ell terms primitive, etaValue, aValue, bValue] at guarded
  exact guarded

theorem analytic_kernel_coefficient (zeta : ℂˣ) (ell terms : ℕ)
    [NeZero ell] [Fact (Nat.Prime ell)] (primitive : IsPrimitiveRoot zeta ell)
    (index : Option (Fin ell)) (z : UpperHalfPlane) (degree : ℕ)
    (accepted : Good (complexEvaluation ell z (SEAEtaAnalyticNorm.conjugate ell z index))
      (branchWitness ell terms)) :
    value (complexEvaluation ell z (SEAEtaAnalyticNorm.conjugate ell z index))
      (kernelExpression ell terms degree) = (canonicalIndexedKernel z ell index).coeff degree := by
  let f := complexEvaluation ell z (SEAEtaAnalyticNorm.conjugate ell z index)
  obtain ⟨etaValue, _, aValue, bValue⟩ := complex_argument_values ell index z
  have guarded := analytic_accepted_guards zeta ell terms primitive index z accepted
  unfold kernelExpression
  rw [value_kernel_from_proposal, complex_field_arithmetic zeta ell terms primitive,
    etaValue, aValue, bValue]
  rw [← host_kernel_coefficient]
  change (nativeKernel (RingHom.id ℂ) (SEAEtaGeneratedRelation59.relation zeta ell terms)
    ell (SEAEtaParameters.sourceS ell) (canonicalA (jFunction z)) (canonicalB (jFunction z))
      (complexConjugate ell index z)).coeff degree = _
  rw [canonical_guarded_kernel_eq_indexed zeta ell terms primitive index z guarded]

end Cryptopals.SEACompiledCanonicalKernel59
