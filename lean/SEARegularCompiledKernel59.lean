import SEAEtaRegularProgramAnalytic59
import SEAComplexCanonicalRecovery59
import SEAEtaGuardedTransfer59

set_option autoImplicit false
set_option maxHeartbeats 2600000

/-! Compile regular quotient targets and the entire finite kernel loop.
Accepted complex executions recover the actual indexed cyclic kernel,
including zero j partials; no supplied kernel or target is a premise. -/
namespace Cryptopals.SEARegularCompiledKernel59

open Polynomial UpperHalfPlane
open SEAEtaRationalExpression59 SEAElkiesRationalKernel59 SEAElkiesRationalGuards59
open SEAEtaRationalPolynomial59 SEAEtaRationalDirection59 SEAEtaRegularProgram59
open SEAEtaRegularProgramAnalytic59 SEAEtaLocalizedNorm59 SEAEtaGuardedTransfer59
open SEAEtaModularDerivatives59 SEAEtaLogDerivative59 SEAEtaPartialCalculus59
open SEAEtaCanonicalModel59 SEAEtaCanonicalConnection59
open SEAComplexCanonicalRecovery59 SEAEtaCurveTarget59 SEAComplexWeierstrassCurve
open SEAFieldHostKernel59

noncomputable local instance polynomialSemiring (ell : Nat) : Semiring (Polynomial (Coefficients ell)) :=
  (Polynomial.commRing (R := Coefficients ell)).toSemiring

abbrev SourceRing (ell : Nat) := Polynomial (Polynomial (Coefficients ell))
noncomputable def relation (ell terms : Nat) : MvPolynomial (Fin 2) (Coefficients ell) :=
  SEAEtaBivariateNorm59.asBivariate (localizedNorm ell terms)

noncomputable def sourceA (ell : Nat) : Expr (SourceRing ell) :=
  -natural (R := SourceRing ell) 3*four (A := Coefficients ell)
noncomputable def sourceB (ell : Nat) : Expr (SourceRing ell) :=
  -natural (R := SourceRing ell) 2*four (A := Coefficients ell)

noncomputable def domain (ell terms : Nat) : Expr (SourceRing ell) :=
  let J : Expr (SourceRing ell) := j
  (J*(J-natural 1728)*dg (relation ell terms))⁻¹

noncomputable def branchWitness (ell terms : Nat) : Expr (SourceRing ell) :=
  domain ell terms+etaDot (relation ell terms) (SEAEtaParameters.sourceS ell)+
    fourth (relation ell terms) ell (SEAEtaParameters.sourceS ell)

noncomputable def kernelExpression (ell terms degree : Nat) : Expr (SourceRing ell) :=
  let P := relation ell terms
  let s := SEAEtaParameters.sourceS ell
  kernelCell ell ((ell-1)/2) degree (coordinateSum P ell s)
    (curveCell (sourceA ell) (sourceB ell) ((ell-1)/2))
    (curveCell (targetA P ell s) (targetB P ell s) ((ell-1)/2))

noncomputable def kernel {F : Type*} [Field F] (ell terms : Nat) (f : SourceRing ell →+* F) : Polynomial F :=
  hostKernel ((ell-1)/2) ell (value f (sourceA ell)) (value f (sourceB ell))
    (value f (targetA (relation ell terms) ell (SEAEtaParameters.sourceS ell)))
    (value f (targetB (relation ell terms) ell (SEAEtaParameters.sourceS ell)))
    (value f (coordinateSum (relation ell terms) ell (SEAEtaParameters.sourceS ell)))

theorem evaluated_kernel_coefficient {F : Type*} [Field F] (ell terms degree : Nat) (f : SourceRing ell →+* F) :
    value f (kernelExpression ell terms degree)=(kernel ell terms f).coeff degree := by
  unfold kernelExpression kernel
  rw [value_kernel_cell,host_kernel_coefficient]
  simp only [value_curve_cell]

theorem kernel_monic_degree {F : Type*} [Field F] (ell terms : Nat) (f : SourceRing ell →+* F) :
    (kernel ell terms f).Monic ∧ (kernel ell terms f).natDegree=(ell-1)/2 := by
  let K := kernel ell terms f
  let d := (ell-1)/2
  have bound : K.natDegree≤d := by
    dsimp only [K,kernel,hostKernel]
    apply Polynomial.natDegree_sum_le_of_forall_le
    intro n hn
    exact (Polynomial.natDegree_monomial_le _).trans (by have := Finset.mem_range.mp hn; omega)
  have top : K.coeff d=1 := by
    dsimp only [K,kernel]
    rw [host_kernel_coefficient,SEAElkiesKernelSeriesExtraction.kernel_leading_coefficient_one]
  exact ⟨Polynomial.monic_of_natDegree_le_of_coeff_eq_one d bound top,
    Polynomial.natDegree_eq_of_le_of_coeff_ne_zero bound (by rw [top]; exact one_ne_zero)⟩

theorem complex_evaluation_eq (ell : Nat) [NeZero ell] (index : Option (Fin ell)) (z : UpperHalfPlane) :
    complexEvaluation ell z (SEAEtaAnalyticNorm.conjugate ell z index)=
      actualEvaluation (complexEmbedding ell) ell index z := by
  unfold complexEvaluation SEAEtaAlgebraicTransfer59.evaluation actualEvaluation evaluation
  rw [← complex_conjugate_agrees,← j_agrees z]

theorem branch_good_iff {F : Type*} [Field F] (ell terms : Nat) (f : SourceRing ell →+* F) :
    Good f (branchWitness ell terms) ↔ Good f (domain ell terms) ∧
      Good f (etaDot (relation ell terms) (SEAEtaParameters.sourceS ell)) ∧
      Good f (fourth (relation ell terms) ell (SEAEtaParameters.sourceS ell)) := by
  simp only [branchWitness,good_plus,and_assoc]

theorem analytic_guards (ell terms : Nat) [NeZero ell] (index : Option (Fin ell)) (z : UpperHalfPlane)
    (accepted : Good (actualEvaluation (complexEmbedding ell) ell index z) (branchWitness ell terms)) :
    e4 z≠0 ∧ e6 z≠0 ∧ weightedX (MvPolynomial.map (complexEmbedding ell) (relation ell terms))
      (complexConjugate ell index) jFunction z≠0 := by
  have domainGood := ((branch_good_iff ell terms _).mp accepted).1
  have productNZ := ((inverse_guard_iff _ _).mp domainGood).2
  change value (actualEvaluation (complexEmbedding ell) ell index z)
    (j*(j-natural 1728)*dg (relation ell terms))≠0 at productNZ
  obtain ⟨_,jValue⟩ := argument_values (complexEmbedding ell) (complexConjugate ell index z) (jFunction z)
  change value (evaluation (complexEmbedding ell) (complexConjugate ell index z) (jFunction z))
    (j*(j-natural 1728)*dg (relation ell terms))≠0 at productNZ
  simp only [value_mul,value_sub,value_natural,jValue] at productNZ
  have jNZ := (mul_ne_zero_iff.mp (mul_ne_zero_iff.mp productNZ).1).1
  have jSpecial := (mul_ne_zero_iff.mp (mul_ne_zero_iff.mp productNZ).1).2
  have fourNZ : e4 z≠0 := by
    intro zero
    apply jNZ
    simp [jFunction,zero]
  refine ⟨fourNZ,?_,?_⟩
  · intro zero
    apply jSpecial
    apply sub_eq_zero.mpr
    unfold jFunction
    apply (div_eq_iff (delta_nonzero z z.2)).mpr
    unfold delta
    rw [zero]
    ring
  · have dgNZ := (mul_ne_zero_iff.mp productNZ).2
    exact ((weighted_values (complexEmbedding ell) (relation ell terms) ell index z).1).symm.trans_ne dgNZ

theorem physical_scale (z : UpperHalfPlane) (sixNZ : e6 z≠0) :
    coordinateScale (SEAComplexCanonicalRecovery59.sourceA z) (SEAComplexCanonicalRecovery59.sourceB z)*periodScale=
      scale z := by
  rw [coordinateScale,SEAComplexCanonicalRecovery59.sourceA,SEAComplexCanonicalRecovery59.sourceB,
    source_a4,source_a6]
  unfold scale
  field_simp [period_scale_nonzero,sixNZ]

theorem analytic_targets (zeta : Complexˣ) (ell terms : Nat) [NeZero ell] [Fact (Nat.Prime ell)]
    (primitive : IsPrimitiveRoot zeta ell) (index : Option (Fin ell)) (z : UpperHalfPlane)
    (accepted : Good (actualEvaluation (complexEmbedding ell) ell index z) (branchWitness ell terms)) :
    let f := actualEvaluation (complexEmbedding ell) ell index z
    let q := coordinateScale (SEAComplexCanonicalRecovery59.sourceA z) (SEAComplexCanonicalRecovery59.sourceB z)
    value f (sourceA ell)=canonicalA (jFunction z) ∧
      value f (sourceB ell)=canonicalB (jFunction z) ∧
      value f (targetA (relation ell terms) ell (SEAEtaParameters.sourceS ell))=q^2*(quotientCurve z ell index).a₄ ∧
      value f (targetB (relation ell terms) ell (SEAEtaParameters.sourceS ell))=q^3*(quotientCurve z ell index).a₆ ∧
      value f (coordinateSum (relation ell terms) ell (SEAEtaParameters.sourceS ell))=
        q*(-(ell : Complex)*periodScale*SEAEtaActualFourthTarget59.difference ell index z/2) := by
  obtain ⟨fourNZ,sixNZ,dgNZ⟩ := analytic_guards ell terms index z accepted
  obtain ⟨_,etaGood,fourthGood⟩ := (branch_good_iff ell terms _).mp accepted
  have relationMapped : MvPolynomial.map (complexEmbedding ell) (relation ell terms)=
      SEAEtaGeneratedRelation59.relation zeta ell terms :=
    SEAEtaBivariateNorm59.complex_localized_relation zeta ell terms primitive
  have relationZero : ∀ w : UpperHalfPlane, SEAEtaPartialCalculus59.value
      (MvPolynomial.map (complexEmbedding ell) (relation ell terms)) (complexConjugate ell index w) (jFunction w)=0 := by
    rw [relationMapped]
    exact SEAEtaGeneratedRelation59.actual_conjugate_is_generated_root zeta ell terms Fact.out primitive index
  have hValue := h_value _ _ ell index relationZero z z.2 fourNZ sixNZ dgNZ
  have fourValue := (fourth_value _ _ ell index relationZero z z.2 fourNZ sixNZ dgNZ).trans
    (SEAEtaCanonicalRegularTarget59.actual_fourth _ ell index relationZero z z.2 fourNZ sixNZ dgNZ)
  have sixValue := signed_sixth_value _ _ ell index relationZero z z.2 fourNZ sixNZ dgNZ etaGood fourthGood
  have scaleValue := physical_scale z sixNZ
  dsimp only
  refine ⟨?_,?_,?_,?_,?_⟩
  · simp only [sourceA,value_mul,value_neg,value_natural,actualEvaluation,value_four,canonicalA]
    ring
  · simp only [sourceB,value_mul,value_neg,value_natural,actualEvaluation,value_four,canonicalB]
    ring
  · simp only [targetA,value_mul,value_neg,value_natural,value_power,fourValue,quotient_a4]
    rw [← scaleValue]
    field_simp [show (ell : Complex)≠0 by exact_mod_cast NeZero.ne ell]
    ring
  · simp only [targetB,value_mul,value_neg,value_natural,value_power,sixValue,quotient_a6]
    rw [← scaleValue]
    field_simp [show (ell : Complex)≠0 by exact_mod_cast NeZero.ne ell]
    ring
  · simp only [coordinateSum,value_div,value_mul,value_neg,value_natural,hValue]
    rw [← scaleValue]
    ring

theorem analytic_kernel_eq_indexed (zeta : Complexˣ) (ell terms : Nat) [NeZero ell] [Fact (Nat.Prime ell)]
    (primitive : IsPrimitiveRoot zeta ell) (index : Option (Fin ell)) (z : UpperHalfPlane)
    (accepted : Good (complexEvaluation ell z (SEAEtaAnalyticNorm.conjugate ell z index)) (branchWitness ell terms)) :
    kernel ell terms (complexEvaluation ell z (SEAEtaAnalyticNorm.conjugate ell z index))=
      canonicalIndexedKernel z ell index := by
  rw [complex_evaluation_eq] at accepted ⊢
  obtain ⟨source4,source6,target4,target6,coordinate⟩ := analytic_targets zeta ell terms primitive index z accepted
  unfold kernel
  rw [source4,source6,target4,target6,coordinate]
  rfl

end Cryptopals.SEARegularCompiledKernel59
