import SEACompiledCanonicalKernel59
import SEAUniversalKernelRemainder59

set_option autoImplicit false
set_option maxHeartbeats 2400000

/-! Specialize an actual division-polynomial identity for the computed
generic eta kernel. The only acceptance premise is the complete source
inverse witness. There is no supplied analytic identity, torsion point,
finite-field cyclic kernel or successful remainder check. -/
namespace Cryptopals.SEACompiledDivisionTransfer59

open Polynomial UpperHalfPlane
open SEACompiledCanonicalKernel59 SEAUniversalKernelRemainder59 SEAExpressionPolynomial59
open SEAEtaRationalExpression59 SEAElkiesRationalKernel59 SEAElkiesRationalGuards59
open SEAEtaRationalPolynomial59 SEAEtaLocalizedNorm59 SEAEtaGuardedTransfer59 SEAEtaConditionalTransfer59
open SEAEtaCanonicalModel59 SEAEtaModularDerivatives59 SEAComplexCanonicalRecovery59
open SEACanonicalLiteralKernel59 SEACanonicalAcceptedKernel59

noncomputable local instance polynomialSemiring (ell : ℕ) : Semiring (Polynomial (Coefficients ell)) :=
  (Polynomial.commRing (R := Coefficients ell)).toSemiring

noncomputable def recoveryWitness (ell terms : ℕ) : Expr (SourceRing ell) :=
  branchWitness ell terms + (sourceAExpression ell + sourceBExpression ell) +
    listSum ((Finset.univ.toList : List (Fin ((ell-1)/2))).map
      fun i => kernelExpression ell terms i.val)

noncomputable def remainderArguments (ell terms : ℕ) : Variables ((ell-1)/2) → Expr (SourceRing ell) :=
  assignment ((ell-1)/2) (sourceAExpression ell) (sourceBExpression ell)
    (fun i => kernelExpression ell terms i.val)

noncomputable def remainderExpression (ell terms degree : ℕ) : Expr (SourceRing ell) :=
  polynomialExpression (Int.castRingHom (SourceRing ell))
    ((universalRemainder ((ell-1)/2) ell).coeff degree) (remainderArguments ell terms)

theorem recovery_witness_good_iff {F : Type*} [Field F]
    (ell terms : ℕ) (f : SourceRing ell →+* F) :
    Good f (recoveryWitness ell terms) ↔ Good f (branchWitness ell terms) ∧
      Good f (sourceAExpression ell) ∧ Good f (sourceBExpression ell) ∧
      ∀ i : Fin ((ell-1)/2), Good f (kernelExpression ell terms i.val) := by
  rw [recoveryWitness, good_plus, good_plus, good_plus, good_list_sum_iff]
  constructor
  · rintro ⟨⟨branch, a, b⟩, cells⟩
    exact ⟨branch, a, b, fun i => cells _ (List.mem_map.mpr ⟨i, by simp, rfl⟩)⟩
  · rintro ⟨branch, a, b, cells⟩
    refine ⟨⟨branch, a, b⟩, ?_⟩
    intro item member
    obtain ⟨i, _, rfl⟩ := List.mem_map.mp member
    exact cells i

theorem remainder_expression_good {F : Type*} [Field F]
    (ell terms degree : ℕ) (f : SourceRing ell →+* F)
    (accepted : Good f (recoveryWitness ell terms)) : Good f (remainderExpression ell terms degree) := by
  obtain ⟨_, aGood, bGood, cells⟩ := (recovery_witness_good_iff ell terms f).mp accepted
  apply good_polynomial_expression
  intro i
  cases i with
  | inl i => fin_cases i <;> assumption
  | inr i => exact cells i

theorem evaluated_remainder_coefficient {F : Type*} [Field F]
    (ell terms degree : ℕ) (f : SourceRing ell →+* F) :
    let a := value f (sourceAExpression ell)
    let b := value f (sourceBExpression ell)
    let K := nativeKernel (f.comp (liftCoefficients ell)) (SEACompiledCanonicalKernel59.relation ell terms)
      ell (SEAEtaParameters.sourceS ell) a b (value f (etaArgument ell))
    value f (remainderExpression ell terms degree)=
      ((SchoofTorsionRing.shortCurve a b).preΨ (ell:Int) %ₘ K).coeff degree := by
  let a := value f (sourceAExpression ell)
  let b := value f (sourceBExpression ell)
  let K := nativeKernel (f.comp (liftCoefficients ell)) (SEACompiledCanonicalKernel59.relation ell terms)
    ell (SEAEtaParameters.sourceS ell) a b (value f (etaArgument ell))
  have scalarMap : f.comp (Int.castRingHom (SourceRing ell))=Int.castRingHom F := by ext n; simp
  have args : (fun i => value f (remainderArguments ell terms i))=
      assignment ((ell-1)/2) a b (fun i => K.coeff i.val) := by
    funext i
    cases i with
    | inl i => fin_cases i <;> rfl
    | inr i => exact evaluated_kernel_coefficient ell terms i.val f
  unfold remainderExpression
  rw [value_polynomial_expression, scalarMap, args]
  change specialize ((ell-1)/2) a b (fun i => K.coeff i.val)
      ((universalRemainder ((ell-1)/2) ell).coeff degree) = _
  rw [← Polynomial.coeff_map]
  obtain ⟨monic, kernelDegree⟩ := native_kernel_monic_degree (f.comp (liftCoefficients ell))
    (SEACompiledCanonicalKernel59.relation ell terms) ell (SEAEtaParameters.sourceS ell)
    a b (value f (etaArgument ell))
  rw [universal_remainder_specializes _ _ _ _ K monic kernelDegree]

theorem analytic_remainder_zero (zeta : ℂˣ) (ell terms : ℕ)
    [NeZero ell] [Fact (Nat.Prime ell)] (primitive : IsPrimitiveRoot zeta ell) (large : 2<ell)
    (index : Option (Fin ell)) (z : UpperHalfPlane) (degree : ℕ)
    (accepted : Good (complexEvaluation ell z (SEAEtaAnalyticNorm.conjugate ell z index))
      (recoveryWitness ell terms)) :
    value (complexEvaluation ell z (SEAEtaAnalyticNorm.conjugate ell z index))
      (remainderExpression ell terms degree)=0 := by
  let f := complexEvaluation ell z (SEAEtaAnalyticNorm.conjugate ell z index)
  have branch := ((recovery_witness_good_iff ell terms f).mp accepted).1
  have guarded := analytic_accepted_guards zeta ell terms primitive index z branch
  obtain ⟨fourNZ, sixNZ⟩ := canonical_guards_force_source_forms _ ell _ z _ guarded
  obtain ⟨etaValue, _, aValue, bValue⟩ := complex_argument_values ell index z
  have coefficients : nativeKernel (f.comp (liftCoefficients ell))
      (SEACompiledCanonicalKernel59.relation ell terms) ell (SEAEtaParameters.sourceS ell)
      (value f (sourceAExpression ell)) (value f (sourceBExpression ell)) (value f (etaArgument ell)) =
      canonicalIndexedKernel z ell index := by
    apply Polynomial.ext
    intro n
    exact (evaluated_kernel_coefficient ell terms n f).symm.trans
      (analytic_kernel_coefficient zeta ell terms primitive index z n branch)
  have rem := evaluated_remainder_coefficient ell terms degree f
  dsimp only at rem
  rw [coefficients, aValue, bValue,
    (Polynomial.modByMonic_eq_zero_iff_dvd
      (canonical_indexed_kernel_monic z ell large index fourNZ sixNZ)).mpr
      (canonical_indexed_kernel_divides z ell large index fourNZ sixNZ), Polynomial.coeff_zero] at rem
  exact rem

theorem specialized_remainder_zero {F : Type*} [Field F]
    (zeta : ℂˣ) (ell terms : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (primitive : IsPrimitiveRoot zeta ell) (large : 2<ell) (f : Coefficients ell →+* F)
    (x y : F) (root : (SEAEtaUniversalNewton59.fiber ell terms y).IsRoot x)
    (accepted : Good (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f y) x)
      (recoveryWitness ell terms)) (degree : ℕ) :
    value (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f y) x)
      (remainderExpression ell terms degree)=0 := by
  have equation := conditional_specialized_rational_identity_with zeta ell terms Fact.out primitive
    (recoveryWitness ell terms) (remainderExpression ell terms degree) 0
    (Filter.Eventually.of_forall fun z index witnessGood _ _ => by
      simpa only [value_zero] using analytic_remainder_zero zeta ell terms primitive large index z degree witnessGood)
    f x y root accepted
    (remainder_expression_good ell terms degree _ accepted) (good_zero _)
  simpa only [value_zero] using equation

theorem specialized_native_kernel_divides {F : Type*} [Field F]
    (zeta : ℂˣ) (ell terms : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (primitive : IsPrimitiveRoot zeta ell) (large : 2<ell) (f : Coefficients ell →+* F)
    (x y : F) (root : (SEAEtaUniversalNewton59.fiber ell terms y).IsRoot x)
    (accepted : Good (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f y) x)
      (recoveryWitness ell terms)) :
    let h := Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f y) x
    let a := value h (sourceAExpression ell)
    let b := value h (sourceBExpression ell)
    nativeKernel (h.comp (liftCoefficients ell)) (SEACompiledCanonicalKernel59.relation ell terms)
      ell (SEAEtaParameters.sourceS ell) a b (value h (etaArgument ell)) ∣
      (SchoofTorsionRing.shortCurve a b).preΨ (ell:Int) := by
  let h := Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f y) x
  obtain ⟨monic, _⟩ := native_kernel_monic_degree (h.comp (liftCoefficients ell))
    (SEACompiledCanonicalKernel59.relation ell terms) ell (SEAEtaParameters.sourceS ell)
    (value h (sourceAExpression ell)) (value h (sourceBExpression ell)) (value h (etaArgument ell))
  apply (Polynomial.modByMonic_eq_zero_iff_dvd monic).mp
  apply Polynomial.ext
  intro n
  have zero := specialized_remainder_zero zeta ell terms primitive large f x y root accepted n
  rw [evaluated_remainder_coefficient] at zero
  exact zero.trans (Polynomial.coeff_zero n).symm

end Cryptopals.SEACompiledDivisionTransfer59
