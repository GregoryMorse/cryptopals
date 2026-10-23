import SEACompiledDivisionTransfer59
import SEACyclicClosureIdentity59

set_option autoImplicit false
set_option maxHeartbeats 2400000

/-! Specialize the actual scalar-closure identities of the computed
generic eta kernel, retaining precisely the existing recovery witness.
Homogeneous substitution adds no inverses of scalar-coordinate values. -/
namespace Cryptopals.SEACompiledClosureTransfer59

open Polynomial UpperHalfPlane
open SEACompiledCanonicalKernel59 SEACompiledDivisionTransfer59
open SEAUniversalKernelRemainder59 SEAUniversalKernelClosure59 SEAExpressionPolynomial59
open SEAEtaRationalExpression59 SEAElkiesRationalKernel59 SEAElkiesRationalGuards59
open SEAEtaLocalizedNorm59 SEAEtaGuardedTransfer59 SEAEtaConditionalTransfer59
open SEAEtaCanonicalModel59 SEAEtaModularDerivatives59 SEAComplexCanonicalRecovery59
open SEACanonicalLiteralKernel59 SEACanonicalAcceptedKernel59 SEACyclicClosureIdentity59

noncomputable local instance polynomialSemiring (ell : ℕ) : Semiring (Polynomial (Coefficients ell)) :=
  (Polynomial.commRing (R := Coefficients ell)).toSemiring

noncomputable def closureExpression (ell terms n degree : ℕ) : Expr (SourceRing ell) :=
  polynomialExpression (Int.castRingHom (SourceRing ell))
    ((universalClosureRemainder ((ell-1)/2) n).coeff degree) (remainderArguments ell terms)

theorem closure_expression_good {F : Type*} [Field F]
    (ell terms n degree : ℕ) (f : SourceRing ell →+* F)
    (accepted : Good f (recoveryWitness ell terms)) : Good f (closureExpression ell terms n degree) := by
  obtain ⟨_, aGood, bGood, cells⟩ := (recovery_witness_good_iff ell terms f).mp accepted
  apply good_polynomial_expression
  intro i
  cases i with
  | inl i => fin_cases i <;> assumption
  | inr i => exact cells i

theorem evaluated_universal_expression {F : Type*} [Field F]
    (ell terms : ℕ) (f : SourceRing ell →+* F) (U : IntegerCoefficients ((ell-1)/2)) :
    let a := value f (sourceAExpression ell)
    let b := value f (sourceBExpression ell)
    let K := nativeKernel (f.comp (liftCoefficients ell)) (SEACompiledCanonicalKernel59.relation ell terms)
      ell (SEAEtaParameters.sourceS ell) a b (value f (etaArgument ell))
    value f (polynomialExpression (Int.castRingHom (SourceRing ell)) U (remainderArguments ell terms)) =
      specialize ((ell-1)/2) a b (fun i => K.coeff i.val) U := by
  let a := value f (sourceAExpression ell)
  let b := value f (sourceBExpression ell)
  let K := nativeKernel (f.comp (liftCoefficients ell)) (SEACompiledCanonicalKernel59.relation ell terms)
    ell (SEAEtaParameters.sourceS ell) a b (value f (etaArgument ell))
  have scalarMap : f.comp (Int.castRingHom (SourceRing ell))=Int.castRingHom F := by ext k; simp
  have args : (fun i => value f (remainderArguments ell terms i))=
      assignment ((ell-1)/2) a b (fun i => K.coeff i.val) := by
    funext i
    cases i with
    | inl i => fin_cases i <;> rfl
    | inr i => exact evaluated_kernel_coefficient ell terms i.val f
  rw [value_polynomial_expression, scalarMap, args]
  rfl

theorem evaluated_closure_coefficient {F : Type*} [Field F]
    (ell terms n degree : ℕ) (f : SourceRing ell →+* F) :
    let a := value f (sourceAExpression ell)
    let b := value f (sourceBExpression ell)
    let K := nativeKernel (f.comp (liftCoefficients ell)) (SEACompiledCanonicalKernel59.relation ell terms)
      ell (SEAEtaParameters.sourceS ell) a b (value f (etaArgument ell))
    value f (closureExpression ell terms n degree)=
      (homogeneousSubstitution ((ell-1)/2) K ((SchoofTorsionRing.shortCurve a b).Φ (n:Int))
        ((SchoofTorsionRing.shortCurve a b).ΨSq (n:Int)) %ₘ K).coeff degree := by
  unfold closureExpression
  rw [evaluated_universal_expression, ← Polynomial.coeff_map]
  obtain ⟨monic, kernelDegree⟩ := native_kernel_monic_degree (f.comp (liftCoefficients ell))
    (SEACompiledCanonicalKernel59.relation ell terms) ell (SEAEtaParameters.sourceS ell)
    (value f (sourceAExpression ell)) (value f (sourceBExpression ell)) (value f (etaArgument ell))
  rw [universal_closure_remainder_specializes _ _ _ _ _ monic kernelDegree]

theorem analytic_closure_zero (zeta : ℂˣ) (ell terms : ℕ)
    [NeZero ell] [Fact (Nat.Prime ell)] (primitive : IsPrimitiveRoot zeta ell) (large : 2<ell)
    (index : Option (Fin ell)) (z : UpperHalfPlane) (n degree : ℕ)
    (positive : 0<n) (within : n≤(ell-1)/2)
    (accepted : Good (complexEvaluation ell z (SEAEtaAnalyticNorm.conjugate ell z index))
      (recoveryWitness ell terms)) :
    value (complexEvaluation ell z (SEAEtaAnalyticNorm.conjugate ell z index))
      (closureExpression ell terms n degree)=0 := by
  let f := complexEvaluation ell z (SEAEtaAnalyticNorm.conjugate ell z index)
  have branch := ((recovery_witness_good_iff ell terms f).mp accepted).1
  have guarded := analytic_accepted_guards zeta ell terms primitive index z branch
  obtain ⟨fourNZ, sixNZ⟩ := canonical_guards_force_source_forms _ ell _ z _ guarded
  obtain ⟨_, _, aValue, bValue⟩ := complex_argument_values ell index z
  have coefficients : nativeKernel (f.comp (liftCoefficients ell))
      (SEACompiledCanonicalKernel59.relation ell terms) ell (SEAEtaParameters.sourceS ell)
      (value f (sourceAExpression ell)) (value f (sourceBExpression ell)) (value f (etaArgument ell)) =
      canonicalIndexedKernel z ell index := by
    apply Polynomial.ext
    intro k
    exact (evaluated_kernel_coefficient ell terms k f).symm.trans
      (analytic_kernel_coefficient zeta ell terms primitive index z k branch)
  have := canonical_source_is_elliptic z fourNZ sixNZ
  obtain ⟨P, order, kernel⟩ := canonical_indexed_kernel_is_cyclic z ell large index fourNZ sixNZ
  have shape : ell=2*((ell-1)/2)+1 := by
    obtain ⟨d, h⟩ := (Fact.out : Nat.Prime ell).odd_of_ne_two (by omega)
    omega
  have divides := cyclic_kernel_divides_scalar_substitution (canonicalA (jFunction z))
    (canonicalB (jFunction z)) ell ((ell-1)/2) n Fact.out shape P order positive within
  dsimp only at divides
  rw [← kernel] at divides
  have rem := evaluated_closure_coefficient ell terms n degree f
  dsimp only at rem
  rw [coefficients, aValue, bValue,
    (Polynomial.modByMonic_eq_zero_iff_dvd
      (canonical_indexed_kernel_monic z ell large index fourNZ sixNZ)).mpr divides,
    Polynomial.coeff_zero] at rem
  exact rem

theorem specialized_closure_zero {F : Type*} [Field F]
    (zeta : ℂˣ) (ell terms : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (primitive : IsPrimitiveRoot zeta ell) (large : 2<ell) (f : Coefficients ell →+* F)
    (x y : F) (root : (SEAEtaUniversalNewton59.fiber ell terms y).IsRoot x)
    (accepted : Good (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f y) x)
      (recoveryWitness ell terms)) (n degree : ℕ) (positive : 0<n) (within : n≤(ell-1)/2) :
    value (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f y) x)
      (closureExpression ell terms n degree)=0 := by
  have equation := conditional_specialized_rational_identity_with zeta ell terms Fact.out primitive
    (recoveryWitness ell terms) (closureExpression ell terms n degree) 0
    (Filter.Eventually.of_forall fun z index witnessGood _ _ => by
      simpa only [value_zero] using
        analytic_closure_zero zeta ell terms primitive large index z n degree positive within witnessGood)
    f x y root accepted
    (closure_expression_good ell terms n degree _ accepted) (good_zero _)
  simpa only [value_zero] using equation

theorem specialized_native_closure_divides {F : Type*} [Field F]
    (zeta : ℂˣ) (ell terms : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (primitive : IsPrimitiveRoot zeta ell) (large : 2<ell) (f : Coefficients ell →+* F)
    (x y : F) (root : (SEAEtaUniversalNewton59.fiber ell terms y).IsRoot x)
    (accepted : Good (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f y) x)
      (recoveryWitness ell terms)) (n : ℕ) (positive : 0<n) (within : n≤(ell-1)/2) :
    let h := Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f y) x
    let a := value h (sourceAExpression ell)
    let b := value h (sourceBExpression ell)
    let K := nativeKernel (h.comp (liftCoefficients ell)) (SEACompiledCanonicalKernel59.relation ell terms)
      ell (SEAEtaParameters.sourceS ell) a b (value h (etaArgument ell))
    K ∣ homogeneousSubstitution ((ell-1)/2) K ((SchoofTorsionRing.shortCurve a b).Φ (n:Int))
      ((SchoofTorsionRing.shortCurve a b).ΨSq (n:Int)) := by
  let h := Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f y) x
  obtain ⟨monic, _⟩ := native_kernel_monic_degree (h.comp (liftCoefficients ell))
    (SEACompiledCanonicalKernel59.relation ell terms) ell (SEAEtaParameters.sourceS ell)
    (value h (sourceAExpression ell)) (value h (sourceBExpression ell)) (value h (etaArgument ell))
  apply (Polynomial.modByMonic_eq_zero_iff_dvd monic).mp
  apply Polynomial.ext
  intro k
  have zero := specialized_closure_zero zeta ell terms primitive large f x y root accepted n k positive within
  rw [evaluated_closure_coefficient] at zero
  exact zero.trans (Polynomial.coeff_zero k).symm

end Cryptopals.SEACompiledClosureTransfer59
