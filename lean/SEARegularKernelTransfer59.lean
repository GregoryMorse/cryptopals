import SEARegularCompiledKernel59
import SEAUniversalKernelRemainder59
import SEACyclicClosureIdentity59
import SEAEtaConditionalTransfer59
import SEAExpressionPolynomial59

set_option autoImplicit false
set_option maxHeartbeats 2800000

/-! Transfer the actual division and scalar-closure identities of the
regular reconstructed kernel. The witness retains the program and every
finite integration inverse; no specialized geometric identity is assumed. -/
namespace Cryptopals.SEARegularKernelTransfer59

open Polynomial UpperHalfPlane
open SEARegularCompiledKernel59 SEAUniversalKernelRemainder59 SEAUniversalKernelClosure59
open SEAEtaRationalExpression59 SEAElkiesRationalKernel59 SEAElkiesRationalGuards59
open SEAEtaRationalPolynomial59 SEAExpressionPolynomial59 SEAEtaLocalizedNorm59
open SEAEtaGuardedTransfer59 SEAEtaConditionalTransfer59 SEACyclicClosureIdentity59
open SEAComplexCanonicalRecovery59 SEAEtaCanonicalModel59

noncomputable local instance polynomialSemiring (ell : Nat) : Semiring (Polynomial (Coefficients ell)) :=
  (Polynomial.commRing (R := Coefficients ell)).toSemiring

noncomputable def recoveryWitness (ell terms : Nat) : Expr (SourceRing ell) :=
  branchWitness ell terms+(sourceA ell+sourceB ell)+
    listSum ((Finset.univ.toList : List (Fin ((ell-1)/2))).map fun i => kernelExpression ell terms i.val)

noncomputable def arguments (ell terms : Nat) : Variables ((ell-1)/2) → Expr (SourceRing ell) :=
  assignment ((ell-1)/2) (sourceA ell) (sourceB ell) (fun i => kernelExpression ell terms i.val)

noncomputable def universalExpression (ell terms : Nat) (U : IntegerCoefficients ((ell-1)/2)) : Expr (SourceRing ell) :=
  polynomialExpression (Int.castRingHom (SourceRing ell)) U (arguments ell terms)

theorem recovery_good_iff {F : Type*} [Field F] (ell terms : Nat) (f : SourceRing ell →+* F) :
    Good f (recoveryWitness ell terms) ↔ Good f (branchWitness ell terms) ∧
      Good f (sourceA ell) ∧ Good f (sourceB ell) ∧
      ∀ i : Fin ((ell-1)/2), Good f (kernelExpression ell terms i.val) := by
  rw [recoveryWitness,good_plus,good_plus,good_plus,good_list_sum_iff]
  constructor
  · rintro ⟨⟨branch,a,b⟩,cells⟩
    exact ⟨branch,a,b,fun i => cells _ (List.mem_map.mpr ⟨i,by simp,rfl⟩)⟩
  · rintro ⟨branch,a,b,cells⟩
    refine ⟨⟨branch,a,b⟩,?_⟩
    intro item member
    obtain ⟨i,_,rfl⟩ := List.mem_map.mp member
    exact cells i

theorem universal_expression_good {F : Type*} [Field F] (ell terms : Nat) (f : SourceRing ell →+* F)
    (U : IntegerCoefficients ((ell-1)/2)) (accepted : Good f (recoveryWitness ell terms)) :
    Good f (universalExpression ell terms U) := by
  obtain ⟨_,a,b,cells⟩ := (recovery_good_iff ell terms f).mp accepted
  apply good_polynomial_expression
  intro i
  cases i with
  | inl i => fin_cases i <;> assumption
  | inr i => exact cells i

theorem evaluated_universal {F : Type*} [Field F] (ell terms : Nat) (f : SourceRing ell →+* F)
    (U : IntegerCoefficients ((ell-1)/2)) :
    value f (universalExpression ell terms U)=
      specialize ((ell-1)/2) (value f (sourceA ell)) (value f (sourceB ell))
        (fun i => (kernel ell terms f).coeff i.val) U := by
  have scalars : f.comp (Int.castRingHom (SourceRing ell))=Int.castRingHom F := by ext n; simp
  have args : (fun i => value f (arguments ell terms i))=
      assignment ((ell-1)/2) (value f (sourceA ell)) (value f (sourceB ell))
        (fun i => (kernel ell terms f).coeff i.val) := by
    funext i
    cases i with
    | inl i => fin_cases i <;> rfl
    | inr i => exact evaluated_kernel_coefficient ell terms i.val f
  unfold universalExpression
  rw [value_polynomial_expression,scalars,args]
  rfl

theorem evaluated_remainder {F : Type*} [Field F] (ell terms degree : Nat) (f : SourceRing ell →+* F) :
    value f (universalExpression ell terms ((universalRemainder ((ell-1)/2) ell).coeff degree))=
      ((SchoofTorsionRing.shortCurve (value f (sourceA ell)) (value f (sourceB ell))).preΨ (ell:Int) %ₘ
        kernel ell terms f).coeff degree := by
  rw [evaluated_universal,← Polynomial.coeff_map]
  obtain ⟨monic,degreeK⟩ := kernel_monic_degree ell terms f
  rw [universal_remainder_specializes _ _ _ _ _ monic degreeK]

theorem evaluated_closure {F : Type*} [Field F] (ell terms n degree : Nat) (f : SourceRing ell →+* F) :
    value f (universalExpression ell terms ((universalClosureRemainder ((ell-1)/2) n).coeff degree))=
      (homogeneousSubstitution ((ell-1)/2) (kernel ell terms f)
        ((SchoofTorsionRing.shortCurve (value f (sourceA ell)) (value f (sourceB ell))).Φ (n:Int))
        ((SchoofTorsionRing.shortCurve (value f (sourceA ell)) (value f (sourceB ell))).ΨSq (n:Int)) %ₘ
          kernel ell terms f).coeff degree := by
  rw [evaluated_universal,← Polynomial.coeff_map]
  obtain ⟨monic,degreeK⟩ := kernel_monic_degree ell terms f
  rw [universal_closure_remainder_specializes _ _ _ _ _ monic degreeK]

theorem analytic_remainder_zero (zeta : Complexˣ) (ell terms : Nat) [NeZero ell] [Fact (Nat.Prime ell)]
    (primitive : IsPrimitiveRoot zeta ell) (large : 2<ell) (index : Option (Fin ell))
    (z : UpperHalfPlane) (degree : Nat)
    (accepted : Good (complexEvaluation ell z (SEAEtaAnalyticNorm.conjugate ell z index)) (recoveryWitness ell terms)) :
    value (complexEvaluation ell z (SEAEtaAnalyticNorm.conjugate ell z index))
      (universalExpression ell terms ((universalRemainder ((ell-1)/2) ell).coeff degree))=0 := by
  let f := complexEvaluation ell z (SEAEtaAnalyticNorm.conjugate ell z index)
  have branch := ((recovery_good_iff ell terms f).mp accepted).1
  have branchActual := branch
  dsimp only [f] at branchActual
  rw [complex_evaluation_eq] at branchActual
  obtain ⟨fourNZ,sixNZ,_⟩ := analytic_guards ell terms index z branchActual
  obtain ⟨source4,source6,_,_,_⟩ := analytic_targets zeta ell terms primitive index z branchActual
  have source4' : value f (sourceA ell)=canonicalA (SEAEtaModularDerivatives59.jFunction z) := by
    simpa only [f,complex_evaluation_eq] using source4
  have source6' : value f (sourceB ell)=canonicalB (SEAEtaModularDerivatives59.jFunction z) := by
    simpa only [f,complex_evaluation_eq] using source6
  rw [evaluated_remainder,analytic_kernel_eq_indexed zeta ell terms primitive index z branch,source4',source6',
    (Polynomial.modByMonic_eq_zero_iff_dvd (canonical_indexed_kernel_monic z ell large index fourNZ sixNZ)).mpr
      (canonical_indexed_kernel_divides z ell large index fourNZ sixNZ),Polynomial.coeff_zero]

theorem analytic_closure_zero (zeta : Complexˣ) (ell terms : Nat) [NeZero ell] [Fact (Nat.Prime ell)]
    (primitive : IsPrimitiveRoot zeta ell) (large : 2<ell) (index : Option (Fin ell))
    (z : UpperHalfPlane) (n degree : Nat) (positive : 0<n) (within : n≤(ell-1)/2)
    (accepted : Good (complexEvaluation ell z (SEAEtaAnalyticNorm.conjugate ell z index)) (recoveryWitness ell terms)) :
    value (complexEvaluation ell z (SEAEtaAnalyticNorm.conjugate ell z index))
      (universalExpression ell terms ((universalClosureRemainder ((ell-1)/2) n).coeff degree))=0 := by
  let f := complexEvaluation ell z (SEAEtaAnalyticNorm.conjugate ell z index)
  have branch := ((recovery_good_iff ell terms f).mp accepted).1
  have branchActual := branch
  dsimp only [f] at branchActual
  rw [complex_evaluation_eq] at branchActual
  obtain ⟨fourNZ,sixNZ,_⟩ := analytic_guards ell terms index z branchActual
  obtain ⟨source4,source6,_,_,_⟩ := analytic_targets zeta ell terms primitive index z branchActual
  have source4' : value f (sourceA ell)=canonicalA (SEAEtaModularDerivatives59.jFunction z) := by
    simpa only [f,complex_evaluation_eq] using source4
  have source6' : value f (sourceB ell)=canonicalB (SEAEtaModularDerivatives59.jFunction z) := by
    simpa only [f,complex_evaluation_eq] using source6
  have := canonical_source_is_elliptic z fourNZ sixNZ
  obtain ⟨P,order,kernelP⟩ := canonical_indexed_kernel_is_cyclic z ell large index fourNZ sixNZ
  have shape : ell=2*((ell-1)/2)+1 := by
    obtain ⟨d,h⟩ := (Fact.out : Nat.Prime ell).odd_of_ne_two (by omega)
    omega
  have divides := cyclic_kernel_divides_scalar_substitution (canonicalA (SEAEtaModularDerivatives59.jFunction z))
    (canonicalB (SEAEtaModularDerivatives59.jFunction z)) ell ((ell-1)/2) n Fact.out shape P order positive within
  dsimp only at divides
  rw [← kernelP] at divides
  rw [evaluated_closure,analytic_kernel_eq_indexed zeta ell terms primitive index z branch,source4',source6',
    (Polynomial.modByMonic_eq_zero_iff_dvd (canonical_indexed_kernel_monic z ell large index fourNZ sixNZ)).mpr divides,
    Polynomial.coeff_zero]

theorem specialized_remainder_zero {F : Type*} [Field F]
    (zeta : Complexˣ) (ell terms : Nat) [NeZero ell] [Fact (Nat.Prime ell)]
    (primitive : IsPrimitiveRoot zeta ell) (large : 2<ell) (f : Coefficients ell →+* F)
    (x y : F) (root : (SEAEtaUniversalNewton59.fiber ell terms y).IsRoot x)
    (accepted : Good (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f y) x) (recoveryWitness ell terms)) (degree : Nat) :
    value (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f y) x)
      (universalExpression ell terms ((universalRemainder ((ell-1)/2) ell).coeff degree))=0 := by
  have equation := conditional_specialized_rational_identity_with zeta ell terms Fact.out primitive
    (recoveryWitness ell terms) (universalExpression ell terms ((universalRemainder ((ell-1)/2) ell).coeff degree)) 0
    (Filter.Eventually.of_forall fun z index witnessGood _ _ => by
      simpa only [value_zero] using analytic_remainder_zero zeta ell terms primitive large index z degree witnessGood)
    f x y root accepted (universal_expression_good ell terms _ _ accepted) (good_zero _)
  simpa only [value_zero] using equation

theorem specialized_closure_zero {F : Type*} [Field F]
    (zeta : Complexˣ) (ell terms : Nat) [NeZero ell] [Fact (Nat.Prime ell)]
    (primitive : IsPrimitiveRoot zeta ell) (large : 2<ell) (f : Coefficients ell →+* F)
    (x y : F) (root : (SEAEtaUniversalNewton59.fiber ell terms y).IsRoot x)
    (accepted : Good (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f y) x) (recoveryWitness ell terms))
    (n degree : Nat) (positive : 0<n) (within : n≤(ell-1)/2) :
    value (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f y) x)
      (universalExpression ell terms ((universalClosureRemainder ((ell-1)/2) n).coeff degree))=0 := by
  have equation := conditional_specialized_rational_identity_with zeta ell terms Fact.out primitive
    (recoveryWitness ell terms) (universalExpression ell terms ((universalClosureRemainder ((ell-1)/2) n).coeff degree)) 0
    (Filter.Eventually.of_forall fun z index witnessGood _ _ => by
      simpa only [value_zero] using analytic_closure_zero zeta ell terms primitive large index z n degree positive within witnessGood)
    f x y root accepted (universal_expression_good ell terms _ _ accepted) (good_zero _)
  simpa only [value_zero] using equation

end Cryptopals.SEARegularKernelTransfer59
