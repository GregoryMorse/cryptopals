import SEARegularRecoveryAcceptance59
import SEAEtaConditionalTransfer59

set_option autoImplicit false
set_option maxHeartbeats 2600000

/-! Transfer the discriminant of the regular signed target. At dj=0 this
identifies the radicand used by the manual two-sign reference route. -/
namespace Cryptopals.SEARegularDiscriminant59

open Polynomial UpperHalfPlane
open SEAEtaRationalExpression59 SEAElkiesRationalKernel59 SEAElkiesRationalGuards59
open SEAEtaRationalPolynomial59 SEAEtaRationalDirection59 SEAEtaRegularProgram59
open SEAEtaRegularProgramAnalytic59 SEARegularCompiledKernel59 SEARegularRecoveryAcceptance59
open SEAEtaLocalizedNorm59 SEAEtaGuardedTransfer59 SEAEtaConditionalTransfer59
open SEAEtaLogDerivative59 SEAEtaModularDerivatives59 SEAEtaCanonicalConnection59
open SEAEtaActualFourthTarget59 SEAEtaActualSixthTarget59 SEAEtaCurveTarget59

noncomputable local instance polynomialSemiring (ell : Nat) : Semiring (Polynomial (Coefficients ell)) :=
  (Polynomial.commRing (R := Coefficients ell)).toSemiring

noncomputable def targetDeltaExpression (ell _terms : Nat) : Expr (SourceRing ell) :=
  let T := four (A := Coefficients ell)
  (power T 3-power T 2)/natural 1728*
    power (SEAEtaRationalDirection59.eta (A := Coefficients ell)) (SEAEtaCongruenceBridge.modulus ell)/
      power (natural ell) 12

noncomputable def differenceExpression (ell terms : Nat) : Expr (SourceRing ell) :=
  power (fourth (relation ell terms) ell (SEAEtaParameters.sourceS ell)) 3-
    power (sixth (relation ell terms) ell (SEAEtaParameters.sourceS ell)) 2

theorem actual_target_discriminant (ell : Nat) (index : Option (Fin ell)) (z : Complex) :
    targetE4 ell index z^3-targetE6 ell index z^2=1728*targetDelta ell index z := by
  cases index <;> dsimp only [targetE4,targetE6,targetDelta,delta] <;> ring

theorem canonical_source_delta (z : Complex) (sixNZ : e6 z≠0) :
    (canonicalFour z^3-canonicalFour z^2)/1728=scale z^6*delta z := by
  unfold canonicalFour scale delta
  field_simp [sixNZ]

theorem analytic_delta_value (ell terms : Nat) [NeZero ell] [Fact (Nat.Prime ell)]
    (index : Option (Fin ell)) (z : UpperHalfPlane) (sixNZ : e6 z≠0) :
    value (actualEvaluation (complexEmbedding ell) ell index z) (targetDeltaExpression ell terms)=
      scale z^6*(targetDelta ell index z/(ell : Complex)^12) := by
  have xValue := (argument_values (complexEmbedding ell) (complexConjugate ell index z) (jFunction z)).1
  change value (actualEvaluation (complexEmbedding ell) ell index z) SEAEtaRationalDirection59.eta=
    complexConjugate ell index z at xValue
  simp only [targetDeltaExpression,value_div,value_mul,value_sub,value_power,value_natural]
  rw [four_value (complexEmbedding ell) ell index z z.2 sixNZ]
  rw [xValue]
  norm_num only [Nat.cast_ofNat]
  rw [canonical_source_delta z sixNZ]
  have etaDelta := eta_target_delta z ell index
  calc
    _ = scale z^6*(delta z*complexConjugate ell index z^SEAEtaCongruenceBridge.modulus ell)/(ell : Complex)^12 := by ring
    _ = _ := by rw [etaDelta]; ring

theorem analytic_discriminant (zeta : Complexˣ) (ell terms : Nat) [NeZero ell] [Fact (Nat.Prime ell)]
    (primitive : IsPrimitiveRoot zeta ell) (index : Option (Fin ell)) (z : UpperHalfPlane)
    (accepted : Good (complexEvaluation ell z (SEAEtaAnalyticNorm.conjugate ell z index)) (branchWitness ell terms)) :
    value (complexEvaluation ell z (SEAEtaAnalyticNorm.conjugate ell z index)) (differenceExpression ell terms)=
      value (complexEvaluation ell z (SEAEtaAnalyticNorm.conjugate ell z index))
        (natural (R := SourceRing ell) 1728*targetDeltaExpression ell terms) := by
  rw [complex_evaluation_eq] at accepted ⊢
  obtain ⟨fourNZ,sixNZ,dgNZ⟩ := analytic_guards ell terms index z accepted
  obtain ⟨_,etaGood,fourthGood⟩ := (branch_good_iff ell terms _).mp accepted
  have mapped : MvPolynomial.map (complexEmbedding ell) (relation ell terms)=
      SEAEtaGeneratedRelation59.relation zeta ell terms :=
    SEAEtaBivariateNorm59.complex_localized_relation zeta ell terms primitive
  have relationZero : ∀ w : UpperHalfPlane, SEAEtaPartialCalculus59.value
      (MvPolynomial.map (complexEmbedding ell) (relation ell terms)) (complexConjugate ell index w) (jFunction w)=0 := by
    rw [mapped]
    exact SEAEtaGeneratedRelation59.actual_conjugate_is_generated_root zeta ell terms Fact.out primitive index
  have fourValue := (fourth_value _ _ ell index relationZero z z.2 fourNZ sixNZ dgNZ).trans
    (SEAEtaCanonicalRegularTarget59.actual_fourth _ ell index relationZero z z.2 fourNZ sixNZ dgNZ)
  have sixValue := signed_sixth_value _ _ ell index relationZero z z.2 fourNZ sixNZ dgNZ etaGood fourthGood
  simp only [differenceExpression,value_sub,value_power,value_mul,value_natural]
  rw [fourValue,sixValue,analytic_delta_value ell terms index z sixNZ]
  have identity := actual_target_discriminant ell index z
  have nonzero : (ell : Complex)≠0 := by exact_mod_cast NeZero.ne ell
  field_simp [nonzero]
  linear_combination scale z^6*identity

theorem specialized_discriminant {F : Type*} [Field F]
    (zeta : Complexˣ) (ell terms : Nat) [NeZero ell] [Fact (Nat.Prime ell)]
    (primitive : IsPrimitiveRoot zeta ell) (f : Coefficients ell →+* F) (x y : F)
    (root : (SEAEtaUniversalNewton59.fiber ell terms y).IsRoot x)
    (accepted : Good (evaluation f x y) (branchWitness ell terms))
    (leftGood : Good (evaluation f x y) (differenceExpression ell terms))
    (deltaGood : Good (evaluation f x y) (natural (R := SourceRing ell) 1728*targetDeltaExpression ell terms)) :
    value (evaluation f x y) (differenceExpression ell terms)=
      value (evaluation f x y) (natural (R := SourceRing ell) 1728*targetDeltaExpression ell terms) := by
  exact conditional_specialized_rational_identity_with zeta ell terms Fact.out primitive
    (branchWitness ell terms) (differenceExpression ell terms) (natural 1728*targetDeltaExpression ell terms)
    (Filter.Eventually.of_forall fun z index witnessGood _ _ =>
      analytic_discriminant zeta ell terms primitive index z witnessGood)
    f x y root accepted leftGood deltaGood

end Cryptopals.SEARegularDiscriminant59
