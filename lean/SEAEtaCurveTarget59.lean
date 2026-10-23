import SEAEtaActualSixthTarget59
import SEAEtaActualDiscriminant59

set_option autoImplicit false
set_option maxHeartbeats 1000000

/-! Exact period-normalized source/target coefficients and the native
discriminant-to-target-j handoff. No same-j curve scale is left unspecified. -/
namespace Cryptopals.SEAEtaCurveTarget59

open Complex ModularForm UpperHalfPlane
open SEAEtaLogDerivative59 SEAEtaModularDerivatives59 SEAEtaActualFourthTarget59
open SEAEtaActualSixthTarget59 SEAComplexJInvariant SEAComplexWeierstrassCurve
open SEAEtaPartialCalculus59 SEAEtaImplicitSource59
open SEAComplexLatticeEisensteinBase SEAComplexPeriodPair SEAComplexAllQuotientPeriods
open SEAComplexQuotientPeriods SEAComplexExceptionalScale SEAComplexExceptionalCurveScale
open SEAEtaActualDiscriminant59

noncomputable def periodScale : ℂ := (Real.pi : ℂ) ^ 2 / 3

theorem period_scale_nonzero : periodScale ≠ 0 := by
  exact div_ne_zero (pow_ne_zero 2 (by exact_mod_cast Real.pi_ne_zero)) (by norm_num)

theorem source_a4 (z : UpperHalfPlane) :
    (sourceCurve z).a₄ = -3 * periodScale ^ 2 * e4 z := by
  change -(basePeriodPair z).g₂ / 4 = _
  rw [base_g₂_normalized]
  simp only [e4, UpperHalfPlane.ofComplex_apply, periodScale]
  ring

theorem source_a6 (z : UpperHalfPlane) :
    (sourceCurve z).a₆ = -2 * periodScale ^ 3 * e6 z := by
  change -(basePeriodPair z).g₃ / 4 = _
  rw [base_g₃_normalized]
  simp only [e6, UpperHalfPlane.ofComplex_apply, periodScale]
  ring

theorem quotient_a4 (z : UpperHalfPlane) (ell : Nat) [NeZero ell] [Fact (Nat.Prime ell)]
    (index : Option (Fin ell)) :
    (quotientCurve z ell index).a₄ = -3 * periodScale ^ 2 * targetE4 ell index z := by
  cases index with
  | some r =>
    rw [SEAComplexJModelIsomorphism.ordinary_quotientCurve_eq_sourceCurve, source_a4]
    rfl
  | none =>
    change -(quotientPeriodPair z ell none).g₂ / 4 = _
    rw [exceptional_g₂_scale, base_g₂_normalized]
    have normalized : e4 ((ell : ℂ) * z) =
        ModularForm.E₄ (scaledExceptionalParameter z ell) := by
      change e4 (scaledExceptionalParameter z ell) = _
      simp only [e4, UpperHalfPlane.ofComplex_apply]
    dsimp only [targetE4]
    rw [normalized]
    unfold periodScale
    ring

theorem quotient_a6 (z : UpperHalfPlane) (ell : Nat) [NeZero ell] [Fact (Nat.Prime ell)]
    (index : Option (Fin ell)) :
    (quotientCurve z ell index).a₆ = -2 * periodScale ^ 3 * targetE6 ell index z := by
  cases index with
  | some r =>
    rw [SEAComplexJModelIsomorphism.ordinary_quotientCurve_eq_sourceCurve, source_a6]
    rfl
  | none =>
    change -(quotientPeriodPair z ell none).g₃ / 4 = _
    rw [exceptional_g₃_scale, base_g₃_normalized]
    have normalized : e6 ((ell : ℂ) * z) =
        ModularForm.E₆ (scaledExceptionalParameter z ell) := by
      change e6 (scaledExceptionalParameter z ell) = _
      simp only [e6, UpperHalfPlane.ofComplex_apply]
    dsimp only [targetE6]
    rw [normalized]
    unfold periodScale
    ring

theorem source_discriminant (z : UpperHalfPlane) :
    (sourceCurve z).Δ = (1728 : ℂ) ^ 2 * periodScale ^ 6 * delta z := by
  rw [SEAComplexJInvariant.sourceCurve_discriminant, base_g₂_normalized, base_g₃_normalized]
  simp only [delta, e4, e6, UpperHalfPlane.ofComplex_apply, periodScale]
  ring

theorem quotient_discriminant (z : UpperHalfPlane) (ell : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (index : Option (Fin ell)) :
    (quotientCurve z ell index).Δ =
      (1728 : ℂ) ^ 2 * periodScale ^ 6 * targetDelta ell index z := by
  cases index with
  | some r =>
    rw [SEAComplexJModelIsomorphism.ordinary_quotientCurve_eq_sourceCurve, source_discriminant]
    rfl
  | none =>
    rw [exceptional_quotient_discriminant, source_discriminant]
    change (ell : ℂ) ^ 12 * ((1728 : ℂ) ^ 2 * periodScale ^ 6 *
      delta ((ell : ℂ) * z)) =
        (1728 : ℂ) ^ 2 * periodScale ^ 6 * ((ell : ℂ) ^ 12 * delta ((ell : ℂ) * z))
    ring

theorem eta_target_delta (z : UpperHalfPlane) (ell : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (index : Option (Fin ell)) :
    delta z * complexConjugate ell index z ^ SEAEtaCongruenceBridge.modulus ell =
      targetDelta ell index z := by
  have scalingNonzero : (1728 : ℂ) ^ 2 * periodScale ^ 6 ≠ 0 :=
    mul_ne_zero (by norm_num) (pow_ne_zero _ period_scale_nonzero)
  have relation := eta_conjugate_power_eq_actual_discriminant_ratio z ell index
  rw [← complex_conjugate_agrees, source_discriminant, quotient_discriminant,
    mul_div_mul_left _ _ scalingNonzero] at relation
  have cross := (eq_div_iff (delta_nonzero z z.2)).mp relation
  simpa only [mul_comm] using cross

theorem source_discriminant_exponent (ell : Nat) :
    12 / SEAEtaParameters.sourceS ell = SEAEtaCongruenceBridge.modulus ell := by
  calc
    12 / SEAEtaParameters.sourceS ell =
        (SEAEtaParameters.sourceS ell * SEAEtaCongruenceBridge.modulus ell) /
          SEAEtaParameters.sourceS ell := by rw [SEAEtaCongruenceBridge.source_s_mul_modulus]
    _ = _ := Nat.mul_div_cancel_left _ (SEAEtaParameters.source_s_positive ell)

/-- The host computes target j from its recovered fourth-weight value
and delta_l. This is the actual quotient's j with the precise level and
period scale, rather than an additional relation/root hypothesis. -/
theorem native_target_j (z : UpperHalfPlane) (ell : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (index : Option (Fin ell)) :
    (periodScale ^ 2 * targetE4 ell index z / (ell : ℂ) ^ 4) ^ 3 /
      (periodScale ^ 6 * delta z *
        complexConjugate ell index z ^ SEAEtaCongruenceBridge.modulus ell /
          (ell : ℂ) ^ 12) = targetJ ell index z := by
  rw [mul_assoc (periodScale ^ 6), eta_target_delta, target_j_ratio]
  have levelNonzero : (ell : ℂ) ≠ 0 := by exact_mod_cast NeZero.ne ell
  field_simp [levelNonzero, period_scale_nonzero, target_delta_nonzero ell index z z.2]

theorem native_target_j_source_exponent (z : UpperHalfPlane) (ell : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (index : Option (Fin ell)) :
    (periodScale ^ 2 * targetE4 ell index z / (ell : ℂ) ^ 4) ^ 3 /
      (periodScale ^ 6 * delta z *
        complexConjugate ell index z ^ (12 / SEAEtaParameters.sourceS ell) /
          (ell : ℂ) ^ 12) = targetJ ell index z := by
  rw [source_discriminant_exponent]
  exact native_target_j z ell index

noncomputable def fourthExpression (source4 source6 diff e0 e0Dot level : ℂ) : ℂ :=
  (source4 - diff * (12 * e0Dot / e0 + 6 * source4 ^ 2 / source6 -
    4 * source6 / source4) + diff ^ 2) / level ^ 2

theorem fourth_scale_covariance (source4 source6 diff e0 e0Dot level : ℂ)
    (fourNonzero : source4 ≠ 0) (sixNonzero : source6 ≠ 0)
    (ratioNonzero : e0 ≠ 0) (levelNonzero : level ≠ 0) :
    fourthExpression (periodScale ^ 2 * source4) (periodScale ^ 3 * source6)
      (periodScale * diff) e0 (periodScale * e0Dot) level =
        periodScale ^ 2 * fourthExpression source4 source6 diff e0 e0Dot level := by
  unfold fourthExpression
  field_simp [period_scale_nonzero, fourNonzero, sixNonzero, ratioNonzero, levelNonzero]

/-- The guarded source fourth-weight formula, with the exact scaled
source coefficients and scaled derivative, returns the actual quotient a4. -/
theorem generated_source_actual_a4 (zeta : ℂˣ) (ell verificationTerms : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (primitive : IsPrimitiveRoot zeta ell)
    (index : Option (Fin ell)) (z : UpperHalfPlane)
    (fourNonzero : e4 z ≠ 0) (sixNonzero : e6 z ≠ 0)
    (djNonzero : weightedY (SEAEtaGeneratedRelation59.relation zeta ell verificationTerms)
      (complexConjugate ell index) jFunction z ≠ 0) :
    let P := SEAEtaGeneratedRelation59.relation zeta ell verificationTerms
    let E0 := sourceE0 P (SEAEtaParameters.sourceS ell) (complexConjugate ell index) jFunction;
    -3 * (ell : ℂ) ^ 4 *
      fourthExpression (periodScale ^ 2 * e4 z) (periodScale ^ 3 * e6 z)
        (periodScale * difference ell index z) (E0 z) (periodScale * qDeriv E0 z) ell =
          (quotientCurve z ell index).a₄ := by
  let P := SEAEtaGeneratedRelation59.relation zeta ell verificationTerms
  let E0 := sourceE0 P (SEAEtaParameters.sourceS ell) (complexConjugate ell index) jFunction
  have relationZero := SEAEtaGeneratedRelation59.actual_conjugate_is_generated_root
    zeta ell verificationTerms (Fact.out : Nat.Prime ell) primitive index
  have diffNonzero := difference_nonzero_of_source_guards P ell index relationZero z z.2
    fourNonzero sixNonzero djNonzero
  have e0Nonzero : E0 z ≠ 0 := by
    change sourceE0 P (SEAEtaParameters.sourceS ell) (complexConjugate ell index) jFunction z ≠ 0
    rw [source_e0_eq_actual_ratio P ell index relationZero z z.2 fourNonzero diffNonzero djNonzero]
    exact div_ne_zero sixNonzero (mul_ne_zero fourNonzero diffNonzero)
  have actual := generated_source_fourth_target zeta ell verificationTerms
    (Fact.out : Nat.Prime ell) primitive index z z.2 fourNonzero sixNonzero djNonzero
  change fourthExpression (e4 z) (e6 z) (difference ell index z) (E0 z)
    (qDeriv E0 z) ell = targetE4 ell index z / (ell : ℂ) ^ 4 at actual
  change -3 * (ell : ℂ) ^ 4 *
    fourthExpression (periodScale ^ 2 * e4 z) (periodScale ^ 3 * e6 z)
      (periodScale * difference ell index z) (E0 z) (periodScale * qDeriv E0 z) ell = _
  have levelNonzero : (ell : ℂ) ≠ 0 := by exact_mod_cast NeZero.ne ell
  rw [fourth_scale_covariance _ _ _ _ _ _ fourNonzero sixNonzero e0Nonzero levelNonzero,
    actual, quotient_a4]
  field_simp [levelNonzero]

noncomputable def sixthExpression (target4 fDot fx fy targetj level : ℂ) : ℂ :=
  -target4 * (-fDot * fx / (level * fy)) / targetj

theorem sixth_scale_covariance (target4 fDot fx fy targetj level : ℂ) :
    sixthExpression (periodScale ^ 2 * target4) (periodScale * fDot) fx fy targetj level =
      periodScale ^ 3 * sixthExpression target4 fDot fx fy targetj level := by
  unfold sixthExpression
  ring

theorem generated_source_actual_a6 (zeta : ℂˣ) (ell verificationTerms : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (primitive : IsPrimitiveRoot zeta ell)
    (index : Option (Fin ell)) (z : UpperHalfPlane)
    (fourNonzero : targetE4 ell index z ≠ 0)
    (guard : value (MvPolynomial.pderiv 1 (SEAEtaGeneratedRelation59.relation zeta ell verificationTerms))
      (SEAEtaReciprocalRoot59.reciprocal ell index z) (targetJ ell index z) ≠ 0) :
    let P := SEAEtaGeneratedRelation59.relation zeta ell verificationTerms
    let f := SEAEtaReciprocalRoot59.reciprocal ell index z
    let fDot := (SEAEtaParameters.sourceS ell : ℂ) / 12 * difference ell index z * f;
    -2 * (ell : ℂ) ^ 6 * sixthExpression
      (periodScale ^ 2 * (targetE4 ell index z / (ell : ℂ) ^ 4))
      (periodScale * fDot) (value (MvPolynomial.pderiv 0 P) f (targetJ ell index z))
      (value (MvPolynomial.pderiv 1 P) f (targetJ ell index z)) (targetJ ell index z) ell =
        (quotientCurve z ell index).a₆ := by
  dsimp only
  rw [sixth_scale_covariance]
  have actual := generated_source_sixth_target zeta ell verificationTerms
    (Fact.out : Nat.Prime ell) primitive index z z.2 fourNonzero guard
  change sixthExpression _ _ _ _ _ _ = targetE6 ell index z / (ell : ℂ) ^ 6 at actual
  rw [actual, quotient_a6]
  have levelNonzero : (ell : ℂ) ≠ 0 := by exact_mod_cast NeZero.ne ell
  field_simp [levelNonzero]

end Cryptopals.SEAEtaCurveTarget59
