import SEAElkiesProposalGuards59
import SEAEtaLiteralProposal59

set_option autoImplicit false
set_option maxHeartbeats 1800000

/-! Identify accepted native intermediate values with the actual analytic
eta quantities. The fourth-weight and target-j identities precede the
dual inverse guard, so no target correctness is assumed to prove itself. -/
namespace Cryptopals.SEAEtaStageIdentification59

open Complex UpperHalfPlane MvPolynomial
open SEAElkiesProposalProgram59 SEAElkiesProposalScale59 SEAElkiesProposalGuards59
open SEAEtaLogDerivative59 SEAEtaPartialCalculus59 SEAEtaModularDerivatives59
open SEAEtaActualFourthTarget59 SEAEtaImplicitSource59 SEAEtaActualSixthTarget59
open SEAEtaReciprocalRoot59 SEAEtaCurveTarget59 SEAComplexWeierstrassCurve SEAComplexJInvariant

noncomputable def sourceStages (P : MvPolynomial (Fin 2) ℂ) (ell s : ℕ)
    (index : Option (Fin ell)) (z : UpperHalfPlane) : Stages ℂ :=
  stages (fieldArithmetic (RingHom.id ℂ) P) ell s (sourceCurve z).a₄ (sourceCurve z).a₆
    (complexConjugate ell index z)

theorem source_stage_prefix (P : MvPolynomial (Fin 2) ℂ) (ell s : ℕ)
    (index : Option (Fin ell)) (z : UpperHalfPlane) :
    let E := sourceStages P ell s index z
    E.e4 = periodScale^2*e4 z ∧ E.e6 = periodScale^3*e6 z ∧
    E.delta = periodScale^6*delta z ∧ E.j = jFunction z ∧
    E.dg = weightedX P (complexConjugate ell index) jFunction z ∧
    E.dj = weightedY P (complexConjugate ell index) jFunction z := by
  have four : -(sourceCurve z).a₄/3 = periodScale^2*e4 z := by rw [source_a4]; ring
  have six : -(sourceCurve z).a₆/2 = periodScale^3*e6 z := by rw [source_a6]; ring
  have discriminant : (((-(sourceCurve z).a₄/3)^3-(-(sourceCurve z).a₆/2)^2)/1728) =
      periodScale^6*delta z := by rw [four, six]; unfold delta; ring
  have invariant : (-(sourceCurve z).a₄/3)^3 /
      (((-(sourceCurve z).a₄/3)^3-(-(sourceCurve z).a₆/2)^2)/1728) = jFunction z := by
    rw [discriminant, four]
    unfold jFunction
    rw [mul_pow, ← pow_mul, show 2*3=6 from rfl,
      mul_div_mul_left _ _ (pow_ne_zero 6 period_scale_nonzero)]
  dsimp only [sourceStages, stages, fieldArithmetic]
  norm_num only [Nat.cast_ofNat]
  refine ⟨four, six, discriminant, invariant, ?_, ?_⟩
  · erw [invariant]
    rfl
  · erw [invariant]
    rfl

theorem actual_stage_values (zeta : ℂˣ) (ell terms : ℕ)
    [NeZero ell] [Fact (Nat.Prime ell)] (primitive : IsPrimitiveRoot zeta ell)
    (index : Option (Fin ell)) (z : UpperHalfPlane)
    (fourNZ : e4 z ≠ 0) (sixNZ : e6 z ≠ 0)
    (dgNZ : weightedX (SEAEtaGeneratedRelation59.relation zeta ell terms)
      (complexConjugate ell index) jFunction z ≠ 0)
    (djNZ : weightedY (SEAEtaGeneratedRelation59.relation zeta ell terms)
      (complexConjugate ell index) jFunction z ≠ 0) :
    let P := SEAEtaGeneratedRelation59.relation zeta ell terms
    let E := sourceStages P ell (SEAEtaParameters.sourceS ell) index z
    E.e2 = periodScale*difference ell index z ∧
    E.e4L = periodScale^2*(targetE4 ell index z/(ell:ℂ)^4) ∧
    E.jL = targetJ ell index z ∧ E.f = reciprocal ell index z ∧
    E.dualY = value (pderiv 1 P) (reciprocal ell index z) (targetJ ell index z) := by
  let P := SEAEtaGeneratedRelation59.relation zeta ell terms
  let E := sourceStages P ell (SEAEtaParameters.sourceS ell) index z
  let g := complexConjugate ell index
  let part := (fieldArithmetic (RingHom.id ℂ) P).modularPartial
  let E0 := sourceE0 P (SEAEtaParameters.sourceS ell) g jFunction
  obtain ⟨four, six, discriminant, invariant, dx, dy⟩ :=
    source_stage_prefix P ell (SEAEtaParameters.sourceS ell) index z
  have root := SEAEtaGeneratedRelation59.actual_conjugate_is_generated_root
    zeta ell terms Fact.out primitive index
  have diffNZ := difference_nonzero_of_source_guards P ell index root z z.2 fourNZ sixNZ djNZ
  have differenceEq : E.e2 = periodScale*difference ell index z := by
    change etaDifference E.e4 E.e6 (SEAEtaParameters.sourceS ell) E.dg E.dj = _
    rw [four, six, dx, dy, eta_difference_scale _ _ _ _ _ _ period_scale_nonzero]
    exact congrArg (periodScale*·)
      (source_e2_recovered P ell index root z z.2 fourNZ diffNZ dgNZ djNZ)
  have ratioEq : E.e0 = E0 z := by
    change SEAElkiesProposalScale59.ratio E.e4 E.e6 E.e2 = _
    rw [four, six, differenceEq, ratio_scale _ _ _ _ period_scale_nonzero]
    exact (source_e0_eq_actual_ratio P ell index root z z.2 fourNZ diffNZ djNZ).symm
  have gDerivative : etaDerivative (SEAEtaParameters.sourceS ell : ℂ) E.e2 (g z) =
      periodScale*qDeriv g z := by
    rw [differenceEq, eta_derivative_scale]
    exact congrArg (periodScale*·) (conjugate_q_derivative ell index z z.2).symm
  have jDerivative : invariantDerivative E.e4 E.e6 E.delta = periodScale*qDeriv jFunction z := by
    rw [four, six, discriminant, invariant_derivative_scale _ _ _ _ period_scale_nonzero,
      j_q_derivative z z.2]
    unfold invariantDerivative
    ring
  have dgDerivative : E.dgDot = periodScale*qDeriv (weightedX P g jFunction) z := by
    change xDerivative (g z) (etaDerivative (SEAEtaParameters.sourceS ell : ℂ) E.e2 (g z))
      (invariantDerivative E.e4 E.e6 E.delta)
      (part (g z) E.j 1 0) (part (g z) E.j 2 0) (part (g z) E.j 1 1) = _
    rw [gDerivative, jDerivative, invariant, x_derivative_scale]
    exact congrArg (periodScale*·)
      (weighted_x_q_derivative P (conjugate_regular_and_nonzero ell index z z.2).1
        (j_regular z z.2)).symm
  have djDerivative : E.djDot = periodScale*qDeriv (weightedY P g jFunction) z := by
    change yDerivative E.j (etaDerivative (SEAEtaParameters.sourceS ell : ℂ) E.e2 (g z))
      (invariantDerivative E.e4 E.e6 E.delta)
      (part (g z) E.j 0 1) (part (g z) E.j 0 2) (part (g z) E.j 1 1) = _
    rw [gDerivative, jDerivative, invariant, y_derivative_scale]
    exact congrArg (periodScale*·)
      (weighted_y_q_derivative P (conjugate_regular_and_nonzero ell index z z.2).1
        (j_regular z z.2)).symm
  have e0Derivative : E.e0Dot = periodScale*qDeriv E0 z := by
    change ratioDerivative (SEAEtaParameters.sourceS ell : ℂ) E.dgDot E.djDot E.e0 E.dj = _
    rw [dgDerivative, djDerivative, ratioEq, dy, ratio_derivative_scale]
    exact congrArg (periodScale*·)
      (source_e0_q_derivative P (SEAEtaParameters.sourceS ell)
        (conjugate_regular_and_nonzero ell index z z.2).1 (j_regular z z.2) djNZ).symm
  have fourthEq : E.e4L = periodScale^2*(targetE4 ell index z/(ell:ℂ)^4) := by
    change fourth E.e4 E.e6 E.e2 E.e0 E.e0Dot ell = _
    rw [four, six, differenceEq, ratioEq, e0Derivative,
      fourth_scale _ _ _ _ _ _ _ period_scale_nonzero]
    apply congrArg (periodScale^2*·)
    simpa only [fourth, pow_two, mul_assoc] using
      source_fourth_target P ell index root z z.2 fourNZ sixNZ diffNZ djNZ
  have targetJEq : E.jL = targetJ ell index z := by
    change E.e4L^3 / E.deltaL = _
    have targetDelta : E.deltaL = periodScale^6*delta z*g z^(12/SEAEtaParameters.sourceS ell)/
        (ell:ℂ)^12 := by
      change E.delta*g z^(12/SEAEtaParameters.sourceS ell)/(ell:ℂ)^12 = _
      rw [discriminant]
    rw [fourthEq, targetDelta]
    have rearrange : periodScale^2*(targetE4 ell index z/(ell:ℂ)^4) =
        periodScale^2*targetE4 ell index z/(ell:ℂ)^4 := by ring
    rw [rearrange]
    exact native_target_j_source_exponent z ell index
  have reciprocalEq : E.f = reciprocal ell index z := rfl
  have dualEq : E.dualY = value (pderiv 1 P) (reciprocal ell index z) (targetJ ell index z) := by
    change part E.f E.jL 0 1 = _
    rw [reciprocalEq, targetJEq]
    rfl
  exact ⟨differenceEq, fourthEq, targetJEq, reciprocalEq, dualEq⟩

theorem guarded_source_proposal_actual (zeta : ℂˣ) (ell terms : ℕ)
    [NeZero ell] [Fact (Nat.Prime ell)] (primitive : IsPrimitiveRoot zeta ell)
    (index : Option (Fin ell)) (z : UpperHalfPlane)
    (accepted : Guards (sourceStages (SEAEtaGeneratedRelation59.relation zeta ell terms)
      ell (SEAEtaParameters.sourceS ell) index z) (complexConjugate ell index z)) :
    genericProposal (fieldArithmetic (RingHom.id ℂ)
        (SEAEtaGeneratedRelation59.relation zeta ell terms))
      ell (SEAEtaParameters.sourceS ell) (sourceCurve z).a₄ (sourceCurve z).a₆
        (complexConjugate ell index z) =
      (⟨(quotientCurve z ell index).a₄, (quotientCurve z ell index).a₆,
        -(ell:ℂ)*periodScale*difference ell index z/2⟩ : Proposal ℂ) := by
  obtain ⟨four, six, _, _, dx, dy⟩ := source_stage_prefix
    (SEAEtaGeneratedRelation59.relation zeta ell terms) ell (SEAEtaParameters.sourceS ell) index z
  have fourNZ := accepted.four
  have sixNZ := accepted.six
  rw [four] at fourNZ
  rw [six] at sixNZ
  have sourceFourNZ := (mul_ne_zero_iff.mp fourNZ).2
  have sourceSixNZ := (mul_ne_zero_iff.mp sixNZ).2
  have dgNZ := accepted.dg
  have djNZ := accepted.dj
  rw [dx] at dgNZ
  rw [dy] at djNZ
  obtain ⟨_, targetFour, _, _, dual⟩ := actual_stage_values zeta ell terms primitive index z
    sourceFourNZ sourceSixNZ dgNZ djNZ
  have targetFourNZ : targetE4 ell index z ≠ 0 := by
    intro zero
    have nonzero := accepted.targetFour
    rw [targetFour, zero, zero_div, mul_zero] at nonzero
    exact nonzero rfl
  have dualGuard := accepted.dual
  rw [dual] at dualGuard
  exact SEAEtaLiteralProposal59.literal_proposal_actual zeta ell terms primitive index z
    sourceFourNZ sourceSixNZ dgNZ djNZ targetFourNZ dualGuard

end Cryptopals.SEAEtaStageIdentification59
