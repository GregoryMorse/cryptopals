import SEAElkiesProposalScale59
import SEAEtaCurveTarget59

set_option autoImplicit false
set_option maxHeartbeats 1600000

/-! The literal generic eta proposal equals the actual indexed complex
quotient, with its coordinate sum and exact period normalization. -/
namespace Cryptopals.SEAEtaLiteralProposal59

open Complex UpperHalfPlane MvPolynomial
open SEAElkiesProposalProgram59 SEAElkiesProposalScale59
open SEAEtaLogDerivative59 SEAEtaPartialCalculus59 SEAEtaModularDerivatives59
open SEAEtaActualFourthTarget59 SEAEtaImplicitSource59 SEAEtaActualSixthTarget59
open SEAEtaReciprocalRoot59 SEAEtaCurveTarget59 SEAComplexWeierstrassCurve SEAComplexJInvariant

theorem weights_proposal_actual (zeta : ℂˣ) (ell terms : ℕ)
    [NeZero ell] [Fact (Nat.Prime ell)] (primitive : IsPrimitiveRoot zeta ell)
    (index : Option (Fin ell)) (z : UpperHalfPlane)
    (fourNZ : e4 z ≠ 0) (sixNZ : e6 z ≠ 0)
    (dgNZ : weightedX (SEAEtaGeneratedRelation59.relation zeta ell terms)
      (complexConjugate ell index) jFunction z ≠ 0)
    (djNZ : weightedY (SEAEtaGeneratedRelation59.relation zeta ell terms)
      (complexConjugate ell index) jFunction z ≠ 0)
    (targetFourNZ : targetE4 ell index z ≠ 0)
    (dualGuard : value (pderiv 1 (SEAEtaGeneratedRelation59.relation zeta ell terms))
      (reciprocal ell index z) (targetJ ell index z) ≠ 0) :
    weightsProposal (fieldArithmetic (RingHom.id ℂ)
        (SEAEtaGeneratedRelation59.relation zeta ell terms)).modularPartial
      ell (SEAEtaParameters.sourceS ell) (e4 z) (e6 z) (delta z)
        (jFunction z) (complexConjugate ell index z) =
      (⟨-3 * targetE4 ell index z, -2 * targetE6 ell index z,
        -(ell : ℂ) * difference ell index z / 2⟩ : Proposal ℂ) := by
  let P := SEAEtaGeneratedRelation59.relation zeta ell terms
  let g := complexConjugate ell index
  let part := (fieldArithmetic (RingHom.id ℂ) P).modularPartial
  let dg := weightedX P g jFunction z
  let dj := weightedY P g jFunction z
  let E0 := sourceE0 P (SEAEtaParameters.sourceS ell) g jFunction
  have root := SEAEtaGeneratedRelation59.actual_conjugate_is_generated_root
    zeta ell terms Fact.out primitive index
  have diffNZ := difference_nonzero_of_source_guards P ell index root z z.2 fourNZ sixNZ djNZ
  have dx : g z * part (g z) (jFunction z) 1 0 = dg := rfl
  have dy : jFunction z * part (g z) (jFunction z) 0 1 = dj := rfl
  have recovered : etaDifference (e4 z) (e6 z) (SEAEtaParameters.sourceS ell) dg dj =
      difference ell index z :=
    source_e2_recovered P ell index root z z.2 fourNZ diffNZ dgNZ djNZ
  have gDerivative : etaDerivative (SEAEtaParameters.sourceS ell : ℂ)
      (difference ell index z) (g z) = qDeriv g z :=
    (conjugate_q_derivative ell index z z.2).symm
  have jDerivative : invariantDerivative (e4 z) (e6 z) (delta z) = qDeriv jFunction z := by
    rw [j_q_derivative z z.2]
    unfold invariantDerivative
    ring
  have ratioEq : SEAElkiesProposalScale59.ratio (e4 z) (e6 z) (difference ell index z) = E0 z :=
    (source_e0_eq_actual_ratio P ell index root z z.2 fourNZ diffNZ djNZ).symm
  have dgDerivative : xDerivative (g z) (qDeriv g z) (qDeriv jFunction z)
      (part (g z) (jFunction z) 1 0) (part (g z) (jFunction z) 2 0)
      (part (g z) (jFunction z) 1 1) = qDeriv (weightedX P g jFunction) z :=
    (weighted_x_q_derivative P (conjugate_regular_and_nonzero ell index z z.2).1
      (j_regular z z.2)).symm
  have djDerivative : yDerivative (jFunction z) (qDeriv g z) (qDeriv jFunction z)
      (part (g z) (jFunction z) 0 1) (part (g z) (jFunction z) 0 2)
      (part (g z) (jFunction z) 1 1) = qDeriv (weightedY P g jFunction) z :=
    (weighted_y_q_derivative P (conjugate_regular_and_nonzero ell index z z.2).1
      (j_regular z z.2)).symm
  have e0Derivative : ratioDerivative (SEAEtaParameters.sourceS ell : ℂ)
      (qDeriv (weightedX P g jFunction) z) (qDeriv (weightedY P g jFunction) z)
      (E0 z) dj = qDeriv E0 z :=
    (source_e0_q_derivative P (SEAEtaParameters.sourceS ell)
      (conjugate_regular_and_nonzero ell index z z.2).1 (j_regular z z.2) djNZ).symm
  have fourthEq : fourth (e4 z) (e6 z) (difference ell index z) (E0 z)
      (qDeriv E0 z) ell = targetE4 ell index z / (ell : ℂ)^4 := by
    simpa only [fourth, pow_two, mul_assoc] using
      source_fourth_target P ell index root z z.2 fourNZ sixNZ diffNZ djNZ
  have targetJEq : (targetE4 ell index z / (ell : ℂ)^4)^3 /
      (delta z * g z ^ (12 / SEAEtaParameters.sourceS ell) / (ell : ℂ)^12) =
      targetJ ell index z := by
    rw [source_discriminant_exponent, eta_target_delta, target_j_ratio]
    have levelNZ : (ell : ℂ) ≠ 0 := by exact_mod_cast NeZero.ne ell
    field_simp [levelNZ, target_delta_nonzero ell index z z.2]
  have fDerivative : (SEAEtaParameters.sourceS ell : ℂ) * difference ell index z *
      ((ell : ℂ) ^ SEAEtaParameters.sourceS ell / g z) / 12 =
      (SEAEtaParameters.sourceS ell : ℂ) / 12 * difference ell index z * reciprocal ell index z := by
    unfold reciprocal
    ring
  have sixthEq : sixth (targetE4 ell index z / (ell : ℂ)^4)
      (dualDerivative ((SEAEtaParameters.sourceS ell : ℂ) / 12 * difference ell index z *
        reciprocal ell index z)
        (part (reciprocal ell index z) (targetJ ell index z) 1 0)
        (part (reciprocal ell index z) (targetJ ell index z) 0 1) ell)
      (targetJ ell index z) = targetE6 ell index z / (ell : ℂ)^6 :=
    generated_source_sixth_target zeta ell terms Fact.out primitive index z z.2 targetFourNZ dualGuard
  change weightsProposal part ell (SEAEtaParameters.sourceS ell)
    (e4 z) (e6 z) (delta z) (jFunction z) (g z) = _
  simp only [weightsProposal, dx, dy, recovered, gDerivative, jDerivative, ratioEq,
    dgDerivative, djDerivative, e0Derivative, fourthEq, targetJEq, fDerivative]
  change (⟨-3 * (ell:ℂ)^4 * (targetE4 ell index z / (ell:ℂ)^4),
    -2 * (ell:ℂ)^6 * sixth (targetE4 ell index z / (ell:ℂ)^4)
      (dualDerivative ((SEAEtaParameters.sourceS ell:ℂ)/12*difference ell index z*
        reciprocal ell index z)
        (part (reciprocal ell index z) (targetJ ell index z) 1 0)
        (part (reciprocal ell index z) (targetJ ell index z) 0 1) ell) (targetJ ell index z),
    -(ell:ℂ)*difference ell index z/2⟩ : Proposal ℂ) = _
  rw [sixthEq]
  have levelNZ : (ell : ℂ) ≠ 0 := by exact_mod_cast NeZero.ne ell
  congr 1 <;> field_simp [levelNZ]

theorem literal_proposal_actual (zeta : ℂˣ) (ell terms : ℕ)
    [NeZero ell] [Fact (Nat.Prime ell)] (primitive : IsPrimitiveRoot zeta ell)
    (index : Option (Fin ell)) (z : UpperHalfPlane)
    (fourNZ : e4 z ≠ 0) (sixNZ : e6 z ≠ 0)
    (dgNZ : weightedX (SEAEtaGeneratedRelation59.relation zeta ell terms)
      (complexConjugate ell index) jFunction z ≠ 0)
    (djNZ : weightedY (SEAEtaGeneratedRelation59.relation zeta ell terms)
      (complexConjugate ell index) jFunction z ≠ 0)
    (targetFourNZ : targetE4 ell index z ≠ 0)
    (dualGuard : value (pderiv 1 (SEAEtaGeneratedRelation59.relation zeta ell terms))
      (reciprocal ell index z) (targetJ ell index z) ≠ 0) :
    genericProposal (fieldArithmetic (RingHom.id ℂ)
        (SEAEtaGeneratedRelation59.relation zeta ell terms))
      ell (SEAEtaParameters.sourceS ell) (sourceCurve z).a₄ (sourceCurve z).a₆
        (complexConjugate ell index z) =
      (⟨(quotientCurve z ell index).a₄, (quotientCurve z ell index).a₆,
        -(ell : ℂ) * periodScale * difference ell index z / 2⟩ : Proposal ℂ) := by
  rw [literal_proposal_weights, source_a4, source_a6]
  have four : -(-3 * periodScale^2 * e4 z)/3 = periodScale^2*e4 z := by ring
  have six : -(-2 * periodScale^3 * e6 z)/2 = periodScale^3*e6 z := by ring
  rw [four, six]
  have deltaEq : ((periodScale^2*e4 z)^3-(periodScale^3*e6 z)^2)/1728 =
      periodScale^6*delta z := by unfold delta; ring
  rw [deltaEq]
  have jEq : (periodScale^2*e4 z)^3/(periodScale^6*delta z) = jFunction z := by
    unfold jFunction
    rw [mul_pow, ← pow_mul, show 2*3=6 from rfl,
      mul_div_mul_left _ _ (pow_ne_zero 6 period_scale_nonzero)]
  rw [jEq, weights_proposal_scale _ _ _ _ _ _ _ _ _ period_scale_nonzero,
    weights_proposal_actual zeta ell terms primitive index z fourNZ sixNZ dgNZ djNZ
      targetFourNZ dualGuard, quotient_a4, quotient_a6]
  dsimp only [scaledProposal]
  congr 1 <;> ring

end Cryptopals.SEAEtaLiteralProposal59
