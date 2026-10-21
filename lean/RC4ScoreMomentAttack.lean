import RC4ScoreMomentJoint
import RC4ReferenceNearMarginJoint
import RC4ReferenceHostMarginBridge
import RC4ReferenceHostDecision
import RC4ReferenceJointBudget

/-! Direct-moment recovery includes wrong winners and missing margins.
Only the score-moment bounds are needed, not per-bin table accuracy.
Qualification rejection remains outside the selective combined bound.
-/
namespace Cryptopals.RC4ScoreMomentAttack

open RC4AffinityJoint RC4ScoreMoment
open Classical
open MeasureTheory ProbabilityTheory

noncomputable section

abbrev Byte := Fin 256

def samples : Nat := 1016985400
def epsilon : ℝ := (1/2 : ℝ)^83 + (1/2 : ℝ)^96
def threshold : ℝ := 2*samples*epsilon

theorem direct_moment_attack_budget_129 :
    7650*Real.exp threshold*(1-(1/2 : ℝ)^22)^samples ≤ (1/2 : ℝ)^129 := by
  apply RC4FixedReferenceTail.aggregate_near_budget_of_exponent
    129 ((1/2)^22) threshold samples
  · norm_num
  · norm_num [threshold, epsilon, samples]

theorem near_event_mass_129 {Ω : Type*} [Fintype Ω]
    (mass : Ω → ℝ) (nonnegative : ∀ outcome, 0 ≤ mass outcome)
    (sample : Ω → Fin 30 → Fin samples → Byte) (p q : Fin 30 → Byte → ℝ)
    (pNonnegative : ∀ position value, 0 ≤ p position value)
    (moments : ∀ position rival,
      RC4FixedReference.scoreMoment (p position) (q position) (Fin.succ rival) ≤ 1-(1/2 : ℝ)^22)
    (marginal : ∀ position values,
      eventMass mass (fun outcome => sample outcome position = values) =
        RC4Affinity.sampleWeight (p position) values) :
    eventMass mass (fun outcome => ∃ position : Fin 30, ∃ rival : Fin 255,
      Real.exp (-threshold) ≤ RC4FixedReferenceTail.referenceRatio (q position)
        (Fin.succ rival) (sample outcome position)) ≤ (1/2 : ℝ)^129 := by
  apply (RC4ReferenceEventPushforward.whole_near_reference_event_mass_le_aggregate
    mass nonnegative sample p q Fin.succ threshold marginal).trans
  apply (RC4FixedReferenceTail.aggregate_near_reference_bad_mass_bound p q Fin.succ
    samples threshold (Real.exp threshold*(1-(1/2 : ℝ)^22)^samples) ?_).trans
  · simpa only [mul_assoc] using direct_moment_attack_budget_129
  · intro position rival
    have base := RC4FixedReferenceTail.reference_near_bad_mass_le_moment_pow
      (p position) (q position) (Fin.succ rival) samples threshold (pNonnegative position)
    have positive : 0 ≤ RC4FixedReference.scoreMoment (p position) (q position) (Fin.succ rival) :=
      Finset.sum_nonneg (fun value _ => mul_nonneg (pNonnegative position value) (Real.sqrt_nonneg _))
    exact base.trans (mul_le_mul_of_nonneg_left
      (pow_le_pow_left₀ positive (moments position rival) samples) (Real.exp_pos _).le)

theorem direct_integer_wrong_or_no_certificate_129 {Ω : Type*} [Fintype Ω]
    (mass : Ω → ℝ) (nonnegative : ∀ outcome, 0 ≤ mass outcome)
    (sample : Ω → Fin 30 → Fin samples → Byte) (p q : Fin 30 → Byte → ℝ)
    (reference : Fin 30 → Byte → Nat) (plaintext : Fin 30 → Byte)
    (selected : Ω → Fin 30 → Byte)
    (pNonnegative : ∀ position value, 0 ≤ p position value)
    (qPositive : ∀ position value, 0 < q position value)
    (weightError : ∀ position value,
      |Real.log (q position value) - RC4ReferenceHostMarginBridge.normalizedApproximate
        (reference position) value| ≤ epsilon)
    (maximal : ∀ outcome position candidate,
      RC4ReferenceIntegerModel.hostScore
        (RC4Likelihood.shifted (RC4SampleHist.histogram (sample outcome position)) (plaintext position))
        (reference position) candidate ≤
      RC4ReferenceIntegerModel.hostScore
        (RC4Likelihood.shifted (RC4SampleHist.histogram (sample outcome position)) (plaintext position))
        (reference position) (selected outcome position))
    (moments : ∀ position rival,
      RC4FixedReference.scoreMoment (p position) (q position) (Fin.succ rival) ≤ 1-(1/2 : ℝ)^22)
    (marginal : ∀ position values,
      eventMass mass (fun outcome => sample outcome position = values) =
        RC4Affinity.sampleWeight (p position) values) :
    eventMass mass (fun outcome => ∃ position : Fin 30,
      selected outcome position ≠ plaintext position ∨
        ¬ RC4ReferenceHostDecision.certificate
          (RC4Likelihood.shifted (RC4SampleHist.histogram (sample outcome position)) (plaintext position))
          (reference position) samples (selected outcome position)) ≤ (1/2 : ℝ)^129 := by
  apply (event_mass_mono mass nonnegative _ _ ?_).trans
    (near_event_mass_129 mass nonnegative sample p q pNonnegative moments marginal)
  rintro outcome ⟨position, failure⟩
  obtain ⟨delta, nonzero, small⟩ := RC4ReferenceHostDecision.wrong_or_no_certificate_covered
    (RC4SampleHist.histogram (sample outcome position)) (reference position)
    (plaintext position) (selected outcome position) samples (maximal outcome position) failure
  have approximate := RC4ReferenceHostMarginBridge.small_host_margin_implies_normalized_margin
    (RC4SampleHist.histogram (sample outcome position)) (reference position) samples delta
    (RC4SampleHist.histogram_sum (sample outcome position)) small
  have near := RC4ReferenceNearMarginBridge.small_true_margin_implies_near_ratio
    (q position) (RC4ReferenceHostMarginBridge.normalizedApproximate (reference position))
    epsilon (sample outcome position) delta (qPositive position) (weightError position) approximate
  obtain ⟨rival, equal⟩ := Fin.exists_succ_eq_of_ne_zero nonzero
  exact ⟨position, rival, by simpa only [threshold, equal] using near⟩

theorem actual_uniform_key_attack_129
    {Ω : Type*} [Fintype Ω] [MeasurableSpace Ω]
    [MeasurableSingletonClass Ω]
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (runs : Ω → Fin 16 → Fin samples → RC4Core.Key)
    (cookie : Fin 30 → Byte)
    (independent : ∀ run, ProbabilityTheory.iIndepFun (fun i outcome => runs outcome run i) μ)
    (measurable : ∀ run i, Measurable (fun outcome => runs outcome run i))
    (uniform : ∀ run i key, μ.real {outcome | runs outcome run i = key} =
      1 / (Fintype.card RC4Core.Key : ℝ))
    (moments : ∀ position : Fin 2, ∀ rival : Fin 255,
      RC4FixedReference.scoreMoment (RC4ReferenceCalibration.uniformKeyPopulation position)
        (if position = 0 then RC4ReferenceRobustMoment.q16 else RC4ReferenceRobustMoment.q32)
        (Fin.succ rival) ≤ 1-(1/2 : ℝ)^22) :
    μ.real {outcome | ∃ position : Fin 30,
      RC4ReferenceHostRecovery.selected (runs outcome) cookie position ≠ cookie position ∨
        ¬ RC4ReferenceHostDecision.certificate
          (RC4Likelihood.shifted
            (RC4SampleHist.histogram (RC4ReferenceAlignment.sampleBytes (runs outcome) position))
            (cookie position))
          (RC4ReferenceNearHostJoint.selectedCount RC4ReferenceHostRecovery.useZ16 position)
          samples (RC4ReferenceHostRecovery.selected (runs outcome) cookie position)} ≤
      (1/2 : ℝ)^129 := by
  rw [← RC4ReferenceSampler.event_mass_eq_measure_real μ]
  apply direct_integer_wrong_or_no_certificate_129 _ (fun _ => MeasureTheory.measureReal_nonneg)
    (fun outcome => RC4ReferenceAlignment.sampleBytes (runs outcome))
    (RC4ReferenceRobustMomentComplete.selectedLaw RC4ReferenceHostRecovery.useZ16)
    (RC4ReferenceRobustMomentComplete.selectedReference RC4ReferenceHostRecovery.useZ16)
    (RC4ReferenceNearHostJoint.selectedCount RC4ReferenceHostRecovery.useZ16) cookie
    (fun outcome => RC4ReferenceHostRecovery.selected (runs outcome) cookie)
  · intro position value
    cases h : RC4ReferenceHostRecovery.useZ16 position <;>
      simp only [RC4ReferenceRobustMomentComplete.selectedLaw, h, Bool.false_eq_true, ↓reduceIte]
    · exact RC4UniformBias.byte_probability_nonnegative _ _
    · exact RC4UniformBias.byte_probability_nonnegative _ _
  · intro position value
    cases h : RC4ReferenceHostRecovery.useZ16 position <;>
      simp only [RC4ReferenceRobustMomentComplete.selectedReference, h, Bool.false_eq_true, ↓reduceIte]
    · exact lt_of_lt_of_le (by norm_num : (0 : ℝ) < 137301272674 / 35184372088832)
        (RC4ReferenceRobustMoment.q32_min value)
    · exact lt_of_lt_of_le (by norm_num : (0 : ℝ) < 137266888856 / 35184372088832)
        (RC4ReferenceRobustMoment.q16_min value)
  · intro position value
    cases h : RC4ReferenceHostRecovery.useZ16 position <;>
      simp only [RC4ReferenceRobustMomentComplete.selectedReference,
        RC4ReferenceNearHostJoint.selectedCount, h, Bool.false_eq_true, ↓reduceIte]
    · exact RC4ReferenceNormalizedWeight.z32_normalized_weight_error value
    · exact RC4ReferenceNormalizedWeight.z16_normalized_weight_error value
  · intro outcome position candidate
    exact RC4ReferenceHostRecovery.selected_maximal (runs outcome) cookie position candidate
  · intro position rival
    cases h : RC4ReferenceHostRecovery.useZ16 position <;>
      simp only [RC4ReferenceRobustMomentComplete.selectedLaw,
        RC4ReferenceRobustMomentComplete.selectedReference, h, Bool.false_eq_true, ↓reduceIte]
    · simpa only [show (1 : Fin 2) ≠ 0 by decide, ↓reduceIte] using moments 1 rival
    · simpa only [↓reduceIte] using moments 0 rival
  · intro position values
    rw [RC4ReferenceSampler.event_mass_eq_measure_real μ]
    exact RC4ReferenceSampler.uniform_run_product_marginal μ runs independent measurable uniform position values

def referenceLaw (position : Fin 2) : Byte → ℝ :=
  if position = 0 then RC4ReferenceRobustMoment.q16 else RC4ReferenceRobustMoment.q32

/-- This is an accepted-event bound, not a conditional probability after
observing acceptance, and does not count calibration rejection. -/
theorem accepted_actual_joint_wrong_or_no_certificate_128
    {Reference Attack : Type*} [Fintype Reference] [Fintype Attack]
    [MeasurableSpace Reference] [MeasurableSpace Attack]
    [MeasurableSingletonClass Reference] [MeasurableSingletonClass Attack]
    (μR : Measure Reference) [IsProbabilityMeasure μR]
    (μA : Measure Attack) [IsProbabilityMeasure μA]
    (keys : Fin n → Reference → RC4Core.Key) (budget : 100*2^27 ≤ n)
    (calibrationIndependent : iIndepFun keys μR)
    (calibrationMeasurable : ∀ i, Measurable (keys i))
    (calibrationUniform : ∀ i key, μR.real {outcome | keys i outcome = key} =
      1 / (Fintype.card RC4Core.Key : ℝ))
    (f : Fin 2 → Fin 255 → Byte → ℝ)
    (bounded : ∀ position rival value, |f position rival value| ≤ 1/16)
    (dominates : ∀ position rival value,
      Real.sqrt (referenceLaw position (value ^^^ Fin.succ rival) / referenceLaw position value) ≤
        1 + f position rival value)
    (runs : Attack → Fin 16 → Fin samples → RC4Core.Key)
    (cookie : Fin 30 → Byte)
    (attackIndependent : ∀ run, iIndepFun (fun i outcome => runs outcome run i) μA)
    (attackMeasurable : ∀ run i, Measurable (fun outcome => runs outcome run i))
    (attackUniform : ∀ run i key, μA.real {outcome | runs outcome run i = key} =
      1 / (Fintype.card RC4Core.Key : ℝ)) :
    let draw := fun outcome position i => RC4Core.keyByte (keys i outcome)
      (RC4ReferenceCalibration.outputPosition position)
    eventMass (fun pair : Reference × Attack => μR.real {pair.1} * μA.real {pair.2})
      (fun pair => RC4ScoreMomentJoint.allGuards f n (draw pair.1) ∧
        ∃ position : Fin 30,
          RC4ReferenceHostRecovery.selected (runs pair.2) cookie position ≠ cookie position ∨
            ¬ RC4ReferenceHostDecision.certificate
              (RC4Likelihood.shifted
                (RC4SampleHist.histogram (RC4ReferenceAlignment.sampleBytes (runs pair.2) position))
                (cookie position))
              (RC4ReferenceNearHostJoint.selectedCount RC4ReferenceHostRecovery.useZ16 position)
              samples (RC4ReferenceHostRecovery.selected (runs pair.2) cookie position)) ≤
      (1/2 : ℝ)^128 := by
  dsimp only
  let accept : Reference → Prop := fun outcome => RC4ScoreMomentJoint.allGuards f n
    (fun position i => RC4Core.keyByte (keys i outcome) (RC4ReferenceCalibration.outputPosition position))
  let good : Reference → Prop := fun _ => ∀ position : Fin 2, ∀ rival : Fin 255,
    RC4FixedReference.scoreMoment (RC4ReferenceCalibration.uniformKeyPopulation position)
      (referenceLaw position) (Fin.succ rival) ≤ 1-(1/2 : ℝ)^22
  let failure : Reference → Attack → Prop := fun _ outcome => ∃ position : Fin 30,
    RC4ReferenceHostRecovery.selected (runs outcome) cookie position ≠ cookie position ∨
      ¬ RC4ReferenceHostDecision.certificate
        (RC4Likelihood.shifted
          (RC4SampleHist.histogram (RC4ReferenceAlignment.sampleBytes (runs outcome) position))
          (cookie position))
        (RC4ReferenceNearHostJoint.selectedCount RC4ReferenceHostRecovery.useZ16 position)
        samples (RC4ReferenceHostRecovery.selected (runs outcome) cookie position)
  have falseAcceptance : eventMass (fun outcome => μR.real {outcome})
      (fun outcome => accept outcome ∧ ¬good outcome) ≤ (1/2 : ℝ)^130 := by
    have source := RC4ScoreMomentJoint.uniform_key_score_moment_false_qualification_130
      μR keys budget calibrationIndependent calibrationMeasurable calibrationUniform
      referenceLaw f bounded dominates
    dsimp only at source
    rw [← RC4ReferenceSampler.event_mass_eq_measure_real μR] at source
    simpa only [accept, good, not_forall, not_le] using source
  have attackBound : ∀ reference, accept reference → good reference →
      eventMass (fun outcome => μA.real {outcome}) (failure reference) ≤ (1/2 : ℝ)^129 := by
    intro reference _ actualMoments
    have source := actual_uniform_key_attack_129 μA runs cookie attackIndependent
      attackMeasurable attackUniform actualMoments
    rw [← RC4ReferenceSampler.event_mass_eq_measure_real μA] at source
    exact source
  have referenceNormalized : (∑ outcome : Reference, μR.real {outcome}) = 1 := by
    simp
  have attackNormalized : (∑ outcome : Attack, μA.real {outcome}) = 1 := by
    simp
  have combined := RC4ReferenceJointBudget.accepted_failure_le_sum
    (fun outcome => μR.real {outcome}) (fun outcome => μA.real {outcome}) accept good failure
    (fun _ => measureReal_nonneg) (fun _ => measureReal_nonneg)
    referenceNormalized attackNormalized falseAcceptance attackBound (by norm_num)
  exact combined.trans (by norm_num)

end
end Cryptopals.RC4ScoreMomentAttack
