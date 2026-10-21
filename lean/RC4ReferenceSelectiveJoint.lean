import RC4ReferenceSelectiveSource
import RC4ReferenceFreshJoint
import RC4ReferenceJointBudget

/-! A fresh RC4 table can be checked using only its observed histogram.
    Passing the check and returning a wrong or uncertified cookie has a
    small joint probability, without assuming historical-table accuracy.
    Rejection and bounded retry exhaustion are separate events. -/
namespace Cryptopals.RC4ReferenceSelectiveJoint

open MeasureTheory ProbabilityTheory
open Cryptopals.RC4ReferenceCounts

abbrev Byte := Fin 256
abbrev Key := RC4Core.Key

def rowCount {Reference : Type*}
    (keys : Fin 2 → Fin sampleCount → Reference → Key)
    (reference : Reference) (position : Fin 2) (value : Byte) : Nat :=
  RC4BernoulliCalibration.binCount
    (fun index => RC4Core.keyByte (keys position index reference)
      (RC4ReferenceCalibration.outputPosition position)) value

noncomputable def table {Reference : Type*}
    (keys : Fin 2 → Fin sampleCount → Reference → Key)
    (reference : Reference) (position : Fin 2) (value : Byte) : ℝ :=
  (rowCount keys reference position value : ℝ) / sampleCount

structure ObservedGuard {Reference : Type*}
    (keys : Fin 2 → Fin sampleCount → Reference → Key)
    (reference : Reference) (mode : Fin 2 → Byte) : Prop where
  lower : ∀ position value,
    (137209261181 : ℝ) ≤ rowCount keys reference position value
  upper : ∀ position value,
    (rowCount keys reference position value : ℝ) ≤ 142391746746
  modeGap : ∀ position value, value ≠ mode position →
    (2592348203 : ℝ) / sampleCount ≤
      table keys reference position (mode position) -
        table keys reference position value
  xorDistance : ∀ position shift,
    (∑ value : Byte,
      |table keys reference position (value ^^^ shift) -
        table keys reference position value|) ≤
      (82427965852 : ℝ) / sampleCount

private theorem normalized_difference (count population denominator : ℝ)
    (nonzero : denominator ≠ 0) :
    count / denominator - population =
      (count - denominator * population) / denominator := by
  field_simp

/-- The probability is over fresh reference and attack key draws. The
    accepted event is observable from reference counts. The result bounds
    wrong accepted output *or* an accepted missing-margin result, but does
    not bound the chance of the guard rejecting a fresh reference table. -/
theorem accepted_wrong_or_no_certificate_128
    {Reference Attack : Type*}
    [Fintype Reference] [Fintype Attack]
    [MeasurableSpace Reference] [MeasurableSpace Attack]
    [MeasurableSingletonClass Reference]
    [MeasurableSingletonClass Attack]
    (μR : Measure Reference) [IsProbabilityMeasure μR]
    (μA : Measure Attack) [IsProbabilityMeasure μA]
    (referenceKeys : Fin 2 → Fin sampleCount → Reference → Key)
    (runs : Attack → Fin 16 → Fin 1016985400 → Key)
    (cookie : Fin 30 → Byte)
    (mode : Reference → Fin 2 → Byte)
    (reference_independent : ∀ position,
      iIndepFun (referenceKeys position) μR)
    (reference_measurable : ∀ position index,
      Measurable (referenceKeys position index))
    (reference_uniform : ∀ position index key,
      μR.real {outcome | referenceKeys position index outcome = key} =
        1 / (Fintype.card Key : ℝ))
    (attack_independent : ∀ run,
      iIndepFun (fun index outcome => runs outcome run index) μA)
    (attack_measurable : ∀ run index,
      Measurable (fun outcome => runs outcome run index))
    (attack_uniform : ∀ run index key,
      μA.real {outcome | runs outcome run index = key} =
        1 / (Fintype.card Key : ℝ)) :
    RC4AffinityJoint.eventMass
      (fun pair : Reference × Attack =>
        μR.real {pair.1} * μA.real {pair.2})
      (fun pair => ObservedGuard referenceKeys pair.1 (mode pair.1) ∧
        ∃ position : Fin 30,
          RC4ReferenceGenericRecovery.selected
            (RC4ReferenceAlignment.sampleBytes (runs pair.2)) cookie
            (RC4ReferenceFreshJoint.referenceCount referenceKeys pair.1)
            position ≠ cookie position ∨
          ¬ RC4ReferenceHostDecision.certificate
            (RC4ReferenceGenericRecovery.ciphertextCounts
              (RC4ReferenceAlignment.sampleBytes (runs pair.2))
              cookie position)
            (RC4ReferenceFreshJoint.referenceCount referenceKeys
              pair.1 position) 1016985400
            (RC4ReferenceGenericRecovery.selected
              (RC4ReferenceAlignment.sampleBytes (runs pair.2)) cookie
              (RC4ReferenceFreshJoint.referenceCount referenceKeys pair.1)
              position)) ≤
      (1 / 2 : ℝ) ^ 130 + (1 / 2 : ℝ) ^ 129 := by
  let accept : Reference → Prop := fun reference =>
    ObservedGuard referenceKeys reference (mode reference)
  let good : Reference → Prop := fun reference =>
    ∀ position : Fin 2, ∀ value : Byte,
      |(rowCount referenceKeys reference position value : ℝ) -
        sampleCount *
          RC4ReferenceCalibration.uniformKeyPopulation position value| <
        8000000
  let failure : Reference → Attack → Prop := fun reference outcome =>
    ∃ position : Fin 30,
      RC4ReferenceGenericRecovery.selected
        (RC4ReferenceAlignment.sampleBytes (runs outcome)) cookie
        (RC4ReferenceFreshJoint.referenceCount referenceKeys reference)
        position ≠ cookie position ∨
      ¬ RC4ReferenceHostDecision.certificate
        (RC4ReferenceGenericRecovery.ciphertextCounts
          (RC4ReferenceAlignment.sampleBytes (runs outcome)) cookie position)
        (RC4ReferenceFreshJoint.referenceCount referenceKeys
          reference position) 1016985400
        (RC4ReferenceGenericRecovery.selected
          (RC4ReferenceAlignment.sampleBytes (runs outcome)) cookie
          (RC4ReferenceFreshJoint.referenceCount referenceKeys reference)
          position)
  have bad_reference :
      RC4AffinityJoint.eventMass (fun reference => μR.real {reference})
        (fun reference => accept reference ∧ ¬good reference) ≤
          (1 / 2 : ℝ) ^ 130 := by
    rw [RC4ReferenceSampler.event_mass_eq_measure_real]
    have subset :
        {reference | accept reference ∧ ¬good reference} ⊆
        {reference |
          (∀ position : Fin 2, ∀ value : Byte,
            (rowCount referenceKeys reference position value : ℝ) ≤
              143000000000) ∧
          (∃ position : Fin 2, ∃ value : Byte,
            (8000000 : ℝ) ≤
              |(rowCount referenceKeys reference position value : ℝ) -
                sampleCount *
                  RC4ReferenceCalibration.uniformKeyPopulation position value|)} := by
      intro reference h
      constructor
      · intro position value
        have upper := h.1.upper position value
        linarith
      · simpa only [good, not_forall, not_lt] using h.2
    calc
      μR.real {reference | accept reference ∧ ¬good reference} ≤
          μR.real {reference |
            (∀ position : Fin 2, ∀ value : Byte,
              (rowCount referenceKeys reference position value : ℝ) ≤
                143000000000) ∧
            (∃ position : Fin 2, ∃ value : Byte,
              (8000000 : ℝ) ≤
                |(rowCount referenceKeys reference position value : ℝ) -
                  sampleCount *
                    RC4ReferenceCalibration.uniformKeyPopulation
                      position value|)} := measureReal_mono subset
      _ ≤ (1 / 2 : ℝ) ^ 130 := by
        simpa only [rowCount] using
          RC4ReferenceSelectiveSource.uniform_key_guarded_calibration_error_130
            μR referenceKeys reference_independent reference_measurable
            reference_uniform
  have attack_good (reference : Reference)
      (haccept : accept reference) (hgood : good reference) :
      RC4AffinityJoint.eventMass (fun outcome => μA.real {outcome})
        (failure reference) ≤ (1 / 2 : ℝ) ^ 129 := by
    rw [RC4ReferenceSampler.event_mass_eq_measure_real]
    let counts := RC4ReferenceFreshJoint.referenceCount
      referenceKeys reference
    have guard := haccept
    have q_lower (position : Fin 30) (value : Byte) :
        (137209261181 : ℝ) / sampleCount ≤
          RC4ReferenceGenericHost.normalizedTable counts position value := by
      dsimp [counts, RC4ReferenceGenericHost.normalizedTable]
      exact div_le_div_of_nonneg_right
        (guard.lower (RC4ReferenceFreshJoint.slot position) value)
        (by norm_num [sampleCount])
    have q_upper (position : Fin 30) (value : Byte) :
        RC4ReferenceGenericHost.normalizedTable counts position value ≤
          (142391746746 : ℝ) / sampleCount := by
      dsimp [counts, RC4ReferenceGenericHost.normalizedTable]
      exact div_le_div_of_nonneg_right
        (guard.upper (RC4ReferenceFreshJoint.slot position) value)
        (by norm_num [sampleCount])
    have bin_lower (position : Fin 30) (value : Byte) :
        (137000000000 : ℝ) ≤ counts position value := by
      have h := guard.lower (RC4ReferenceFreshJoint.slot position) value
      dsimp [counts, RC4ReferenceFreshJoint.referenceCount, rowCount] at *
      linarith
    have bin_upper (position : Fin 30) (value : Byte) :
        (counts position value : ℝ) ≤ 143000000000 := by
      have h := guard.upper (RC4ReferenceFreshJoint.slot position) value
      dsimp [counts, RC4ReferenceFreshJoint.referenceCount, rowCount] at *
      linarith
    have q_normalized (position : Fin 30) :
        (∑ value : Byte,
          RC4ReferenceGenericHost.normalizedTable counts position value) =
            1 := by
      exact RC4ReferenceFreshCertificate.fresh_row_normalized
        (counts position)
        (RC4ReferenceFreshJoint.reference_count_total
          referenceKeys reference position)
    have close (position : Fin 30) (value : Byte) :
        |RC4ReferenceRobustMomentComplete.selectedLaw
            RC4ReferenceHostRecovery.useZ16 position value -
          RC4ReferenceGenericHost.normalizedTable
            counts position value| ≤ (8000000 : ℝ) / sampleCount := by
      have h := hgood (RC4ReferenceFreshJoint.slot position) value
      have hn : (0 : ℝ) < sampleCount := by norm_num [sampleCount]
      have identity := normalized_difference
        (counts position value : ℝ)
        (RC4ReferenceCalibration.uniformKeyPopulation
          (RC4ReferenceFreshJoint.slot position) value)
        (sampleCount : ℝ) hn.ne'
      rw [RC4ReferenceFreshJoint.selected_law_eq_slot]
      dsimp [RC4ReferenceGenericHost.normalizedTable]
      rw [abs_sub_comm, identity, abs_div, abs_of_pos hn]
      exact div_le_div_of_nonneg_right h.le hn.le
    have mode_gap (position : Fin 30) (value : Byte)
        (different : value ≠ mode reference
          (RC4ReferenceFreshJoint.slot position)) :
        (2592348203 : ℝ) / sampleCount ≤
          RC4ReferenceGenericHost.normalizedTable counts position
              (mode reference (RC4ReferenceFreshJoint.slot position)) -
            RC4ReferenceGenericHost.normalizedTable counts position value := by
      exact guard.modeGap (RC4ReferenceFreshJoint.slot position)
        value different
    have xor_distance (position : Fin 30) (shift : Byte) :
        (∑ value : Byte,
          |RC4ReferenceGenericHost.normalizedTable
              counts position (value ^^^ shift) -
            RC4ReferenceGenericHost.normalizedTable
              counts position value|) ≤
          (82427965852 : ℝ) / sampleCount := by
      exact guard.xorDistance
        (RC4ReferenceFreshJoint.slot position) shift
    have bound := RC4ReferenceSampler.uniform_key_guarded_wrong_or_no_certificate_129
      μA runs cookie counts
      (fun position => mode reference (RC4ReferenceFreshJoint.slot position))
      ((137209261181 : ℝ) / sampleCount)
      ((142391746746 : ℝ) / sampleCount)
      ((8000000 : ℝ) / sampleCount)
      ((2592348203 : ℝ) / sampleCount)
      ((82427965852 : ℝ) / sampleCount)
      (by norm_num [sampleCount]) (by norm_num [sampleCount])
      (by norm_num [sampleCount]) (by norm_num [sampleCount])
      q_lower q_upper bin_lower bin_upper q_normalized close mode_gap
      xor_distance attack_independent attack_measurable attack_uniform
      (by simpa only [RC4BernoulliTailBudget.eightMillionLoss,
          mul_assoc, Nat.cast_ofNat] using
        RC4BernoulliTailBudget.eight_million_attack_budget_129)
    exact bound
  have reference_nonnegative (reference : Reference) :
      0 ≤ μR.real {reference} := measureReal_nonneg
  have attack_nonnegative (outcome : Attack) :
      0 ≤ μA.real {outcome} := measureReal_nonneg
  have reference_normalized :
      (∑ reference : Reference, μR.real {reference}) = 1 := by simp
  have attack_normalized :
      (∑ outcome : Attack, μA.real {outcome}) = 1 := by simp
  have total := RC4ReferenceJointBudget.accepted_failure_le_sum
    (fun reference => μR.real {reference})
    (fun outcome => μA.real {outcome}) accept good failure
    reference_nonnegative attack_nonnegative
    reference_normalized attack_normalized bad_reference attack_good
    (by norm_num)
  dsimp [accept, failure] at total
  exact total

end Cryptopals.RC4ReferenceSelectiveJoint
