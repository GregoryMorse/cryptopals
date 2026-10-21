import RC4ReferenceFreshSource
import RC4ReferenceSampler
import RC4ReferenceJointBudget

set_option maxRecDepth 4096

/-! An independent fresh-reference experiment and an independent
    thirty-byte RC4 attack experiment. The historical published table's
    accuracy against the exact key law remains an explicit premise. -/
namespace Cryptopals.RC4ReferenceFreshJoint

open MeasureTheory ProbabilityTheory
open Cryptopals.RC4ReferenceCounts

abbrev Byte := Fin 256
abbrev Key := RC4Core.Key

private theorem normalized_difference (count population denominator : ℝ)
    (nonzero : denominator ≠ 0) :
    count / denominator - population =
      (count - denominator * population) / denominator := by
  field_simp

def slot (position : Fin 30) : Fin 2 :=
  if RC4ReferenceHostRecovery.useZ16 position then 0 else 1

def referenceCount
    {Reference : Type*}
    (keys : Fin 2 → Fin sampleCount → Reference → Key)
    (reference : Reference) (position : Fin 30) (value : Byte) : Nat :=
  RC4BernoulliCalibration.binCount
    (fun index => RC4Core.keyByte (keys (slot position) index reference)
      (RC4ReferenceCalibration.outputPosition (slot position))) value

theorem selected_law_eq_slot (position : Fin 30) (value : Byte) :
    RC4ReferenceRobustMomentComplete.selectedLaw
      RC4ReferenceHostRecovery.useZ16 position value =
        RC4ReferenceCalibration.uniformKeyPopulation
          (slot position) value := by
  cases h : RC4ReferenceHostRecovery.useZ16 position <;>
    simp [slot, RC4ReferenceRobustMomentComplete.selectedLaw, h]

theorem published_table_eq_slot (position : Fin 30) (value : Byte) :
    RC4ReferenceFreshCertificate.publishedTable
      (RC4ReferenceHostRecovery.useZ16 position) value =
        RC4ReferenceFreshCertificate.publishedTable
          (slot position = 0) value := by
  cases h : RC4ReferenceHostRecovery.useZ16 position <;>
    simp [slot, h]

theorem reference_count_total
    {Reference : Type*}
    (keys : Fin 2 → Fin sampleCount → Reference → Key)
    (reference : Reference) (position : Fin 30) :
    (∑ value : Byte, referenceCount keys reference position value) =
      sampleCount := by
  exact RC4BernoulliCalibration.bin_count_total _

/-- Conditional end-to-end reliability for two fresh calibration rows
    and thirty cookie bytes. Failure includes a wrong selected byte and
    a missing checked-margin certificate. The reference and attack key
    sources are independent through the product probability space. -/
theorem independent_fresh_wrong_or_no_certificate_128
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
        1 / (Fintype.card Key : ℝ))
    (published_accuracy : ∀ position value,
      |RC4ReferenceCalibration.uniformKeyPopulation position value -
        RC4ReferenceFreshCertificate.publishedTable
          (position = 0) value| ≤
        (radiusCount : ℝ) / sampleCount) :
    RC4AffinityJoint.eventMass
      (fun pair : Reference × Attack =>
        μR.real {pair.1} * μA.real {pair.2})
      (fun pair => ∃ position : Fin 30,
        RC4ReferenceGenericRecovery.selected
          (RC4ReferenceAlignment.sampleBytes (runs pair.2)) cookie
          (referenceCount referenceKeys pair.1) position ≠
            cookie position ∨
        ¬ RC4ReferenceHostDecision.certificate
          (RC4ReferenceGenericRecovery.ciphertextCounts
            (RC4ReferenceAlignment.sampleBytes (runs pair.2))
            cookie position)
          (referenceCount referenceKeys pair.1 position)
          1016985400
          (RC4ReferenceGenericRecovery.selected
            (RC4ReferenceAlignment.sampleBytes (runs pair.2)) cookie
            (referenceCount referenceKeys pair.1) position)) ≤
      (1 / 2 : ℝ) ^ 128 := by
  let p : Fin 30 → Byte → ℝ := fun position value =>
    RC4ReferenceCalibration.uniformKeyPopulation (slot position) value
  let good : Reference → Prop := fun reference =>
    ∀ position : Fin 2, ∀ value : Byte,
      |(RC4BernoulliCalibration.binCount
          (fun index => RC4Core.keyByte
            (referenceKeys position index reference)
            (RC4ReferenceCalibration.outputPosition position))
          value : ℝ) -
        sampleCount *
          RC4ReferenceCalibration.uniformKeyPopulation position value| <
        8000000
  let failure : Reference → Attack → Prop := fun reference outcome =>
    ∃ position : Fin 30,
      RC4ReferenceGenericRecovery.selected
        (RC4ReferenceAlignment.sampleBytes (runs outcome)) cookie
        (referenceCount referenceKeys reference) position ≠
          cookie position ∨
      ¬ RC4ReferenceHostDecision.certificate
        (RC4ReferenceGenericRecovery.ciphertextCounts
          (RC4ReferenceAlignment.sampleBytes (runs outcome)) cookie position)
        (referenceCount referenceKeys reference position)
        1016985400
        (RC4ReferenceGenericRecovery.selected
          (RC4ReferenceAlignment.sampleBytes (runs outcome)) cookie
          (referenceCount referenceKeys reference) position)
  have reference_nonnegative (reference : Reference) :
      0 ≤ μR.real {reference} := measureReal_nonneg
  have attack_nonnegative (outcome : Attack) :
      0 ≤ μA.real {outcome} := measureReal_nonneg
  have reference_normalized :
      (∑ reference : Reference, μR.real {reference}) = 1 := by
    simp
  have attack_normalized :
      (∑ outcome : Attack, μA.real {outcome}) = 1 := by
    simp
  have reference_bad :
      RC4AffinityJoint.eventMass (fun reference => μR.real {reference})
        (fun reference => ¬ good reference) ≤
          (1 / 2 : ℝ) ^ 130 := by
    rw [RC4ReferenceSampler.event_mass_eq_measure_real]
    simpa only [good, not_forall, not_lt] using
      RC4ReferenceFreshSource.uniform_key_fresh_reference_accuracy_measure_130
        μR referenceKeys reference_independent reference_measurable
        reference_uniform published_accuracy
  have attack_good (reference : Reference) (hgood : good reference) :
      RC4AffinityJoint.eventMass (fun outcome => μA.real {outcome})
        (failure reference) ≤ (1 / 2 : ℝ) ^ 129 := by
    have p_nonnegative (position : Fin 30) (value : Byte) :
        0 ≤ p position value := by
      exact RC4UniformBias.byte_probability_nonnegative
        (RC4ReferenceCalibration.outputPosition (slot position)) value
    have p_normalized (position : Fin 30) :
        (∑ value : Byte, p position value) = 1 := by
      exact RC4UniformBias.byte_probability_normalized
        (RC4ReferenceCalibration.outputPosition (slot position))
    have published_close (position : Fin 30) (value : Byte) :
        |p position value -
          RC4ReferenceFreshCertificate.publishedTable
            (RC4ReferenceHostRecovery.useZ16 position) value| ≤
          (radiusCount : ℝ) / sampleCount := by
      simpa only [p, published_table_eq_slot] using
        published_accuracy (slot position) value
    have fresh_close (position : Fin 30) (value : Byte) :
        |(referenceCount referenceKeys reference position value : ℝ) /
            sampleCount - p position value| ≤
          (8000000 : ℝ) / sampleCount := by
      have h := hgood (slot position) value
      have hn : (0 : ℝ) < sampleCount := by norm_num [sampleCount]
      have identity := normalized_difference
        (referenceCount referenceKeys reference position value : ℝ)
        (p position value) (sampleCount : ℝ) hn.ne'
      rw [identity, abs_div, abs_of_pos hn]
      exact div_le_div_of_nonneg_right h.le hn.le
    have marginal (position : Fin 30)
        (samples : Fin 1016985400 → Byte) :
        RC4AffinityJoint.eventMass
          (fun outcome => μA.real {outcome})
          (fun outcome =>
            RC4ReferenceAlignment.sampleBytes (runs outcome) position =
              samples) = RC4Affinity.sampleWeight (p position) samples := by
      rw [RC4ReferenceSampler.event_mass_eq_measure_real]
      have hp : p position =
          RC4ReferenceRobustMomentComplete.selectedLaw
            RC4ReferenceHostRecovery.useZ16 position := by
        funext value
        exact (selected_law_eq_slot position value).symm
      rw [hp]
      exact RC4ReferenceSampler.uniform_run_product_marginal μA runs
        attack_independent attack_measurable attack_uniform
        position samples
    exact RC4ReferenceFreshCertificate.fresh_table_wrong_or_no_certificate_129
      (fun outcome => μA.real {outcome}) attack_nonnegative
      (fun outcome => RC4ReferenceAlignment.sampleBytes (runs outcome))
      cookie (referenceCount referenceKeys reference) p
      RC4ReferenceHostRecovery.useZ16
      p_nonnegative p_normalized published_close fresh_close
      (reference_count_total referenceKeys reference) marginal
  have total := RC4ReferenceJointBudget.joint_failure_le_sum
    (fun reference => μR.real {reference})
    (fun outcome => μA.real {outcome}) good failure
    reference_nonnegative attack_nonnegative
    reference_normalized attack_normalized reference_bad attack_good
    (by norm_num)
  dsimp [failure] at total
  exact total.trans (by norm_num)

end Cryptopals.RC4ReferenceFreshJoint
