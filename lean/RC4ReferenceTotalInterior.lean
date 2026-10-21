import RC4ReferencePopulationInterior
import RC4ReferenceSelectiveJoint
import RC4ReferenceJointBudget

/-! Conditional total failure, including rejection, under explicit
    exact-distribution RC4 inequalities. The population premise is not
    established by the published empirical table. -/
namespace Cryptopals.RC4ReferenceTotalInterior

open MeasureTheory ProbabilityTheory
open Cryptopals.RC4ReferenceCounts

abbrev Byte := Fin 256
abbrev Key := RC4Core.Key

def hostFailure {Reference Attack : Type*}
    (referenceKeys : Fin 2 → Fin sampleCount → Reference → Key)
    (runs : Attack → Fin 16 → Fin 1016985400 → Key)
    (cookie : Fin 30 → Byte) (reference : Reference)
    (outcome : Attack) : Prop :=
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

/-- A fully allocated 2^-128 bound for the 30-byte challenge model:
    reference rejection gets 2^-130, false accepted calibration gets
    2^-130, and attack error/missing margin gets 2^-129. The exact RC4
    population-interior condition is an explicit unproved premise. -/
theorem conditional_total_wrong_or_rejected_128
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
    (fixedMode : Fin 2 → Byte)
    (interior : RC4ReferencePopulationInterior.Interior
      RC4ReferenceCalibration.uniformKeyPopulation fixedMode)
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
      (fun pair =>
        RC4ReferenceObservableGuard.hostGuardBool
          (RC4ReferenceSelectiveJoint.rowCount
            referenceKeys pair.1) ≠ true ∨
        hostFailure referenceKeys runs cookie pair.1 pair.2) ≤
      (1 / 2 : ℝ) ^ 128 := by
  let accept : Reference → Prop := fun reference =>
    RC4ReferenceObservableGuard.hostGuardBool
      (RC4ReferenceSelectiveJoint.rowCount referenceKeys reference) = true
  let failure : Reference → Attack → Prop :=
    hostFailure referenceKeys runs cookie
  let massR : Reference → ℝ := fun reference => μR.real {reference}
  let massA : Attack → ℝ := fun outcome => μA.real {outcome}
  have attack_normalized :
      (∑ outcome : Attack, massA outcome) = 1 := by simp [massA]
  have rejected :
      RC4AffinityJoint.eventMass massR (fun reference => ¬accept reference) ≤
        (1 / 2 : ℝ) ^ 130 := by
    rw [RC4ReferenceSampler.event_mass_eq_measure_real]
    simpa only [accept, ne_eq] using
      RC4ReferencePopulationInterior.uniform_key_host_bool_rejection_130
        μR referenceKeys fixedMode reference_independent
        reference_measurable reference_uniform interior
  have accepted :
      RC4AffinityJoint.eventMass
        (fun pair : Reference × Attack => massR pair.1 * massA pair.2)
        (fun pair => accept pair.1 ∧ failure pair.1 pair.2) ≤
      (1 / 2 : ℝ) ^ 130 + (1 / 2 : ℝ) ^ 129 := by
    have eq := RC4ReferenceObservableGuard.host_bool_accepted_event_mass_eq
      (fun pair : Reference × Attack => massR pair.1 * massA pair.2)
      referenceKeys failure
    rw [eq]
    simpa only [massR, massA, failure, hostFailure] using
      RC4ReferenceSelectiveJoint.accepted_wrong_or_no_certificate_128
        μR μA referenceKeys runs cookie
        (fun reference position => RC4ReferenceObservableGuard.firstMax
          (RC4ReferenceSelectiveJoint.rowCount
            referenceKeys reference position))
        reference_independent reference_measurable reference_uniform
        attack_independent attack_measurable attack_uniform
  have partition := RC4ReferenceJointBudget.rejected_or_failure_partition
    massR massA accept failure attack_normalized
  change RC4AffinityJoint.eventMass
      (fun pair : Reference × Attack => massR pair.1 * massA pair.2)
      (fun pair => ¬accept pair.1 ∨ failure pair.1 pair.2) ≤
    (1 / 2 : ℝ) ^ 128
  rw [partition]
  exact (add_le_add rejected accepted).trans (by norm_num)

end Cryptopals.RC4ReferenceTotalInterior
