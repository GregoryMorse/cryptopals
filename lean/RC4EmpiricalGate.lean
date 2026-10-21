import RC4EmpiricalInterior
import RC4ScoreMomentTotal

/-! A fresh empirical test controls false certification, while the recovery
theorem controls failure under the explicit population hypothesis. Their
combination bounds the event that the test passes yet recovery fails. It does
not bound test rejection, so it does not assert unconditional total recovery. -/
namespace Cryptopals.RC4EmpiricalGate

open RC4AffinityJoint RC4ReferenceJointBudget Classical

noncomputable section

private theorem product_left_event {Evidence Run : Type*}
    [Fintype Evidence] [Fintype Run]
    (massE : Evidence → ℝ) (massR : Run → ℝ)
    (normalizedR : ∑ run : Run, massR run = 1)
    (pass : Evidence → Prop) :
    eventMass (fun pair : Evidence × Run => massE pair.1 * massR pair.2)
      (fun pair => pass pair.1) = eventMass massE pass := by
  unfold eventMass
  rw [Fintype.sum_prod_type]
  apply Finset.sum_congr rfl
  intro evidence _
  by_cases h : pass evidence
  · simp [h, ← Finset.mul_sum, normalizedR]
  · simp [h]

private theorem product_right_event {Evidence Run : Type*}
    [Fintype Evidence] [Fintype Run]
    (massE : Evidence → ℝ) (massR : Run → ℝ)
    (normalizedE : ∑ evidence : Evidence, massE evidence = 1)
    (failure : Run → Prop) :
    eventMass (fun pair : Evidence × Run => massE pair.1 * massR pair.2)
      (fun pair => failure pair.2) = eventMass massR failure := by
  unfold eventMass
  rw [Fintype.sum_prod_type]
  rw [Finset.sum_comm]
  apply Finset.sum_congr rfl
  intro run _
  by_cases h : failure run
  · simp [h, ← Finset.sum_mul, normalizedE]
  · simp [h]

/-- Case analysis on the fixed population law bounds pass-and-fail by
`2^-130` when the hypothesis is false, and by `3·2^-130` when it is true.
The stated `2^-128` cap leaves slack; validation rejection is excluded. -/
theorem pass_and_fail_128 {Evidence Run : Type*}
    [Fintype Evidence] [Fintype Run]
    (massE : Evidence → ℝ) (massR : Run → ℝ)
    (nonnegativeE : ∀ evidence, 0 ≤ massE evidence)
    (nonnegativeR : ∀ run, 0 ≤ massR run)
    (normalizedE : ∑ evidence : Evidence, massE evidence = 1)
    (normalizedR : ∑ run : Run, massR run = 1)
    (pass : Evidence → Prop) (failure : Run → Prop) (H : Prop)
    (falseCertification : ¬H → eventMass massE pass ≤ (1/2 : ℝ)^130)
    (conditionalFailure : H → eventMass massR failure ≤ 3*(1/2 : ℝ)^130) :
    eventMass (fun pair : Evidence × Run => massE pair.1 * massR pair.2)
      (fun pair => pass pair.1 ∧ failure pair.2) ≤ (1/2 : ℝ)^128 := by
  by_cases h : H
  · have included := event_mass_mono
      (fun pair : Evidence × Run => massE pair.1 * massR pair.2)
      (fun pair => mul_nonneg (nonnegativeE pair.1) (nonnegativeR pair.2))
      (fun pair => pass pair.1 ∧ failure pair.2)
      (fun pair => failure pair.2) (by intro pair both; exact both.2)
    rw [product_right_event massE massR normalizedE failure] at included
    exact included.trans ((conditionalFailure h).trans (by norm_num))
  · have included := event_mass_mono
      (fun pair : Evidence × Run => massE pair.1 * massR pair.2)
      (fun pair => mul_nonneg (nonnegativeE pair.1) (nonnegativeR pair.2))
      (fun pair => pass pair.1 ∧ failure pair.2)
      (fun pair => pass pair.1) (by intro pair both; exact both.1)
    rw [product_left_event massE massR normalizedR pass] at included
    exact included.trans ((falseCertification h).trans (by norm_num))

/-- For actual uniform 128-bit RC4 keys, a predeclared independent empirical
test may certify a subsequent calibration/attack run. The joint event "test
passes and the run fails" is bounded without asserting the population
hypothesis. A rejected test is deliberately outside this event. -/
theorem uniform_key_empirical_pass_and_failure_128
    {Evidence Reference Attack : Type*}
    [Fintype Evidence] [Fintype Reference] [Fintype Attack]
    [MeasurableSpace Evidence] [MeasurableSpace Reference]
    [MeasurableSpace Attack]
    [MeasurableSingletonClass Evidence] [MeasurableSingletonClass Reference]
    [MeasurableSingletonClass Attack]
    (μE : MeasureTheory.Measure Evidence) [MeasureTheory.IsProbabilityMeasure μE]
    (μR : MeasureTheory.Measure Reference) [MeasureTheory.IsProbabilityMeasure μR]
    (μA : MeasureTheory.Measure Attack) [MeasureTheory.IsProbabilityMeasure μA]
    (evidenceKeys : Fin nE → Evidence → RC4Core.Key)
    (evidenceBudget : RC4EmpiricalInterior.minimumSamples ≤ nE)
    (evidenceIndependent : ProbabilityTheory.iIndepFun evidenceKeys μE)
    (evidenceMeasurable : ∀ i, Measurable (evidenceKeys i))
    (evidenceUniform : ∀ i key,
      μE.real {outcome | evidenceKeys i outcome = key} =
        1 / (Fintype.card RC4Core.Key : ℝ))
    (calibrationKeys : Fin nR → Reference → RC4Core.Key)
    (calibrationBudget : RC4ScoreMomentTotalTail.minimumSamples ≤ nR)
    (calibrationIndependent : ProbabilityTheory.iIndepFun calibrationKeys μR)
    (calibrationMeasurable : ∀ i, Measurable (calibrationKeys i))
    (calibrationUniform : ∀ i key,
      μR.real {outcome | calibrationKeys i outcome = key} =
        1 / (Fintype.card RC4Core.Key : ℝ))
    (runs : Attack → Fin 16 → Fin RC4ScoreMomentAttack.samples → RC4Core.Key)
    (cookie : Fin 30 → Fin 256)
    (attackIndependent : ∀ run,
      ProbabilityTheory.iIndepFun (fun i outcome => runs outcome run i) μA)
    (attackMeasurable : ∀ run i, Measurable (fun outcome => runs outcome run i))
    (attackUniform : ∀ run i key,
      μA.real {outcome | runs outcome run i = key} =
        1 / (Fintype.card RC4Core.Key : ℝ)) :
    eventMass (fun pair : Evidence × (Reference × Attack) =>
        μE.real {pair.1} * (μR.real {pair.2.1} * μA.real {pair.2.2}))
      (fun pair =>
        RC4EmpiricalInterior.allIntegerEvidence nE
          (fun position i => RC4Core.keyByte (evidenceKeys i pair.1)
            (RC4ReferenceCalibration.outputPosition position)) ∧
        (¬RC4ScoreMomentTotal.allIntegerGuards
          (fun position i => RC4Core.keyByte (calibrationKeys i pair.2.1)
            (RC4ReferenceCalibration.outputPosition position)) ∨
          RC4ScoreMomentReference.recoveryFailed runs cookie pair.2.2)) ≤
        (1/2 : ℝ)^128 := by
  let H : Prop := RC4ScoreMomentTotal.H_RC4
  let pass : Evidence → Prop := fun outcome =>
    RC4EmpiricalInterior.allIntegerEvidence nE
      (fun position i => RC4Core.keyByte (evidenceKeys i outcome)
        (RC4ReferenceCalibration.outputPosition position))
  let failure : Reference × Attack → Prop := fun pair =>
    ¬RC4ScoreMomentTotal.allIntegerGuards
      (fun position i => RC4Core.keyByte (calibrationKeys i pair.1)
        (RC4ReferenceCalibration.outputPosition position)) ∨
      RC4ScoreMomentReference.recoveryFailed runs cookie pair.2
  let massE : Evidence → ℝ := fun outcome => μE.real {outcome}
  let massR : Reference × Attack → ℝ := fun pair =>
    μR.real {pair.1} * μA.real {pair.2}
  have normalizedE : (∑ outcome : Evidence, massE outcome) = 1 := by
    simp [massE]
  have normalizedR : (∑ pair : Reference × Attack, massR pair) = 1 := by
    simp only [massR, Fintype.sum_prod_type, ← Finset.mul_sum,
      ← Finset.sum_mul]
    simp
  have falseCertification (h : ¬H) :
      eventMass massE pass ≤ (1/2 : ℝ)^130 := by
    have bound := RC4EmpiricalInterior.uniform_key_integer_guard_false_interior_130
      μE evidenceKeys evidenceBudget evidenceIndependent evidenceMeasurable
      evidenceUniform
    dsimp only at bound
    rw [← RC4ReferenceSampler.event_mass_eq_measure_real μE] at bound
    simpa only [H, pass, massE, h, not_false_eq_true, and_true] using bound
  have conditionalFailure (h : H) :
      eventMass massR failure ≤ 3*(1/2 : ℝ)^130 := by
    exact RC4ScoreMomentTotal.conditional_total_wrong_or_rejected_130_tripled
      μR μA calibrationKeys calibrationBudget calibrationIndependent
      calibrationMeasurable calibrationUniform runs cookie attackIndependent
      attackMeasurable attackUniform h
  exact pass_and_fail_128 massE massR
    (fun _ => MeasureTheory.measureReal_nonneg)
    (fun pair => mul_nonneg MeasureTheory.measureReal_nonneg
      MeasureTheory.measureReal_nonneg)
    normalizedE normalizedR pass failure H falseCertification conditionalFailure

end
end Cryptopals.RC4EmpiricalGate
