import RC4ScoreMomentTotalTail

/-! Full calibration rejection accounting under explicit population bounds.
Those bounds have not been proved for the actual uniform-key RC4 law.
-/
namespace Cryptopals.RC4ScoreMomentTotal

open RC4ScoreMoment RC4AffinityJoint RC4ScoreMomentTotalTail
open MeasureTheory ProbabilityTheory Classical

noncomputable section

abbrev Byte := Fin 256

def allGuards (f : Fin 2 → Fin 255 → Byte → ℝ) (n : Nat)
    (sample : Fin 2 → Fin n → Byte) : Prop :=
  ∀ position rival, guardAccepted (f position rival) n ((1/2)^22)
    (radius position) (varianceCap position) (radius position) (sample position)

structure Interior (p : Fin 2 → Byte → ℝ) (f : Fin 2 → Fin 255 → Byte → ℝ) : Prop where
  first : ∀ position rival, mean (p position) (f position rival) ≤
    -(1/2 : ℝ)^22-2*radius position
  second : ∀ position rival, mean (p position) (fun value => (f position rival value)^2) ≤
    varianceCap position-2*radius position

/-- The explicit output-law hypothesis used for Challenge 56. It is the
operational, slackened form of the reported z16/z32 bias, not a theorem
claimed by the paper about every uniform 16-byte RC4 key. -/
abbrev H_RC4 : Prop :=
  Interior RC4ReferenceCalibration.uniformKeyPopulation
    RC4ScoreMomentReference.normalizedWeights

theorem all_rejection_130 {Ω : Type*} [Fintype Ω]
    (mass : Ω → ℝ) (nonnegative : ∀ outcome, 0 ≤ mass outcome)
    (sample : Ω → Fin 2 → Fin n → Byte) (p : Fin 2 → Byte → ℝ)
    (f : Fin 2 → Fin 255 → Byte → ℝ) (budget : minimumSamples ≤ n)
    (pNonnegative : ∀ position value, 0 ≤ p position value)
    (normalized : ∀ position, (∑ value : Byte, p position value) = 1)
    (bounded : ∀ position rival value, |f position rival value| ≤ 1/16)
    (interior : Interior p f)
    (marginal : ∀ position values,
      eventMass mass (fun outcome => sample outcome position = values) =
        RC4Affinity.sampleWeight (p position) values) :
    eventMass mass (fun outcome => ¬allGuards f n (sample outcome)) ≤ (1/2 : ℝ)^130 := by
  let events : (Fin 2 × Fin 255) → Ω → Prop := fun pair outcome =>
    ¬guardAccepted (f pair.1 pair.2) n ((1/2)^22) (radius pair.1)
      (varianceCap pair.1) (radius pair.1) (sample outcome pair.1)
  have one (pair : Fin 2 × Fin 255) : eventMass mass (events pair) ≤ 2*Real.exp (-100) := by
    have lifted := RC4ScoreMomentJoint.sample_event_pushforward mass
      (fun outcome => sample outcome pair.1) (p pair.1)
      (fun values => ¬guardAccepted (f pair.1 pair.2) n ((1/2)^22) (radius pair.1)
        (varianceCap pair.1) (radius pair.1) values) (marginal pair.1)
    change eventMass mass (fun outcome => ¬guardAccepted (f pair.1 pair.2) n
      ((1/2)^22) (radius pair.1) (varianceCap pair.1) (radius pair.1)
      (sample outcome pair.1)) ≤ 2*Real.exp (-100)
    rw [lifted]
    apply le_trans ?_ (row_rejection_100 (p pair.1) (f pair.1 pair.2) n pair.1
      budget (pNonnegative pair.1) (normalized pair.1) (bounded pair.1 pair.2)
      (interior.first pair.1 pair.2) (interior.second pair.1 pair.2))
    unfold rejectedMass
    apply Finset.sum_le_sum
    intro values _
    by_cases h : guardAccepted (f pair.1 pair.2) n ((1/2)^22)
      (radius pair.1) (varianceCap pair.1) (radius pair.1) values
    · simp_all
    · simp_all
  have included : eventMass mass (fun outcome => ¬allGuards f n (sample outcome)) ≤
      eventMass mass (fun outcome => ∃ pair, events pair outcome) := by
    apply event_mass_mono mass nonnegative
    intro outcome failure
    obtain ⟨position, rival, failed⟩ := by simpa only [allGuards, not_forall] using failure
    exact ⟨(position,rival), failed⟩
  apply (included.trans (event_mass_le_union mass nonnegative events)).trans
  calc
    _ ≤ ∑ _pair : Fin 2 × Fin 255, 2*Real.exp (-100) :=
      Finset.sum_le_sum (fun pair _ => one pair)
    _ = 1020*Real.exp (-100) := by simp; ring
    _ ≤ _ := calibration_union_budget_130

theorem all_mean_false_qualification_130 {Ω : Type*} [Fintype Ω]
    (mass : Ω → ℝ) (nonnegative : ∀ outcome, 0 ≤ mass outcome)
    (sample : Ω → Fin 2 → Fin n → Byte) (p : Fin 2 → Byte → ℝ)
    (f : Fin 2 → Fin 255 → Byte → ℝ) (budget : minimumSamples ≤ n)
    (pNonnegative : ∀ position value, 0 ≤ p position value)
    (normalized : ∀ position, (∑ value : Byte, p position value) = 1)
    (bounded : ∀ position rival value, |f position rival value| ≤ 1/16)
    (marginal : ∀ position values,
      eventMass mass (fun outcome => sample outcome position = values) =
        RC4Affinity.sampleWeight (p position) values) :
    eventMass mass (fun outcome => allGuards f n (sample outcome) ∧
      ∃ position rival, -(1/2 : ℝ)^22 < mean (p position) (f position rival)) ≤
        (1/2 : ℝ)^130 := by
  let events : (Fin 2 × Fin 255) → Ω → Prop := fun pair outcome =>
    guardAccepted (f pair.1 pair.2) n ((1/2)^22) (radius pair.1)
      (varianceCap pair.1) (radius pair.1) (sample outcome pair.1) ∧
        -(1/2 : ℝ)^22 < mean (p pair.1) (f pair.1 pair.2)
  have one (pair : Fin 2 × Fin 255) : eventMass mass (events pair) ≤ 2*Real.exp (-100) := by
    by_cases bad : -(1/2 : ℝ)^22 < mean (p pair.1) (f pair.1 pair.2)
    · have lifted := RC4ScoreMomentJoint.sample_event_pushforward mass
        (fun outcome => sample outcome pair.1) (p pair.1)
        (guardAccepted (f pair.1 pair.2) n ((1/2)^22) (radius pair.1)
          (varianceCap pair.1) (radius pair.1)) (marginal pair.1)
      simpa only [events, bad, and_true, lifted, acceptedMass] using
        RC4ScoreMomentTotalTail.row_false_guard_100 (p pair.1) (f pair.1 pair.2) n pair.1 budget
          (pNonnegative pair.1) (normalized pair.1) (bounded pair.1 pair.2) bad
    · simp only [events, eventMass, bad, and_false, ite_false, Finset.sum_const_zero]
      positivity
  have included : eventMass mass (fun outcome => allGuards f n (sample outcome) ∧
      ∃ position rival, -(1/2 : ℝ)^22 < mean (p position) (f position rival)) ≤
        eventMass mass (fun outcome => ∃ pair, events pair outcome) := by
    apply event_mass_mono mass nonnegative
    rintro outcome ⟨guards, position, rival, bad⟩
    exact ⟨(position,rival), guards position rival, bad⟩
  apply (included.trans (event_mass_le_union mass nonnegative events)).trans
  calc
    _ ≤ ∑ _pair : Fin 2 × Fin 255, 2*Real.exp (-100) :=
      Finset.sum_le_sum (fun pair _ => one pair)
    _ = 1020*Real.exp (-100) := by simp; ring
    _ ≤ _ := calibration_union_budget_130

theorem uniform_key_rejection_130
    {Ω : Type*} [Fintype Ω] [MeasurableSpace Ω] [MeasurableSingletonClass Ω]
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (keys : Fin n → Ω → RC4Core.Key) (budget : minimumSamples ≤ n)
    (independent : iIndepFun keys μ) (measurable : ∀ i, Measurable (keys i))
    (uniform : ∀ i key, μ.real {outcome | keys i outcome = key} =
      1 / (Fintype.card RC4Core.Key : ℝ))
    (interior : H_RC4) :
    μ.real {outcome | ¬allGuards RC4ScoreMomentReference.normalizedWeights n
      (fun position i => RC4Core.keyByte (keys i outcome)
        (RC4ReferenceCalibration.outputPosition position))} ≤ (1/2 : ℝ)^130 := by
  rw [← RC4ReferenceSampler.event_mass_eq_measure_real μ]
  apply all_rejection_130 _ (fun _ => measureReal_nonneg) _
    RC4ReferenceCalibration.uniformKeyPopulation RC4ScoreMomentReference.normalizedWeights
    budget (fun position => RC4UniformBias.byte_probability_nonnegative _)
    (fun position => RC4UniformBias.byte_probability_normalized _)
    RC4ScoreMomentReference.normalized_weights_bounded interior
  intro position values
  rw [RC4ReferenceSampler.event_mass_eq_measure_real μ]
  apply RC4ReferenceSampler.product_byte_sequence_law μ _
    (independent.comp (fun _ key => RC4Core.keyByte key (RC4ReferenceCalibration.outputPosition position))
      (fun _ => measurable_of_finite _))
  intro i value
  exact RC4UniformKeyMeasure.key_byte_law_of_uniform_key μ (keys i) (measurable i)
    (uniform i) (RC4ReferenceCalibration.outputPosition position) value

def integerGuard (weights : Byte → Int) (counts : Byte → Nat) (n : Nat) (position : Fin 2) : Prop :=
  (∑ value : Byte, (counts value : Int)*weights value) ≤
    (if position = 0 then -(2 : Int)^43*n else -3*(2 : Int)^41*n) ∧
  (∑ value : Byte, (counts value : Int)*(weights value)^2) ≤
    15*(2 : Int)^(if position = 0 then 106 else 105)*n

theorem integer_histogram_guard_iff (sample : Fin n → Byte) (weights : Byte → Int) (position : Fin 2) :
    integerGuard weights (RC4SampleHist.histogram sample) n position ↔
      guardAccepted (fun value => (weights value : ℝ)/(2 : ℝ)^64) n ((1/2)^22)
        (radius position) (varianceCap position) (radius position) sample := by
  rw [guardAccepted, RC4ScoreMomentJoint.histogram_integer_linear_sum,
    RC4ScoreMomentJoint.histogram_integer_square_sum]
  simp only [integerGuard]
  have positive64 : (0 : ℝ) < (2 : ℝ)^64 := by positivity
  have positive128 : (0 : ℝ) < (2 : ℝ)^128 := by positivity
  rw [div_le_iff₀ positive64, div_le_iff₀ positive128]
  fin_cases position <;> norm_num [radius, varianceCap] <;> ring_nf <;> norm_cast

def allIntegerGuards (sample : Fin 2 → Fin n → Byte) : Prop :=
  ∀ position rival, integerGuard (RC4ScoreMomentReference.weights position rival)
    (RC4SampleHist.histogram (sample position)) n position

theorem all_integer_guards_iff (sample : Fin 2 → Fin n → Byte) :
    allIntegerGuards sample ↔ allGuards RC4ScoreMomentReference.normalizedWeights n sample := by
  simp only [allIntegerGuards, allGuards, integer_histogram_guard_iff]
  rfl

theorem interior_implies_actual_moments
    (interior : H_RC4) :
    ∀ position : Fin 2, ∀ rival : Fin 255,
      RC4FixedReference.scoreMoment (RC4ReferenceCalibration.uniformKeyPopulation position)
        (RC4ScoreMomentAttack.referenceLaw position) (Fin.succ rival) ≤ 1-(1/2 : ℝ)^22 := by
  intro position rival
  have radiusPositive : 0 ≤ radius position := by unfold radius; split_ifs <;> positivity
  have first := interior.first position rival
  have upper := upper_weights_bound_score_moment
    (RC4ReferenceCalibration.uniformKeyPopulation position)
    (RC4ScoreMomentAttack.referenceLaw position) (RC4ScoreMomentReference.normalizedWeights position rival)
    (Fin.succ rival) (fun value => RC4UniformBias.byte_probability_nonnegative _ value)
    (RC4UniformBias.byte_probability_normalized _) (RC4ScoreMomentReference.normalized_weights_dominate position rival)
  linarith

/-- Total failure counts rejection, wrong recovery and a missing certificate.
The exact RC4 population interior remains an unproved explicit premise. -/
theorem conditional_total_wrong_or_rejected_130_tripled
    {Reference Attack : Type*} [Fintype Reference] [Fintype Attack]
    [MeasurableSpace Reference] [MeasurableSpace Attack]
    [MeasurableSingletonClass Reference] [MeasurableSingletonClass Attack]
    (μR : Measure Reference) [IsProbabilityMeasure μR]
    (μA : Measure Attack) [IsProbabilityMeasure μA]
    (keys : Fin n → Reference → RC4Core.Key) (budget : minimumSamples ≤ n)
    (calibrationIndependent : iIndepFun keys μR)
    (calibrationMeasurable : ∀ i, Measurable (keys i))
    (calibrationUniform : ∀ i key, μR.real {outcome | keys i outcome = key} =
      1 / (Fintype.card RC4Core.Key : ℝ))
    (runs : Attack → Fin 16 → Fin RC4ScoreMomentAttack.samples → RC4Core.Key)
    (cookie : Fin 30 → Byte)
    (attackIndependent : ∀ run, iIndepFun (fun i outcome => runs outcome run i) μA)
    (attackMeasurable : ∀ run i, Measurable (fun outcome => runs outcome run i))
    (attackUniform : ∀ run i key, μA.real {outcome | runs outcome run i = key} =
      1 / (Fintype.card RC4Core.Key : ℝ))
    (interior : H_RC4) :
    eventMass (fun pair : Reference × Attack => μR.real {pair.1}*μA.real {pair.2})
      (fun pair => ¬allIntegerGuards (fun position i => RC4Core.keyByte (keys i pair.1)
        (RC4ReferenceCalibration.outputPosition position)) ∨
          RC4ScoreMomentReference.recoveryFailed runs cookie pair.2) ≤
            3*(1/2 : ℝ)^130 := by
  let accept : Reference → Prop := fun outcome => allIntegerGuards (fun position i =>
    RC4Core.keyByte (keys i outcome) (RC4ReferenceCalibration.outputPosition position))
  let massR : Reference → ℝ := fun outcome => μR.real {outcome}
  let massA : Attack → ℝ := fun outcome => μA.real {outcome}
  let failure : Reference → Attack → Prop := fun _ => RC4ScoreMomentReference.recoveryFailed runs cookie
  have normalizedR : (∑ outcome : Reference, massR outcome) = 1 := by simp [massR]
  have normalizedA : (∑ outcome : Attack, massA outcome) = 1 := by simp [massA]
  have rejected : eventMass massR (fun outcome => ¬accept outcome) ≤ (1/2 : ℝ)^130 := by
    rw [RC4ReferenceSampler.event_mass_eq_measure_real μR]
    simpa only [accept, all_integer_guards_iff] using uniform_key_rejection_130 μR keys budget
      calibrationIndependent calibrationMeasurable calibrationUniform interior
  have attacked : eventMass massA (RC4ScoreMomentReference.recoveryFailed runs cookie) ≤
      (1/2 : ℝ)^129 := by
    rw [RC4ReferenceSampler.event_mass_eq_measure_real μA]
    exact RC4ScoreMomentAttack.actual_uniform_key_attack_129 μA runs cookie attackIndependent
      attackMeasurable attackUniform (interior_implies_actual_moments interior)
  have accepted : eventMass (fun pair : Reference × Attack => massR pair.1*massA pair.2)
      (fun pair => accept pair.1 ∧ failure pair.1 pair.2) ≤ (1/2 : ℝ)^129 := by
    apply (event_mass_mono _ (fun pair => mul_nonneg measureReal_nonneg measureReal_nonneg) _
      (fun pair => failure pair.1 pair.2) (by intro pair h; exact h.2)).trans
    calc
      _ = ∑ outcome : Reference, massR outcome * eventMass massA (failure outcome) :=
        RC4ReferenceJointBudget.product_event_mass massR massA failure
      _ = eventMass massA (RC4ScoreMomentReference.recoveryFailed runs cookie) := by
        simp only [failure, ← Finset.sum_mul, normalizedR, one_mul]
      _ ≤ _ := attacked
  change eventMass (fun pair : Reference × Attack => massR pair.1*massA pair.2)
    (fun pair => ¬accept pair.1 ∨ failure pair.1 pair.2) ≤ 3*(1/2 : ℝ)^130
  rw [RC4ReferenceJointBudget.rejected_or_failure_partition massR massA accept failure normalizedA]
  exact (add_le_add rejected accepted).trans (by norm_num)

/-- The public `2^-128` gate follows from the sharper `3·2^-130` allocation. -/
theorem conditional_total_wrong_or_rejected_128
    {Reference Attack : Type*} [Fintype Reference] [Fintype Attack]
    [MeasurableSpace Reference] [MeasurableSpace Attack]
    [MeasurableSingletonClass Reference] [MeasurableSingletonClass Attack]
    (μR : Measure Reference) [IsProbabilityMeasure μR]
    (μA : Measure Attack) [IsProbabilityMeasure μA]
    (keys : Fin n → Reference → RC4Core.Key) (budget : minimumSamples ≤ n)
    (calibrationIndependent : iIndepFun keys μR)
    (calibrationMeasurable : ∀ i, Measurable (keys i))
    (calibrationUniform : ∀ i key, μR.real {outcome | keys i outcome = key} =
      1 / (Fintype.card RC4Core.Key : ℝ))
    (runs : Attack → Fin 16 → Fin RC4ScoreMomentAttack.samples → RC4Core.Key)
    (cookie : Fin 30 → Byte)
    (attackIndependent : ∀ run, iIndepFun (fun i outcome => runs outcome run i) μA)
    (attackMeasurable : ∀ run i, Measurable (fun outcome => runs outcome run i))
    (attackUniform : ∀ run i key, μA.real {outcome | runs outcome run i = key} =
      1 / (Fintype.card RC4Core.Key : ℝ))
    (interior : H_RC4) :
    eventMass (fun pair : Reference × Attack => μR.real {pair.1}*μA.real {pair.2})
      (fun pair => ¬allIntegerGuards (fun position i => RC4Core.keyByte (keys i pair.1)
        (RC4ReferenceCalibration.outputPosition position)) ∨
          RC4ScoreMomentReference.recoveryFailed runs cookie pair.2) ≤ (1/2 : ℝ)^128 := by
  exact (conditional_total_wrong_or_rejected_130_tripled μR μA keys budget
    calibrationIndependent calibrationMeasurable calibrationUniform runs cookie
    attackIndependent attackMeasurable attackUniform interior).trans (by norm_num)

end
end Cryptopals.RC4ScoreMomentTotal
