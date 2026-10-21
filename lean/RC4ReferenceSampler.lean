import RC4ArrayAttack
import RC4SampledRecovery
import RC4ReferenceGenericRecovery

/-! Independent uniform 128-bit keys imply the per-position product
    sample law required by the fixed-reference recovery theorem. -/
namespace Cryptopals.RC4ReferenceSampler

open MeasureTheory ProbabilityTheory

abbrev Byte := Fin 256
abbrev Key := RC4Core.Key

theorem product_byte_sequence_law
    {Ω : Type*} [MeasurableSpace Ω] {n : Nat}
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (draw : Fin n → Ω → Byte)
    (independent : iIndepFun draw μ)
    (p : Byte → ℝ)
    (single_law : ∀ i value,
      μ.real {outcome | draw i outcome = value} = p value)
    (sample : Fin n → Byte) :
    μ.real {outcome | (fun i => draw i outcome) = sample} =
      RC4Affinity.sampleWeight p sample := by
  let events : Fin n → Set Ω := fun i => {outcome | draw i outcome = sample i}
  have event_eq : {outcome | (fun i => draw i outcome) = sample} =
      ⋂ i, events i := by
    ext outcome
    simp [events, funext_iff]
  have product := independent.meas_iInter
    (s := events) (by
      intro i
      exact ⟨{sample i}, measurableSet_singleton _, rfl⟩)
  rw [event_eq, measureReal_def, product, ENNReal.toReal_prod]
  simp only [← measureReal_def]
  simp_rw [show ∀ i, μ.real (events i) = p (sample i) from
    fun i => single_law i (sample i)]
  rfl

theorem selected_law_eq_output (position : Fin 30) (value : Byte) :
    RC4ReferenceRobustMomentComplete.selectedLaw
      RC4ReferenceHostRecovery.useZ16 position value =
        RC4UniformBias.byteProbability
          (RC4SampleHist.streamIndex position) value := by
  by_cases early : position.val < 16
  · simp [RC4ReferenceRobustMomentComplete.selectedLaw,
      RC4ReferenceHostRecovery.useZ16,
      RC4ReferenceCalibration.uniformKeyPopulation,
      RC4ReferenceCalibration.outputPosition,
      RC4SampleHist.streamIndex, early]
  · simp [RC4ReferenceRobustMomentComplete.selectedLaw,
      RC4ReferenceHostRecovery.useZ16,
      RC4ReferenceCalibration.uniformKeyPopulation,
      RC4ReferenceCalibration.outputPosition,
      RC4SampleHist.streamIndex, early]

theorem uniform_run_product_marginal
    {Ω : Type*} [MeasurableSpace Ω] {n : Nat}
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (runs : Ω → Fin 16 → Fin n → Key)
    (run_independent : ∀ run,
      iIndepFun (fun i outcome => runs outcome run i) μ)
    (run_measurable : ∀ run i,
      Measurable (fun outcome => runs outcome run i))
    (run_uniform : ∀ run i key,
      μ.real {outcome | runs outcome run i = key} =
        1 / (Fintype.card Key : ℝ))
    (position : Fin 30) (sample : Fin n → Byte) :
    μ.real {outcome |
      RC4ReferenceAlignment.sampleBytes (runs outcome) position = sample} =
      RC4Affinity.sampleWeight
        (RC4ReferenceRobustMomentComplete.selectedLaw
          RC4ReferenceHostRecovery.useZ16 position) sample := by
  let draw : Fin n → Ω → Byte := fun i outcome =>
    RC4ReferenceAlignment.sampleBytes (runs outcome) position i
  have independent : iIndepFun draw μ := by
    have h := (run_independent (RC4SampleHist.runIndex position)).comp
      (fun _ key => RC4Core.keyByte key
        (RC4SampleHist.streamIndex position))
      (fun _ => measurable_of_finite _)
    simpa only [draw, RC4ReferenceAlignment.sampleBytes,
      Function.comp_def] using h
  have law (i : Fin n) (value : Byte) :
      μ.real {outcome | draw i outcome = value} =
        RC4ReferenceRobustMomentComplete.selectedLaw
          RC4ReferenceHostRecovery.useZ16 position value := by
    have h := RC4UniformKeyMeasure.key_byte_law_of_uniform_key
      μ (fun outcome => runs outcome (RC4SampleHist.runIndex position) i)
      (run_measurable (RC4SampleHist.runIndex position) i)
      (run_uniform (RC4SampleHist.runIndex position) i)
      (RC4SampleHist.streamIndex position) value
    simpa only [draw, RC4ReferenceAlignment.sampleBytes,
      selected_law_eq_output] using h
  simpa only [draw] using
    product_byte_sequence_law μ draw independent
      (RC4ReferenceRobustMomentComplete.selectedLaw
        RC4ReferenceHostRecovery.useZ16 position) law sample

theorem event_mass_eq_measure_real
    {Ω : Type*} [Fintype Ω] [MeasurableSpace Ω]
    [MeasurableSingletonClass Ω]
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (event : Ω → Prop) :
    RC4AffinityJoint.eventMass (fun outcome => μ.real {outcome}) event =
      μ.real {outcome | event outcome} := by
  classical
  unfold RC4AffinityJoint.eventMass
  calc
    (∑ outcome : Ω, if event outcome then μ.real {outcome} else 0) =
        ∑ outcome ∈ (Finset.univ.filter event), μ.real {outcome} := by
          simp only [Finset.sum_filter]
    _ = μ.real (Finset.univ.filter event : Set Ω) := by
      exact MeasureTheory.sum_measureReal_singleton _
    _ = μ.real {outcome | event outcome} := by
      congr 1
      ext outcome
      simp

/-- The table-uniform output theorem under independent, uniform RC4 keys.
    The reference counts may vary, but their numerical and statistical
    guards remain explicit premises. -/
theorem uniform_key_guarded_wrong_or_no_certificate_129
    {Ω : Type*} [Fintype Ω] [MeasurableSpace Ω]
    [MeasurableSingletonClass Ω] {n : Nat}
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (runs : Ω → Fin 16 → Fin n → Key)
    (cookie : Fin 30 → Byte)
    (referenceCount : Fin 30 → Byte → Nat)
    (mode : Fin 30 → Byte)
    (m M epsilon gap distance : ℝ)
    (m_positive : 0 < m) (M_positive : 0 < M)
    (epsilon_nonnegative : 0 ≤ epsilon) (gap_nonnegative : 0 ≤ gap)
    (q_lower : ∀ position value,
      m ≤ RC4ReferenceGenericHost.normalizedTable referenceCount position value)
    (q_upper : ∀ position value,
      RC4ReferenceGenericHost.normalizedTable referenceCount position value ≤ M)
    (bin_lower : ∀ position value,
      (137000000000 : ℝ) ≤ referenceCount position value)
    (bin_upper : ∀ position value,
      (referenceCount position value : ℝ) ≤ 143000000000)
    (q_normalized : ∀ position,
      (∑ value : Byte,
        RC4ReferenceGenericHost.normalizedTable referenceCount position value) = 1)
    (close : ∀ position value,
      |RC4ReferenceRobustMomentComplete.selectedLaw
          RC4ReferenceHostRecovery.useZ16 position value -
        RC4ReferenceGenericHost.normalizedTable
          referenceCount position value| ≤ epsilon)
    (mode_gap : ∀ position value, value ≠ mode position →
      gap ≤ RC4ReferenceGenericHost.normalizedTable
          referenceCount position (mode position) -
        RC4ReferenceGenericHost.normalizedTable referenceCount position value)
    (xor_distance : ∀ position shift,
      (∑ value : Byte,
        |RC4ReferenceGenericHost.normalizedTable
            referenceCount position (value ^^^ shift) -
          RC4ReferenceGenericHost.normalizedTable
            referenceCount position value|) ≤ distance)
    (run_independent : ∀ run,
      iIndepFun (fun i outcome => runs outcome run i) μ)
    (run_measurable : ∀ run i,
      Measurable (fun outcome => runs outcome run i))
    (run_uniform : ∀ run i key,
      μ.real {outcome | runs outcome run i = key} =
        1 / (Fintype.card Key : ℝ))
    (budget : 7650 * (Real.exp (2 * (n : ℝ) *
        ((1 / 2 : ℝ) ^ 83 + (1 / 2 : ℝ) ^ 96)) *
        (1 - (gap ^ 2 / (4 * M) -
          epsilon * distance / (2 * m))) ^ n) ≤
        (1 / 2 : ℝ) ^ 129) :
    μ.real {outcome | ∃ position : Fin 30,
      RC4ReferenceGenericRecovery.selected
          (RC4ReferenceAlignment.sampleBytes (runs outcome))
          cookie referenceCount position ≠ cookie position ∨
        ¬ RC4ReferenceHostDecision.certificate
          (RC4ReferenceGenericRecovery.ciphertextCounts
            (RC4ReferenceAlignment.sampleBytes (runs outcome))
            cookie position)
          (referenceCount position) n
          (RC4ReferenceGenericRecovery.selected
            (RC4ReferenceAlignment.sampleBytes (runs outcome))
            cookie referenceCount position)} ≤
      (1 / 2 : ℝ) ^ 129 := by
  let mass : Ω → ℝ := fun outcome => μ.real {outcome}
  let p : Fin 30 → Byte → ℝ := fun position =>
    RC4ReferenceRobustMomentComplete.selectedLaw
      RC4ReferenceHostRecovery.useZ16 position
  have nonnegative (outcome : Ω) : 0 ≤ mass outcome :=
    measureReal_nonneg
  have p_nonnegative (position : Fin 30) (value : Byte) :
      0 ≤ p position value := by
    simpa only [p, selected_law_eq_output] using
      RC4UniformBias.byte_probability_nonnegative
        (RC4SampleHist.streamIndex position) value
  have p_normalized (position : Fin 30) :
      (∑ value : Byte, p position value) = 1 := by
    simpa only [p, selected_law_eq_output] using
      RC4UniformBias.byte_probability_normalized
        (RC4SampleHist.streamIndex position)
  have marginal (position : Fin 30) (samples : Fin n → Byte) :
      RC4AffinityJoint.eventMass mass (fun outcome =>
        RC4ReferenceAlignment.sampleBytes (runs outcome) position = samples) =
      RC4Affinity.sampleWeight (p position) samples := by
    rw [event_mass_eq_measure_real]
    exact uniform_run_product_marginal μ runs run_independent
      run_measurable run_uniform position samples
  have bound := RC4ReferenceGenericRecovery.guarded_wrong_or_no_certificate_129
    mass nonnegative
    (fun outcome => RC4ReferenceAlignment.sampleBytes (runs outcome))
    cookie referenceCount p mode m M epsilon gap distance
    m_positive M_positive epsilon_nonnegative gap_nonnegative
    p_nonnegative q_lower q_upper bin_lower bin_upper q_normalized
    p_normalized close mode_gap xor_distance marginal budget
  rwa [event_mass_eq_measure_real] at bound

theorem uniform_array_attack_wrong_or_no_certificate_129
    {Ω : Type*} [Fintype Ω] [MeasurableSpace Ω]
    [MeasurableSingletonClass Ω]
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (runs : Ω → Fin 16 → Fin 1016985400 → Key)
    (cookie : Fin 30 → Byte)
    (close16 : ∀ value : Byte,
      |RC4ReferenceCalibration.uniformKeyPopulation 0 value -
        RC4ReferenceRobustMoment.q16 value| ≤
          (RC4ReferenceCounts.radiusCount : ℝ) /
            RC4ReferenceCounts.sampleCount)
    (close32 : ∀ value : Byte,
      |RC4ReferenceCalibration.uniformKeyPopulation 1 value -
        RC4ReferenceRobustMoment.q32 value| ≤
          (RC4ReferenceCounts.radiusCount : ℝ) /
            RC4ReferenceCounts.sampleCount)
    (run_independent : ∀ run,
      iIndepFun (fun i outcome => runs outcome run i) μ)
    (run_measurable : ∀ run i,
      Measurable (fun outcome => runs outcome run i))
    (run_uniform : ∀ run i key,
      μ.real {outcome | runs outcome run i = key} =
        1 / (Fintype.card Key : ℝ)) :
    μ.real {outcome | ∃ position : Fin 30,
      RC4ArrayAttack.selected (runs outcome) cookie position ≠
        cookie position ∨
      ¬RC4ReferenceHostDecision.certificate
        (RC4ArrayAttack.ciphertextCounts (runs outcome) cookie position)
        (RC4ReferenceNearHostJoint.selectedCount
          RC4ReferenceHostRecovery.useZ16 position)
        1016985400
        (RC4ArrayAttack.selected (runs outcome) cookie position)} ≤
      (1 / 2 : ℝ) ^ 129 := by
  let mass : Ω → ℝ := fun outcome => μ.real {outcome}
  have nonnegative (outcome : Ω) : 0 ≤ mass outcome :=
    measureReal_nonneg
  have marginal (position : Fin 30)
      (samples : Fin 1016985400 → Byte) :
      RC4AffinityJoint.eventMass mass (fun outcome =>
        RC4ReferenceAlignment.sampleBytes (runs outcome) position = samples) =
      RC4Affinity.sampleWeight
        (RC4ReferenceRobustMomentComplete.selectedLaw
          RC4ReferenceHostRecovery.useZ16 position) samples := by
    rw [event_mass_eq_measure_real]
    exact uniform_run_product_marginal μ runs run_independent
      run_measurable run_uniform position samples
  have bound := RC4ArrayAttack.uniform_wrong_or_no_certificate_mass_129
    mass nonnegative runs cookie close16 close32 marginal
  rwa [event_mass_eq_measure_real] at bound

end Cryptopals.RC4ReferenceSampler
