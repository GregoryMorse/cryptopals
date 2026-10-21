import RC4ReferenceCalibration
import RC4Estimator
import RC4SampledRecovery

/-! The host's 30 ciphertext histograms followed by the two calibration
    histograms. The probability gap below is conditional on an actual
    uniform-key population separation; reference counts do not establish it
    unconditionally. -/
namespace Cryptopals.RC4ModeHost

open MeasureTheory ProbabilityTheory

abbrev Byte := Fin 256
abbrev HistogramIndex := (Fin 30) ⊕ (Fin 2)

def histogramIndex (slot : Fin 32) : HistogramIndex :=
  if early : slot.val < 30 then .inl ⟨slot.val, early⟩
  else .inr ⟨slot.val - 30, by omega⟩

theorem histogram_index_cookie (position : Fin 30) :
    histogramIndex ⟨position.val, by omega⟩ = .inl position := by
  simp [histogramIndex, position.isLt]

theorem histogram_index_calibration_zero :
    histogramIndex ⟨30, by decide⟩ = .inr 0 := by decide

theorem histogram_index_calibration_one :
    histogramIndex ⟨31, by decide⟩ = .inr 1 := by decide

def target (cookie : Fin 30 → Byte) (slot : Fin 32) : Byte :=
  match histogramIndex slot with
  | .inl position => cookie position ^^^
      RC4ReferenceCalibration.modeByte (RC4SampleHist.alignment position)
  | .inr calibration => RC4ReferenceCalibration.modeByte calibration

noncomputable def population (cookie : Fin 30 → Byte)
    (slot : Fin 32) (value : Byte) : ℝ :=
  match histogramIndex slot with
  | .inl position => RC4UniformJoint.distribution
      (RC4SampleHist.alignment position) (cookie position ^^^ value)
  | .inr calibration => RC4UniformJoint.distribution calibration value

/-- The reference separation premise supplies the same quantitative gap
    for every rival in all 32 actual histogram slots. -/
theorem all_host_histograms_have_gap
    (separated : RC4ReferenceCalibration.referenceSeparated
      RC4ReferenceCalibration.uniformKeyPopulation)
    (cookie : Fin 30 → Byte) (slot : Fin 32)
    (rival : Byte) (different : rival ≠ target cookie slot) :
    population cookie slot rival +
        (2608348203 : ℝ) / RC4ReferenceCounts.sampleCount ≤
      population cookie slot (target cookie slot) := by
  cases index_eq : histogramIndex slot with
  | inl position =>
      simpa only [target, population, index_eq] using
        RC4ReferenceCalibration.reference_gap_for_modeled_cookie_position
          separated cookie position rival
          (by simpa only [target, index_eq] using different)
  | inr calibration =>
      have h := RC4ReferenceCalibration.reference_minimum_mode_gap
        separated calibration rival
        (by simpa only [target, index_eq] using different)
      rw [RC4ReferenceCalibration.uniform_population_eq_joint_distribution,
        RC4ReferenceCalibration.uniform_population_eq_joint_distribution] at h
      simpa only [target, population, index_eq] using (show
        RC4UniformJoint.distribution calibration rival +
            (2608348203 : ℝ) / RC4ReferenceCounts.sampleCount ≤
          RC4UniformJoint.distribution calibration
            (RC4ReferenceCalibration.modeByte calibration) from by linarith)

def sampledByte {Ω : Type*} {n : Nat}
    (runs : Ω → Fin 17 → Fin n → RC4Core.Key)
    (cookie : Fin 30 → Byte) (slot : Fin 32)
    (i : Nat) (outcome : Ω) : Byte :=
  match histogramIndex slot with
  | .inl position => cookie position ^^^
      RC4SampledRecovery.sampledByte runs (.inl position) i outcome
  | .inr calibration =>
      RC4SampledRecovery.sampledByte runs (.inr calibration) i outcome

theorem sampled_byte_cookie
    {Ω : Type*} {n : Nat}
    (runs : Ω → Fin 17 → Fin n → RC4Core.Key)
    (cookie : Fin 30 → Byte) (slot : Fin 32) (position : Fin 30)
    (index_eq : histogramIndex slot = .inl position) :
    sampledByte runs cookie slot =
      fun i outcome => cookie position ^^^
        RC4SampledRecovery.sampledByte runs (.inl position) i outcome := by
  funext i outcome
  simp [sampledByte, index_eq]

theorem sampled_byte_calibration
    {Ω : Type*} {n : Nat}
    (runs : Ω → Fin 17 → Fin n → RC4Core.Key)
    (cookie : Fin 30 → Byte) (slot : Fin 32) (calibration : Fin 2)
    (index_eq : histogramIndex slot = .inr calibration) :
    sampledByte runs cookie slot =
      RC4SampledRecovery.sampledByte runs (.inr calibration) := by
  funext i outcome
  simp [sampledByte, index_eq]

theorem sampled_byte_independent
    {Ω : Type*} [MeasurableSpace Ω] {n : Nat}
    (μ : Measure Ω) (runs : Ω → Fin 17 → Fin n → RC4Core.Key)
    (cookie : Fin 30 → Byte)
    (run_independent : ∀ run,
      iIndepFun (RC4SampledRecovery.runKey runs run) μ)
    (slot : Fin 32) :
    iIndepFun (sampledByte runs cookie slot) μ := by
  cases index_eq : histogramIndex slot with
  | inl position =>
      rw [sampled_byte_cookie runs cookie slot position index_eq]
      have base := RC4SampledRecovery.sampled_byte_independent_of_run_keys
        μ runs run_independent (.inl position)
      have transform : Measurable (fun value : Byte => cookie position ^^^ value) :=
        measurable_of_finite _
      simpa only [Function.comp_def] using
        base.comp (fun _ value => cookie position ^^^ value)
          (fun _ => transform)
  | inr calibration =>
      rw [sampled_byte_calibration runs cookie slot calibration index_eq]
      exact RC4SampledRecovery.sampled_byte_independent_of_run_keys
        μ runs run_independent (.inr calibration)

theorem sampled_byte_measurable
    {Ω : Type*} [MeasurableSpace Ω] {n : Nat}
    (runs : Ω → Fin 17 → Fin n → RC4Core.Key)
    (cookie : Fin 30 → Byte)
    (run_measurable : ∀ run, ∀ i < n,
      Measurable (RC4SampledRecovery.runKey runs run i))
    (slot : Fin 32) (i : Nat) (hi : i < n) :
    Measurable (sampledByte runs cookie slot i) := by
  have base_measurable (index : HistogramIndex) :
      Measurable (RC4SampledRecovery.sampledByte runs index i) := by
    have key_measurable := run_measurable
      (RC4CountRangeBridge.runAt index) i hi
    have sampled_eq : RC4SampledRecovery.sampledByte runs index i =
        fun outcome => RC4Core.keyByte
          (RC4SampledRecovery.runKey runs
            (RC4CountRangeBridge.runAt index) i outcome)
          (RC4CountRangeBridge.streamAt index) := by
      funext outcome
      simp [RC4SampledRecovery.sampledByte, RC4CountRangeBridge.extend,
        RC4CountRangeBridge.sampleBytes, RC4CountRangeBridge.keys_at_run,
        RC4SampledRecovery.runKey, hi]
    rw [sampled_eq]
    have byte_measurable : Measurable
        (fun key : RC4Core.Key =>
          RC4Core.keyByte key (RC4CountRangeBridge.streamAt index)) :=
      measurable_of_finite _
    exact byte_measurable.comp key_measurable
  cases index_eq : histogramIndex slot with
  | inl position =>
      rw [show sampledByte runs cookie slot i =
          (fun outcome => cookie position ^^^
            RC4SampledRecovery.sampledByte runs (.inl position) i outcome) from
        congrFun (sampled_byte_cookie runs cookie slot position index_eq) i]
      have xor_measurable : Measurable
          (fun value : Byte => cookie position ^^^ value) :=
        measurable_of_finite _
      simpa only [Function.comp_def] using
        xor_measurable.comp (base_measurable (.inl position))
  | inr calibration =>
      rw [show sampledByte runs cookie slot i =
          RC4SampledRecovery.sampledByte runs (.inr calibration) i from
        congrFun (sampled_byte_calibration runs cookie slot calibration index_eq) i]
      exact base_measurable (.inr calibration)

theorem sampled_byte_law
    {Ω : Type*} [MeasurableSpace Ω] {n : Nat}
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (runs : Ω → Fin 17 → Fin n → RC4Core.Key)
    (cookie : Fin 30 → Byte)
    (run_measurable : ∀ run, ∀ i < n,
      Measurable (RC4SampledRecovery.runKey runs run i))
    (run_uniform : ∀ run, ∀ i < n, ∀ key : RC4Core.Key,
      μ.real {outcome |
        RC4SampledRecovery.runKey runs run i outcome = key} =
          1 / (Fintype.card RC4Core.Key : ℝ))
    (slot : Fin 32) (i : Nat) (hi : i < n) (value : Byte) :
    μ.real {outcome | sampledByte runs cookie slot i outcome = value} =
      population cookie slot value := by
  cases index_eq : histogramIndex slot with
  | inl position =>
      have base := RC4SampledRecovery.sampled_byte_law_of_uniform_run_keys
        μ runs run_measurable run_uniform (.inl position) i hi
          (cookie position ^^^ value)
      have event_eq :
          {outcome | sampledByte runs cookie slot i outcome = value} =
          {outcome | RC4SampledRecovery.sampledByte runs
            (.inl position) i outcome = cookie position ^^^ value} := by
        ext outcome
        have sampled_eq := congrFun
          (sampled_byte_cookie runs cookie slot position index_eq) i
        have at_outcome := congrFun sampled_eq outcome
        simp only [Set.mem_ofPred_eq, at_outcome]
        constructor
        · intro encrypted
          have shifted := congrArg (fun byte : Byte => cookie position ^^^ byte)
            encrypted
          simpa only [RC4Core.xor_left_twice] using shifted
        · intro shifted
          rw [shifted]
          exact RC4Core.xor_left_twice (cookie position) value
      rw [event_eq]
      simpa only [population, index_eq,
        RC4CorrelationJoint.population] using base
  | inr calibration =>
      have event_eq :
          {outcome | sampledByte runs cookie slot i outcome = value} =
          {outcome | RC4SampledRecovery.sampledByte runs
            (.inr calibration) i outcome = value} := by
        ext outcome
        simp only [Set.mem_ofPred_eq]
        rw [congrArg (fun f : Nat → Ω → Byte => f i outcome)
          (sampled_byte_calibration runs cookie slot calibration index_eq)]
      rw [event_eq]
      simpa only [population, index_eq,
        RC4CorrelationJoint.population] using
        RC4SampledRecovery.sampled_byte_law_of_uniform_run_keys
          μ runs run_measurable run_uniform (.inr calibration) i hi value

theorem sampled_probability_gap
    {Ω : Type*} [MeasurableSpace Ω] {n : Nat}
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (runs : Ω → Fin 17 → Fin n → RC4Core.Key)
    (cookie : Fin 30 → Byte)
    (separated : RC4ReferenceCalibration.referenceSeparated
      RC4ReferenceCalibration.uniformKeyPopulation)
    (run_measurable : ∀ run, ∀ i < n,
      Measurable (RC4SampledRecovery.runKey runs run i))
    (run_uniform : ∀ run, ∀ i < n, ∀ key : RC4Core.Key,
      μ.real {outcome |
        RC4SampledRecovery.runKey runs run i outcome = key} =
          1 / (Fintype.card RC4Core.Key : ℝ))
    (slot : Fin 32) (i : Nat) (hi : i < n)
    (rival : Byte) (different : rival ≠ target cookie slot) :
    μ.real {outcome | sampledByte runs cookie slot i outcome = rival} +
        (2608348203 : ℝ) / RC4ReferenceCounts.sampleCount ≤
      μ.real {outcome |
        sampledByte runs cookie slot i outcome = target cookie slot} := by
  rw [sampled_byte_law μ runs cookie run_measurable run_uniform slot i hi rival,
    sampled_byte_law μ runs cookie run_measurable run_uniform slot i hi
      (target cookie slot)]
  exact all_host_histograms_have_gap separated cookie slot rival different

def modeledCounts {n : Nat}
    (runs : Fin 17 → Fin n → RC4Core.Key)
    (cookie : Fin 30 → Byte) (slot : Fin 32) (value : Byte) : Nat :=
  match histogramIndex slot with
  | .inl position => RC4SampleHist.cookieCipherCounts runs cookie position value
  | .inr calibration => RC4SampleHist.calibrationCounts runs calibration value

theorem xor_count_range (samples : ℕ → Byte)
    (n : Nat) (plaintext value : Byte) :
    RC4Concentration.byteCountRange
        (fun i => plaintext ^^^ samples i) n value =
      RC4Concentration.byteCountRange samples n (plaintext ^^^ value) := by
  classical
  unfold RC4Concentration.byteCountRange
  apply congrArg Finset.card
  ext i
  simp only [Finset.mem_filter]
  constructor
  · intro ⟨member, encrypted⟩
    have shifted := congrArg (fun byte : Byte => plaintext ^^^ byte) encrypted
    exact ⟨member, by simpa only [RC4Core.xor_left_twice] using shifted⟩
  · intro ⟨member, shifted⟩
    refine ⟨member, ?_⟩
    rw [shifted]
    exact RC4Core.xor_left_twice plaintext value

theorem modeled_counts_eq_range
    {Ω : Type*} {n : Nat}
    (runs : Ω → Fin 17 → Fin n → RC4Core.Key)
    (cookie : Fin 30 → Byte)
    (outcome : Ω) (slot : Fin 32) (value : Byte) :
    modeledCounts (runs outcome) cookie slot value =
      RC4Concentration.byteCountRange
        (fun i => sampledByte runs cookie slot i outcome) n value := by
  cases index_eq : histogramIndex slot with
  | inl position =>
      have hcount := RC4CountRangeBridge.modeled_counts_eq_range
        runs outcome (.inl position) (cookie position ^^^ value)
      have hxor := xor_count_range
        (RC4SampledRecovery.sampledByte runs (.inl position) · outcome)
        n (cookie position) value
      calc
        modeledCounts (runs outcome) cookie slot value =
            RC4SampleHist.cookieCounts (runs outcome) position
              (cookie position ^^^ value) := by
          simp [modeledCounts, index_eq,
            RC4SampleHist.cookie_cipher_counts_shift, Fin.xor_comm]
        _ = RC4Concentration.byteCountRange
            (RC4SampledRecovery.sampledByte runs (.inl position) · outcome)
            n (cookie position ^^^ value) := by
          convert hcount using 1 <;> rfl
        _ = RC4Concentration.byteCountRange
            (fun i => cookie position ^^^
              RC4SampledRecovery.sampledByte runs (.inl position) i outcome)
            n value := hxor.symm
        _ = RC4Concentration.byteCountRange
            (fun i => sampledByte runs cookie slot i outcome) n value := by
          rw [sampled_byte_cookie runs cookie slot position index_eq]
  | inr calibration =>
      have hcount := RC4CountRangeBridge.modeled_counts_eq_range
        runs outcome (.inr calibration) value
      simpa [modeledCounts, index_eq,
        RC4Concentration.byteCountRange, RC4BinConcentration.byteCountRange,
        RC4SampledRecovery.sampledByte, sampledByte,
        RC4CorrelationMeasure.countsAt] using hcount

/-- The exact 17-run uniform-key model inherits the estimator's complete
    wrong-output-or-no-certificate bound. Histogram loop correspondence is
    kept explicit here and proved separately. -/
theorem conditional_17_run_mode_failure_128
    {Ω : Type*} [MeasurableSpace Ω]
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (runs : Ω → Fin 17 → Fin
      (RC4Budget.sampleBudget 2608348203 RC4ReferenceCounts.sampleCount 150) →
      RC4Core.Key)
    (cookie : Fin 30 → Byte)
    (counts : Ω → Fin 32 → Byte → Nat)
    (separated : RC4ReferenceCalibration.referenceSeparated
      RC4ReferenceCalibration.uniformKeyPopulation)
    (counts_eq : ∀ outcome slot value,
      counts outcome slot value = RC4Concentration.byteCountRange
        (fun i => sampledByte runs cookie slot i outcome)
        (RC4Budget.sampleBudget 2608348203 RC4ReferenceCounts.sampleCount 150)
        value)
    (run_independent : ∀ run,
      iIndepFun (RC4SampledRecovery.runKey runs run) μ)
    (run_measurable : ∀ run, ∀ i <
        RC4Budget.sampleBudget 2608348203 RC4ReferenceCounts.sampleCount 150,
      Measurable (RC4SampledRecovery.runKey runs run i))
    (run_uniform : ∀ run, ∀ i <
        RC4Budget.sampleBudget 2608348203 RC4ReferenceCounts.sampleCount 150,
      ∀ key : RC4Core.Key,
      μ.real {outcome |
        RC4SampledRecovery.runKey runs run i outcome = key} =
          1 / (Fintype.card RC4Core.Key : ℝ)) :
    let margin :=
      RC4Budget.sampleBudget 2608348203 RC4ReferenceCounts.sampleCount 150 *
        2608348203 / (2 * RC4ReferenceCounts.sampleCount)
    μ.real {outcome |
      RC4Estimator.certificateBool (counts outcome) margin = false ∨
      (RC4Estimator.certificateBool (counts outcome) margin = true ∧
        ∃ slot, RC4Estimator.winner (counts outcome slot) ≠ target cookie slot)} ≤
      (2 : ℝ) ^ (-128 : ℤ) := by
  exact RC4Estimator.budgeted_boolean_estimator_total_failure μ
    2608348203 RC4ReferenceCounts.sampleCount (by decide) (by decide)
    (sampledByte runs cookie) counts (target cookie) counts_eq
    (sampled_byte_independent μ runs cookie run_independent)
    (sampled_byte_measurable runs cookie run_measurable)
    (sampled_probability_gap μ runs cookie separated
      run_measurable run_uniform)

/-- No abstract count array remains: the 17 finite runs supply all 32
    histograms, including both calibration bytes from the shared last run. -/
theorem modeled_17_run_mode_failure_128
    {Ω : Type*} [MeasurableSpace Ω]
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (runs : Ω → Fin 17 → Fin
      (RC4Budget.sampleBudget 2608348203 RC4ReferenceCounts.sampleCount 150) →
      RC4Core.Key)
    (cookie : Fin 30 → Byte)
    (separated : RC4ReferenceCalibration.referenceSeparated
      RC4ReferenceCalibration.uniformKeyPopulation)
    (run_independent : ∀ run,
      iIndepFun (RC4SampledRecovery.runKey runs run) μ)
    (run_measurable : ∀ run, ∀ i <
        RC4Budget.sampleBudget 2608348203 RC4ReferenceCounts.sampleCount 150,
      Measurable (RC4SampledRecovery.runKey runs run i))
    (run_uniform : ∀ run, ∀ i <
        RC4Budget.sampleBudget 2608348203 RC4ReferenceCounts.sampleCount 150,
      ∀ key : RC4Core.Key,
      μ.real {outcome |
        RC4SampledRecovery.runKey runs run i outcome = key} =
          1 / (Fintype.card RC4Core.Key : ℝ)) :
    let margin :=
      RC4Budget.sampleBudget 2608348203 RC4ReferenceCounts.sampleCount 150 *
        2608348203 / (2 * RC4ReferenceCounts.sampleCount)
    μ.real {outcome |
      RC4Estimator.certificateBool
        (modeledCounts (runs outcome) cookie) margin = false ∨
      (RC4Estimator.certificateBool
        (modeledCounts (runs outcome) cookie) margin = true ∧
        ∃ slot,
          RC4Estimator.winner
            (modeledCounts (runs outcome) cookie slot) ≠ target cookie slot)} ≤
      (2 : ℝ) ^ (-128 : ℤ) :=
  conditional_17_run_mode_failure_128 μ runs cookie
    (fun outcome => modeledCounts (runs outcome) cookie)
    separated (modeled_counts_eq_range runs cookie)
    run_independent run_measurable run_uniform

def cookieSlot (position : Fin 30) : Fin 32 :=
  ⟨position.val, by omega⟩

def recoveredCookie (counts : Fin 32 → Byte → Nat) : Fin 30 → Byte :=
  fun position => RC4Estimator.winner (counts (cookieSlot position)) ^^^
    RC4ReferenceCalibration.modeByte (RC4SampleHist.alignment position)

theorem recovered_cookie_of_all_target_modes
    (counts : Fin 32 → Byte → Nat) (cookie : Fin 30 → Byte)
    (all_correct : ∀ slot,
      RC4Estimator.winner (counts slot) = target cookie slot) :
    recoveredCookie counts = cookie := by
  funext position
  unfold recoveredCookie
  rw [all_correct (cookieSlot position)]
  have target_eq : target cookie (cookieSlot position) =
      cookie position ^^^
        RC4ReferenceCalibration.modeByte (RC4SampleHist.alignment position) := by
    simp [target, cookieSlot, histogram_index_cookie]
  rw [target_eq]
  simp [Fin.xor_assoc (by decide : 256 = 2 ^ 8)]

def modeledOutput (counts : Fin 32 → Byte → Nat) (margin : Nat) :
    Option (Fin 30 → Byte) :=
  if RC4Estimator.certificateBool counts margin then
    some (recoveredCookie counts)
  else none

theorem modeled_output_correct_of_all_target_modes
    (counts : Fin 32 → Byte → Nat) (cookie : Fin 30 → Byte)
    (margin : Nat)
    (certified : RC4Estimator.certificateBool counts margin = true)
    (all_correct : ∀ slot,
      RC4Estimator.winner (counts slot) = target cookie slot) :
    modeledOutput counts margin = some cookie := by
  simp [modeledOutput, certified,
    recovered_cookie_of_all_target_modes counts cookie all_correct]

/-- Conditional end-to-end result for the executable Lean 17-run mode
    model: the chance of either returning no cookie or returning a wrong
    cookie is at most `2^-128`. The actual uniform-key population gap
    remains the named premise. -/
theorem modeled_cookie_total_failure_128
    {Ω : Type*} [MeasurableSpace Ω]
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (runs : Ω → Fin 17 → Fin
      (RC4Budget.sampleBudget 2608348203 RC4ReferenceCounts.sampleCount 150) →
      RC4Core.Key)
    (cookie : Fin 30 → Byte)
    (separated : RC4ReferenceCalibration.referenceSeparated
      RC4ReferenceCalibration.uniformKeyPopulation)
    (run_independent : ∀ run,
      iIndepFun (RC4SampledRecovery.runKey runs run) μ)
    (run_measurable : ∀ run, ∀ i <
        RC4Budget.sampleBudget 2608348203 RC4ReferenceCounts.sampleCount 150,
      Measurable (RC4SampledRecovery.runKey runs run i))
    (run_uniform : ∀ run, ∀ i <
        RC4Budget.sampleBudget 2608348203 RC4ReferenceCounts.sampleCount 150,
      ∀ key : RC4Core.Key,
      μ.real {outcome |
        RC4SampledRecovery.runKey runs run i outcome = key} =
          1 / (Fintype.card RC4Core.Key : ℝ)) :
    μ.real {outcome |
      modeledOutput (modeledCounts (runs outcome) cookie)
        (RC4Budget.sampleBudget 2608348203 RC4ReferenceCounts.sampleCount 150 *
          2608348203 / (2 * RC4ReferenceCounts.sampleCount)) ≠ some cookie} ≤
      (2 : ℝ) ^ (-128 : ℤ) := by
  have hmode := modeled_17_run_mode_failure_128 μ runs cookie separated
    run_independent run_measurable run_uniform
  exact (measureReal_mono (by
    intro outcome failed
    let counts := modeledCounts (runs outcome) cookie
    let margin :=
      RC4Budget.sampleBudget 2608348203 RC4ReferenceCounts.sampleCount 150 *
        2608348203 / (2 * RC4ReferenceCounts.sampleCount)
    by_cases certified : RC4Estimator.certificateBool counts margin = true
    · right
      refine ⟨certified, ?_⟩
      by_contra no_wrong
      have all_correct (slot : Fin 32) :
          RC4Estimator.winner (counts slot) = target cookie slot := by
        by_contra different
        exact no_wrong ⟨slot, different⟩
      exact failed (modeled_output_correct_of_all_target_modes
        counts cookie margin certified all_correct)
    · left
      cases hvalue : RC4Estimator.certificateBool counts margin <;>
        simp_all)
    (by finiteness)).trans hmode

end Cryptopals.RC4ModeHost
