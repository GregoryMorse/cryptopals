import RC4CountRangeBridge
import RC4UniformJoint
import RC4UniformKeyMeasure
import RC4CorrelationBudget

/-! The 17-run RC4 correlation attack connected to the sharp one-bin tail.
    Its remaining premises are fresh-key independence, the actual uniform
    byte law, a quantitative z16/z32 gap, and a numerical sample budget. -/
namespace Cryptopals.RC4SampledRecovery

open MeasureTheory ProbabilityTheory

abbrev Byte := Fin 256
abbrev Key := RC4Core.Key
abbrev HistogramIndex := RC4CorrelationJoint.HistogramIndex

def sampledByte {Ω : Type*} {n : Nat}
    (runs : Ω → Fin 17 → Fin n → Key)
    (index : HistogramIndex) (i : Nat) (outcome : Ω) : Byte :=
  RC4CountRangeBridge.extend
    (RC4CountRangeBridge.sampleBytes (runs outcome) index) i

def runKey {Ω : Type*} {n : Nat}
    (runs : Ω → Fin 17 → Fin n → Key)
    (run : Fin 17) (i : Nat) (outcome : Ω) : Key :=
  if below : i < n then runs outcome run ⟨i, below⟩ else fun _ => 0

theorem sampled_byte_independent_of_run_keys
    {Ω : Type*} [MeasurableSpace Ω]
    (μ : Measure Ω) (runs : Ω → Fin 17 → Fin n → Key)
    (run_independent : ∀ run, iIndepFun (runKey runs run) μ)
    (index : HistogramIndex) :
    iIndepFun (sampledByte runs index) μ := by
  let transform : Nat → Key → Byte := fun i key =>
    if i < n then RC4Core.keyByte key (RC4CountRangeBridge.streamAt index) else 0
  have composed : sampledByte runs index =
      fun i outcome => transform i
        (runKey runs (RC4CountRangeBridge.runAt index) i outcome) := by
    funext i outcome
    by_cases below : i < n
    · simp [sampledByte, RC4CountRangeBridge.extend,
        RC4CountRangeBridge.sampleBytes, RC4CountRangeBridge.keys_at_run,
        runKey, transform, below]
    · simp [sampledByte, RC4CountRangeBridge.extend,
        runKey, transform, below]
  rw [composed]
  simpa only [Function.comp_def] using
    (run_independent (RC4CountRangeBridge.runAt index)).comp
      transform (fun _ => measurable_of_finite _)

theorem sampled_byte_law_of_uniform_run_keys
    {Ω : Type*} [MeasurableSpace Ω]
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (runs : Ω → Fin 17 → Fin n → Key)
    (run_measurable : ∀ run, ∀ i < n, Measurable (runKey runs run i))
    (run_uniform : ∀ run, ∀ i < n, ∀ key : Key,
      μ.real {outcome | runKey runs run i outcome = key} =
        1 / (Fintype.card Key : ℝ))
    (index : HistogramIndex) (i : Nat) (i_below : i < n) (value : Byte) :
    μ.real {outcome | sampledByte runs index i outcome = value} =
      RC4CorrelationJoint.population RC4UniformJoint.distribution
        RC4SampleHist.alignment index value := by
  have sample_eq (outcome : Ω) :
      sampledByte runs index i outcome =
        RC4Core.keyByte
          (runKey runs (RC4CountRangeBridge.runAt index) i outcome)
          (RC4CountRangeBridge.streamAt index) := by
    simp [sampledByte, RC4CountRangeBridge.extend,
      RC4CountRangeBridge.sampleBytes, RC4CountRangeBridge.keys_at_run,
      runKey, i_below]
  have event_eq :
      {outcome | sampledByte runs index i outcome = value} =
        {outcome | RC4Core.keyByte
          (runKey runs (RC4CountRangeBridge.runAt index) i outcome)
          (RC4CountRangeBridge.streamAt index) = value} := by
    ext outcome
    simp only [Set.mem_ofPred_eq, sample_eq]
  rw [event_eq]
  have h := RC4UniformKeyMeasure.key_byte_law_of_uniform_key
    μ (runKey runs (RC4CountRangeBridge.runAt index) i)
    (run_measurable (RC4CountRangeBridge.runAt index) i i_below)
    (run_uniform (RC4CountRangeBridge.runAt index) i i_below)
    (RC4CountRangeBridge.streamAt index) value
  cases index with
  | inl position =>
      simpa only [RC4CorrelationJoint.population, RC4UniformJoint.distribution,
        RC4UniformJoint.streamPosition, RC4CountRangeBridge.streamAt,
        RC4SampleHist.alignment_stream_index position] using h
  | inr calibration =>
      simpa only [RC4CorrelationJoint.population, RC4UniformJoint.distribution,
        RC4UniformJoint.streamPosition, RC4CountRangeBridge.streamAt] using h

/-- Conditional whole-cookie result with the exact host-aligned integer
    histograms and the true uniform-key RC4 byte distribution. -/
theorem uniform_17_run_wrong_measure_128
    {Ω : Type*} [MeasurableSpace Ω]
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (runs : Ω → Fin 17 → Fin n → Key) (cookie : Fin 30 → Byte)
    (epsilon gap : ℝ) (n_positive : 0 < n) (epsilon_nonnegative : 0 ≤ epsilon)
    (population_gap : ∀ index delta, delta ≠ 0 →
      gap ≤ RC4Correlation.populationScore (RC4UniformJoint.distribution index) 0 -
        RC4Correlation.populationScore (RC4UniformJoint.distribution index) delta)
    (large_gap : 4 * epsilon < gap)
    (run_independent : ∀ run, iIndepFun (runKey runs run) μ)
    (run_measurable : ∀ run, ∀ i < n, Measurable (runKey runs run i))
    (run_uniform : ∀ run, ∀ i < n, ∀ key : Key,
      μ.real {outcome | runKey runs run i outcome = key} =
        1 / (Fintype.card Key : ℝ))
    (budget : 8192 * (2 * Real.exp (-2 * n * epsilon ^ 2)) ≤
      (2 : ℝ) ^ (-128 : ℤ)) :
    μ.real {outcome | RC4UniformJoint.wrongCookie (runs outcome) cookie} ≤
      (2 : ℝ) ^ (-128 : ℤ) := by
  have h := RC4CorrelationMeasure.sampled_cookie_wrong_measure_128
    μ
    (fun outcome position => RC4SampleHist.cookieCounts (runs outcome) position)
    (fun outcome index => RC4SampleHist.calibrationCounts (runs outcome) index)
    RC4UniformJoint.distribution RC4SampleHist.alignment cookie
    n epsilon gap n_positive epsilon_nonnegative
    (by intro outcome index; exact RC4SampleHist.calibration_counts_sum (runs outcome) index)
    RC4UniformJoint.distribution_nonnegative
    RC4UniformJoint.distribution_normalized
    population_gap large_gap (sampledByte runs)
    (by intro outcome index value
        exact RC4CountRangeBridge.modeled_counts_eq_range runs outcome index value)
    (sampled_byte_independent_of_run_keys μ runs run_independent)
    (by
      intro index i hi
      have h := run_measurable (RC4CountRangeBridge.runAt index) i hi
      have sampled_eq : sampledByte runs index i =
          fun outcome => RC4Core.keyByte
            (runKey runs (RC4CountRangeBridge.runAt index) i outcome)
            (RC4CountRangeBridge.streamAt index) := by
        funext outcome
        simp [sampledByte, RC4CountRangeBridge.extend,
          RC4CountRangeBridge.sampleBytes, RC4CountRangeBridge.keys_at_run,
          runKey, hi]
      rw [sampled_eq]
      have byte_measurable : Measurable
          (fun key : Key => RC4Core.keyByte key (RC4CountRangeBridge.streamAt index)) :=
        measurable_of_finite _
      exact byte_measurable.comp h)
    (sampled_byte_law_of_uniform_run_keys μ runs run_measurable run_uniform)
    budget
  simpa only [RC4UniformJoint.wrong_cookie_eq_joint_wrong] using h

/-- A 17-run uniform-key sampler can falsely certify a 30-byte cookie with
    probability at most `2^-128`, regardless of whether its true RC4 bias
    is large enough for a finite run to obtain that certificate. -/
theorem uniform_17_run_false_certificate_128
    {Ω : Type*} [MeasurableSpace Ω]
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (runs : Ω → Fin 17 → Fin n → Key) (cookie : Fin 30 → Byte)
    (selected : Ω → Fin 30 → Byte) (epsilon : ℝ)
    (n_positive : 0 < n) (epsilon_nonnegative : 0 ≤ epsilon)
    (run_independent : ∀ run, iIndepFun (runKey runs run) μ)
    (run_measurable : ∀ run, ∀ i < n, Measurable (runKey runs run i))
    (run_uniform : ∀ run, ∀ i < n, ∀ key : Key,
      μ.real {outcome | runKey runs run i outcome = key} =
        1 / (Fintype.card Key : ℝ))
    (budget : 8192 * (2 * Real.exp (-2 * n * epsilon ^ 2)) ≤
      (2 : ℝ) ^ (-128 : ℤ)) :
    μ.real {outcome |
      RC4CorrelationJoint.certifiedOutput
        (fun outcome position => RC4SampleHist.cookieCounts (runs outcome) position)
        (fun outcome index => RC4SampleHist.calibrationCounts (runs outcome) index)
        RC4SampleHist.alignment selected cookie n epsilon outcome ∧
      ∃ position, selected outcome position ≠ cookie position} ≤
      (2 : ℝ) ^ (-128 : ℤ) := by
  exact RC4CorrelationMeasure.sampled_false_certificate_measure_128
    μ
    (fun outcome position => RC4SampleHist.cookieCounts (runs outcome) position)
    (fun outcome index => RC4SampleHist.calibrationCounts (runs outcome) index)
    RC4UniformJoint.distribution RC4SampleHist.alignment selected cookie
    n epsilon n_positive epsilon_nonnegative
    (by intro outcome index; exact RC4SampleHist.calibration_counts_sum (runs outcome) index)
    RC4UniformJoint.distribution_nonnegative
    RC4UniformJoint.distribution_normalized
    (sampledByte runs)
    (by intro outcome index value
        exact RC4CountRangeBridge.modeled_counts_eq_range runs outcome index value)
    (sampled_byte_independent_of_run_keys μ runs run_independent)
    (by
      intro index i hi
      have h := run_measurable (RC4CountRangeBridge.runAt index) i hi
      have sampled_eq : sampledByte runs index i =
          fun outcome => RC4Core.keyByte
            (runKey runs (RC4CountRangeBridge.runAt index) i outcome)
            (RC4CountRangeBridge.streamAt index) := by
        funext outcome
        simp [sampledByte, RC4CountRangeBridge.extend,
          RC4CountRangeBridge.sampleBytes, RC4CountRangeBridge.keys_at_run,
          runKey, hi]
      rw [sampled_eq]
      have byte_measurable : Measurable
          (fun key : Key => RC4Core.keyByte key (RC4CountRangeBridge.streamAt index)) :=
        measurable_of_finite _
      exact byte_measurable.comp h)
    (sampled_byte_law_of_uniform_run_keys μ runs run_measurable run_uniform)
    budget

/-- The exact rational integer guard used by Python and C# supplies the
    false-certificate budget for the actual 17-run uniform-key model. -/
theorem uniform_17_run_false_certificate_rational_128
    {Ω : Type*} [MeasurableSpace Ω]
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (runs : Ω → Fin 17 → Fin n → Key) (cookie : Fin 30 → Byte)
    (selected : Ω → Fin 30 → Byte) (numerator denominator : Nat)
    (n_positive : 0 < n) (denominator_positive : 0 < denominator)
    (radius_guard : 71 * denominator ^ 2 ≤ n * numerator ^ 2)
    (run_independent : ∀ run, iIndepFun (runKey runs run) μ)
    (run_measurable : ∀ run, ∀ i < n, Measurable (runKey runs run i))
    (run_uniform : ∀ run, ∀ i < n, ∀ key : Key,
      μ.real {outcome | runKey runs run i outcome = key} =
        1 / (Fintype.card Key : ℝ)) :
    μ.real {outcome |
      RC4CorrelationJoint.certifiedOutput
        (fun outcome position => RC4SampleHist.cookieCounts (runs outcome) position)
        (fun outcome index => RC4SampleHist.calibrationCounts (runs outcome) index)
        RC4SampleHist.alignment selected cookie n
          ((numerator : ℝ) / denominator) outcome ∧
      ∃ position, selected outcome position ≠ cookie position} ≤
      (2 : ℝ) ^ (-128 : ℤ) := by
  exact uniform_17_run_false_certificate_128 μ runs cookie selected
    ((numerator : ℝ) / denominator) n_positive (by positivity)
    run_independent run_measurable run_uniform
    (RC4CorrelationBudget.rational_radius_budget_128 n numerator denominator
      denominator_positive radius_guard)

/-- The single bad-bin event controls both a wrong output and failure to
    certify; its bound must not be counted twice. -/
theorem uniform_17_run_bad_bin_rational_128
    {Ω : Type*} [MeasurableSpace Ω]
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (runs : Ω → Fin 17 → Fin n → Key)
    (numerator denominator : Nat)
    (n_positive : 0 < n) (denominator_positive : 0 < denominator)
    (radius_guard : 71 * denominator ^ 2 ≤ n * numerator ^ 2)
    (run_independent : ∀ run, iIndepFun (runKey runs run) μ)
    (run_measurable : ∀ run, ∀ i < n, Measurable (runKey runs run i))
    (run_uniform : ∀ run, ∀ i < n, ∀ key : Key,
      μ.real {outcome | runKey runs run i outcome = key} =
        1 / (Fintype.card Key : ℝ)) :
    μ.real {outcome | RC4CorrelationJoint.badBin
      (fun outcome position => RC4SampleHist.cookieCounts (runs outcome) position)
      (fun outcome index => RC4SampleHist.calibrationCounts (runs outcome) index)
      RC4UniformJoint.distribution RC4SampleHist.alignment n
      ((numerator : ℝ) / denominator) outcome} ≤
      (2 : ℝ) ^ (-128 : ℤ) := by
  exact RC4CorrelationMeasure.sampled_bad_bin_measure_128
    μ
    (fun outcome position => RC4SampleHist.cookieCounts (runs outcome) position)
    (fun outcome index => RC4SampleHist.calibrationCounts (runs outcome) index)
    RC4UniformJoint.distribution RC4SampleHist.alignment n
    ((numerator : ℝ) / denominator) n_positive (by positivity)
    (sampledByte runs)
    (by intro outcome index value
        exact RC4CountRangeBridge.modeled_counts_eq_range runs outcome index value)
    (sampled_byte_independent_of_run_keys μ runs run_independent)
    (by
      intro index i hi
      have h := run_measurable (RC4CountRangeBridge.runAt index) i hi
      have sampled_eq : sampledByte runs index i =
          fun outcome => RC4Core.keyByte
            (runKey runs (RC4CountRangeBridge.runAt index) i outcome)
            (RC4CountRangeBridge.streamAt index) := by
        funext outcome
        simp [sampledByte, RC4CountRangeBridge.extend,
          RC4CountRangeBridge.sampleBytes, RC4CountRangeBridge.keys_at_run,
          runKey, hi]
      rw [sampled_eq]
      have byte_measurable : Measurable
          (fun key : Key => RC4Core.keyByte key (RC4CountRangeBridge.streamAt index)) :=
        measurable_of_finite _
      exact byte_measurable.comp h)
    (sampled_byte_law_of_uniform_run_keys μ runs run_measurable run_uniform)
    (RC4CorrelationBudget.rational_radius_budget_128 n numerator denominator
      denominator_positive radius_guard)

/-- A concrete sufficient sample inequality discharges the exponential
    union budget when epsilon is one eighth of the population gap. -/
theorem uniform_17_run_gap_budget_128
    {Ω : Type*} [MeasurableSpace Ω]
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (runs : Ω → Fin 17 → Fin n → Key) (cookie : Fin 30 → Byte)
    (gap : ℝ) (gap_positive : 0 < gap) (n_positive : 0 < n)
    (population_gap : ∀ index delta, delta ≠ 0 →
      gap ≤ RC4Correlation.populationScore (RC4UniformJoint.distribution index) 0 -
        RC4Correlation.populationScore (RC4UniformJoint.distribution index) delta)
    (run_independent : ∀ run, iIndepFun (runKey runs run) μ)
    (run_measurable : ∀ run, ∀ i < n, Measurable (runKey runs run i))
    (run_uniform : ∀ run, ∀ i < n, ∀ key : Key,
      μ.real {outcome | runKey runs run i outcome = key} =
        1 / (Fintype.card Key : ℝ))
    (sample_budget : (142 : ℝ) ≤ n * gap ^ 2 / 32) :
    μ.real {outcome | RC4UniformJoint.wrongCookie (runs outcome) cookie} ≤
      (2 : ℝ) ^ (-128 : ℤ) := by
  exact uniform_17_run_wrong_measure_128 μ runs cookie (gap / 8) gap
    n_positive (by positivity) population_gap (by linarith)
    run_independent run_measurable run_uniform
    (RC4CorrelationBudget.sufficient_sample_budget n gap sample_budget)

/-- The exact rational gap premise yields a concrete integer sample count
    for each of the 17 runs, with no rounded logarithms or floating point. -/
theorem uniform_17_run_rational_gap_128
    {Ω : Type*} [MeasurableSpace Ω]
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (numerator denominator : Nat)
    (numerator_positive : 0 < numerator)
    (denominator_positive : 0 < denominator)
    (runs : Ω → Fin 17 →
      Fin (RC4CorrelationBudget.rationalSampleBudget numerator denominator) → Key)
    (cookie : Fin 30 → Byte)
    (population_gap : ∀ index delta, delta ≠ 0 →
      ((numerator : ℝ) / denominator) ≤
        RC4Correlation.populationScore (RC4UniformJoint.distribution index) 0 -
          RC4Correlation.populationScore (RC4UniformJoint.distribution index) delta)
    (run_independent : ∀ run, iIndepFun (runKey runs run) μ)
    (run_measurable : ∀ run,
      ∀ i < RC4CorrelationBudget.rationalSampleBudget numerator denominator,
        Measurable (runKey runs run i))
    (run_uniform : ∀ run,
      ∀ i < RC4CorrelationBudget.rationalSampleBudget numerator denominator,
        ∀ key : Key,
          μ.real {outcome | runKey runs run i outcome = key} =
            1 / (Fintype.card Key : ℝ)) :
    μ.real {outcome | RC4UniformJoint.wrongCookie (runs outcome) cookie} ≤
      (2 : ℝ) ^ (-128 : ℤ) := by
  have gap_positive : 0 < (numerator : ℝ) / denominator := by
    exact div_pos (Nat.cast_pos.mpr numerator_positive)
      (Nat.cast_pos.mpr denominator_positive)
  exact uniform_17_run_gap_budget_128 μ runs cookie
    ((numerator : ℝ) / denominator) gap_positive
    (by simp [RC4CorrelationBudget.rationalSampleBudget])
    population_gap run_independent run_measurable run_uniform
    (RC4CorrelationBudget.rational_sample_budget_sufficient numerator denominator
      numerator_positive denominator_positive)

end Cryptopals.RC4SampledRecovery
