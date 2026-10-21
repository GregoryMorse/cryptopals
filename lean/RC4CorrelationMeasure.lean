import RC4BinConcentration
import RC4CorrelationJoint

/-! Measure-theoretic whole-cookie union bound for the exact two-sample
    correlation estimator. Fresh samples must be independent only within
    each histogram; positions may share an oracle query. -/
namespace Cryptopals.RC4CorrelationMeasure

open MeasureTheory ProbabilityTheory
open Cryptopals.RC4CorrelationJoint

abbrev Byte := Fin 256
abbrev Histogram := Byte → Nat
abbrev HistogramIndex := RC4CorrelationJoint.HistogramIndex

def countsAt (keyCounts : Ω → Fin 30 → Histogram)
    (calibrationCounts : Ω → Fin 2 → Histogram)
    (outcome : Ω) : HistogramIndex → Histogram
  | .inl position => keyCounts outcome position
  | .inr index => calibrationCounts outcome index

theorem empirical_eq_countsAt
    (keyCounts : Ω → Fin 30 → Histogram)
    (calibrationCounts : Ω → Fin 2 → Histogram)
    (n : Nat) (outcome : Ω) (index : HistogramIndex) (value : Byte) :
    empirical keyCounts calibrationCounts n outcome index value =
      (countsAt keyCounts calibrationCounts outcome index value : ℝ) / n := by
  cases index <;> rfl

theorem whole_cookie_wrong_measure_bound
    {Ω : Type*} [MeasurableSpace Ω]
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (keyCounts : Ω → Fin 30 → Histogram)
    (calibrationCounts : Ω → Fin 2 → Histogram)
    (p : Fin 2 → Byte → ℝ) (alignment : Fin 30 → Fin 2)
    (plaintext : Fin 30 → Byte) (n : Nat) (epsilon gap tail : ℝ)
    (n_positive : 0 < n)
    (calibration_sum : ∀ outcome index,
      (∑ value : Byte, calibrationCounts outcome index value) = n)
    (p_nonnegative : ∀ index value, 0 ≤ p index value)
    (p_normalized : ∀ index, (∑ value : Byte, p index value) = 1)
    (population_gap : ∀ index delta, delta ≠ 0 →
      gap ≤ RC4Correlation.populationScore (p index) 0 -
        RC4Correlation.populationScore (p index) delta)
    (large_gap : 4 * epsilon < gap)
    (bin_tail : ∀ index : HistogramIndex × Byte,
      μ.real {outcome | epsilon <
        |empirical keyCounts calibrationCounts n outcome index.1 index.2 -
          population p alignment index.1 index.2|} ≤ tail) :
    μ.real {outcome | wrongOutput keyCounts calibrationCounts alignment plaintext outcome} ≤
      8192 * tail := by
  let binEvent : HistogramIndex × Byte → Set Ω :=
    fun index => {outcome | epsilon <
      |empirical keyCounts calibrationCounts n outcome index.1 index.2 -
        population p alignment index.1 index.2|}
  calc
    μ.real {outcome | wrongOutput keyCounts calibrationCounts alignment plaintext outcome} ≤
        μ.real (⋃ index : HistogramIndex × Byte, binEvent index) := by
      refine measureReal_mono ?_ (by finiteness)
      intro outcome wrong
      obtain ⟨index, hit⟩ := wrong_output_implies_bad_bin keyCounts
        calibrationCounts p alignment plaintext n epsilon gap n_positive
        calibration_sum p_nonnegative p_normalized population_gap
        large_gap outcome wrong
      exact Set.mem_iUnion.mpr ⟨index, hit⟩
    _ ≤ ∑ index : HistogramIndex × Byte, μ.real (binEvent index) :=
      measureReal_iUnion_fintype_le binEvent
    _ ≤ ∑ _index : HistogramIndex × Byte, tail := by
      apply Finset.sum_le_sum
      intro index _
      exact bin_tail index
    _ = 8192 * tail := by norm_num [HistogramIndex]

/-- A single histogram's exact count loop inherits the sharp two-sided
    Hoeffding bound from independent fresh byte samples. -/
theorem sampled_bin_tail
    {Ω : Type*} [MeasurableSpace Ω]
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (keyCounts : Ω → Fin 30 → Histogram)
    (calibrationCounts : Ω → Fin 2 → Histogram)
    (p : Fin 2 → Byte → ℝ) (alignment : Fin 30 → Fin 2)
    (n : Nat) (epsilon : ℝ) (n_positive : 0 < n)
    (epsilon_nonnegative : 0 ≤ epsilon)
    (sample : HistogramIndex → Nat → Ω → Byte)
    (counts_eq : ∀ outcome index value,
      countsAt keyCounts calibrationCounts outcome index value =
        RC4BinConcentration.byteCountRange
          (fun i => sample index i outcome) n value)
    (independent : ∀ index, iIndepFun (sample index) μ)
    (measurable : ∀ index, ∀ i < n, Measurable (sample index i))
    (law : ∀ index, ∀ i < n, ∀ value,
      μ.real {outcome | sample index i outcome = value} =
        population p alignment index value)
    (index : HistogramIndex × Byte) :
    μ.real {outcome | epsilon <
      |empirical keyCounts calibrationCounts n outcome index.1 index.2 -
        population p alignment index.1 index.2|} ≤
      2 * Real.exp (-2 * n * epsilon ^ 2) := by
  have htail := RC4BinConcentration.fresh_byte_bin_frequency_tail
    μ (sample index.1) index.2 n
    (population p alignment index.1 index.2) epsilon n_positive
    epsilon_nonnegative (independent index.1) (measurable index.1)
    (fun i hi => law index.1 i hi index.2)
  have included :
      {outcome | epsilon <
        |empirical keyCounts calibrationCounts n outcome index.1 index.2 -
          population p alignment index.1 index.2|} ⊆
        {outcome | epsilon ≤
          |(RC4BinConcentration.byteCountRange
            (fun i => sample index.1 i outcome) n index.2 : ℝ) / n -
            population p alignment index.1 index.2|} := by
    intro outcome too_far
    simp only [Set.mem_ofPred_eq] at too_far ⊢
    rw [empirical_eq_countsAt] at too_far
    rw [counts_eq] at too_far
    exact le_of_lt too_far
  exact (measureReal_mono included (by finiteness)).trans htail

/-- False certification is bounded by bin concentration without a population
    gap. Failure to obtain a certificate is a separate exhaustion event. -/
theorem false_certificate_measure_bound
    {Ω : Type*} [MeasurableSpace Ω]
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (keyCounts : Ω → Fin 30 → Histogram)
    (calibrationCounts : Ω → Fin 2 → Histogram)
    (p : Fin 2 → Byte → ℝ) (alignment : Fin 30 → Fin 2)
    (selected : Ω → Fin 30 → Byte) (plaintext : Fin 30 → Byte)
    (n : Nat) (epsilon tail : ℝ) (n_positive : 0 < n)
    (calibration_sum : ∀ outcome index,
      (∑ value : Byte, calibrationCounts outcome index value) = n)
    (p_nonnegative : ∀ index value, 0 ≤ p index value)
    (p_normalized : ∀ index, (∑ value : Byte, p index value) = 1)
    (bin_tail : ∀ index : HistogramIndex × Byte,
      μ.real {outcome | epsilon <
        |empirical keyCounts calibrationCounts n outcome index.1 index.2 -
          population p alignment index.1 index.2|} ≤ tail) :
    μ.real {outcome | certifiedOutput keyCounts calibrationCounts alignment
        selected plaintext n epsilon outcome ∧
      ∃ position, selected outcome position ≠ plaintext position} ≤
      8192 * tail := by
  let binEvent : HistogramIndex × Byte → Set Ω :=
    fun index => {outcome | epsilon <
      |empirical keyCounts calibrationCounts n outcome index.1 index.2 -
        population p alignment index.1 index.2|}
  calc
    μ.real {outcome | certifiedOutput keyCounts calibrationCounts alignment
        selected plaintext n epsilon outcome ∧
      ∃ position, selected outcome position ≠ plaintext position} ≤
        μ.real (⋃ index : HistogramIndex × Byte, binEvent index) := by
      refine measureReal_mono ?_ (by finiteness)
      intro outcome ⟨certified, wrong⟩
      obtain ⟨index, hit⟩ := certified_wrong_implies_bad_bin keyCounts
        calibrationCounts p alignment selected plaintext n epsilon n_positive
        calibration_sum p_nonnegative p_normalized outcome certified wrong
      exact Set.mem_iUnion.mpr ⟨index, hit⟩
    _ ≤ ∑ index : HistogramIndex × Byte, μ.real (binEvent index) :=
      measureReal_iUnion_fintype_le binEvent
    _ ≤ ∑ _index : HistogramIndex × Byte, tail := by
      apply Finset.sum_le_sum
      intro index _
      exact bin_tail index
    _ = 8192 * tail := by norm_num [HistogramIndex]

theorem bad_bin_measure_bound
    {Ω : Type*} [MeasurableSpace Ω]
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (keyCounts : Ω → Fin 30 → Histogram)
    (calibrationCounts : Ω → Fin 2 → Histogram)
    (p : Fin 2 → Byte → ℝ) (alignment : Fin 30 → Fin 2)
    (n : Nat) (epsilon tail : ℝ)
    (bin_tail : ∀ index : HistogramIndex × Byte,
      μ.real {outcome | epsilon <
        |empirical keyCounts calibrationCounts n outcome index.1 index.2 -
          population p alignment index.1 index.2|} ≤ tail) :
    μ.real {outcome | badBin keyCounts calibrationCounts p alignment n epsilon outcome} ≤
      8192 * tail := by
  let binEvent : HistogramIndex × Byte → Set Ω :=
    fun index => {outcome | epsilon <
      |empirical keyCounts calibrationCounts n outcome index.1 index.2 -
        population p alignment index.1 index.2|}
  have event_eq :
      {outcome | badBin keyCounts calibrationCounts p alignment n epsilon outcome} =
        ⋃ index : HistogramIndex × Byte, binEvent index := by
    ext outcome
    simp only [Set.mem_ofPred_eq, badBin, Set.mem_iUnion]
    rfl
  rw [event_eq]
  calc
    μ.real (⋃ index : HistogramIndex × Byte, binEvent index) ≤
        ∑ index : HistogramIndex × Byte, μ.real (binEvent index) :=
      measureReal_iUnion_fintype_le binEvent
    _ ≤ ∑ _index : HistogramIndex × Byte, tail := by
      apply Finset.sum_le_sum
      intro index _
      exact bin_tail index
    _ = 8192 * tail := by norm_num [HistogramIndex]

theorem sampled_false_certificate_measure_128
    {Ω : Type*} [MeasurableSpace Ω]
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (keyCounts : Ω → Fin 30 → Histogram)
    (calibrationCounts : Ω → Fin 2 → Histogram)
    (p : Fin 2 → Byte → ℝ) (alignment : Fin 30 → Fin 2)
    (selected : Ω → Fin 30 → Byte) (plaintext : Fin 30 → Byte)
    (n : Nat) (epsilon : ℝ)
    (n_positive : 0 < n) (epsilon_nonnegative : 0 ≤ epsilon)
    (calibration_sum : ∀ outcome index,
      (∑ value : Byte, calibrationCounts outcome index value) = n)
    (p_nonnegative : ∀ index value, 0 ≤ p index value)
    (p_normalized : ∀ index, (∑ value : Byte, p index value) = 1)
    (sample : HistogramIndex → Nat → Ω → Byte)
    (counts_eq : ∀ outcome index value,
      countsAt keyCounts calibrationCounts outcome index value =
        RC4BinConcentration.byteCountRange
          (fun i => sample index i outcome) n value)
    (independent : ∀ index, iIndepFun (sample index) μ)
    (measurable : ∀ index, ∀ i < n, Measurable (sample index i))
    (law : ∀ index, ∀ i < n, ∀ value,
      μ.real {outcome | sample index i outcome = value} =
        population p alignment index value)
    (budget : 8192 * (2 * Real.exp (-2 * n * epsilon ^ 2)) ≤
      (2 : ℝ) ^ (-128 : ℤ)) :
    μ.real {outcome | certifiedOutput keyCounts calibrationCounts alignment
        selected plaintext n epsilon outcome ∧
      ∃ position, selected outcome position ≠ plaintext position} ≤
      (2 : ℝ) ^ (-128 : ℤ) := by
  exact (false_certificate_measure_bound μ keyCounts calibrationCounts p
    alignment selected plaintext n epsilon
    (2 * Real.exp (-2 * n * epsilon ^ 2)) n_positive calibration_sum
    p_nonnegative p_normalized
    (sampled_bin_tail μ keyCounts calibrationCounts p alignment n epsilon
      n_positive epsilon_nonnegative sample counts_eq independent measurable law)).trans
    budget

theorem sampled_bad_bin_measure_128
    {Ω : Type*} [MeasurableSpace Ω]
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (keyCounts : Ω → Fin 30 → Histogram)
    (calibrationCounts : Ω → Fin 2 → Histogram)
    (p : Fin 2 → Byte → ℝ) (alignment : Fin 30 → Fin 2)
    (n : Nat) (epsilon : ℝ)
    (n_positive : 0 < n) (epsilon_nonnegative : 0 ≤ epsilon)
    (sample : HistogramIndex → Nat → Ω → Byte)
    (counts_eq : ∀ outcome index value,
      countsAt keyCounts calibrationCounts outcome index value =
        RC4BinConcentration.byteCountRange
          (fun i => sample index i outcome) n value)
    (independent : ∀ index, iIndepFun (sample index) μ)
    (measurable : ∀ index, ∀ i < n, Measurable (sample index i))
    (law : ∀ index, ∀ i < n, ∀ value,
      μ.real {outcome | sample index i outcome = value} =
        population p alignment index value)
    (budget : 8192 * (2 * Real.exp (-2 * n * epsilon ^ 2)) ≤
      (2 : ℝ) ^ (-128 : ℤ)) :
    μ.real {outcome | badBin keyCounts calibrationCounts p alignment
      n epsilon outcome} ≤ (2 : ℝ) ^ (-128 : ℤ) := by
  exact (bad_bin_measure_bound μ keyCounts calibrationCounts p alignment n epsilon
    (2 * Real.exp (-2 * n * epsilon ^ 2))
    (sampled_bin_tail μ keyCounts calibrationCounts p alignment n epsilon
      n_positive epsilon_nonnegative sample counts_eq independent measurable law)).trans
    budget

/-- Conditional `2^-128` bound for all 30 bytes. It uses the proved
    two-sided bin tail and only per-histogram fresh-sample independence. -/
theorem sampled_cookie_wrong_measure_128
    {Ω : Type*} [MeasurableSpace Ω]
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (keyCounts : Ω → Fin 30 → Histogram)
    (calibrationCounts : Ω → Fin 2 → Histogram)
    (p : Fin 2 → Byte → ℝ) (alignment : Fin 30 → Fin 2)
    (plaintext : Fin 30 → Byte) (n : Nat) (epsilon gap : ℝ)
    (n_positive : 0 < n) (epsilon_nonnegative : 0 ≤ epsilon)
    (calibration_sum : ∀ outcome index,
      (∑ value : Byte, calibrationCounts outcome index value) = n)
    (p_nonnegative : ∀ index value, 0 ≤ p index value)
    (p_normalized : ∀ index, (∑ value : Byte, p index value) = 1)
    (population_gap : ∀ index delta, delta ≠ 0 →
      gap ≤ RC4Correlation.populationScore (p index) 0 -
        RC4Correlation.populationScore (p index) delta)
    (large_gap : 4 * epsilon < gap)
    (sample : HistogramIndex → Nat → Ω → Byte)
    (counts_eq : ∀ outcome index value,
      countsAt keyCounts calibrationCounts outcome index value =
        RC4BinConcentration.byteCountRange
          (fun i => sample index i outcome) n value)
    (independent : ∀ index, iIndepFun (sample index) μ)
    (measurable : ∀ index, ∀ i < n, Measurable (sample index i))
    (law : ∀ index, ∀ i < n, ∀ value,
      μ.real {outcome | sample index i outcome = value} =
        population p alignment index value)
    (budget : 8192 * (2 * Real.exp (-2 * n * epsilon ^ 2)) ≤
      (2 : ℝ) ^ (-128 : ℤ)) :
    μ.real {outcome | wrongOutput keyCounts calibrationCounts alignment plaintext outcome} ≤
      (2 : ℝ) ^ (-128 : ℤ) := by
  exact (whole_cookie_wrong_measure_bound μ keyCounts calibrationCounts p
    alignment plaintext n epsilon gap
    (2 * Real.exp (-2 * n * epsilon ^ 2)) n_positive calibration_sum
    p_nonnegative p_normalized population_gap large_gap
    (sampled_bin_tail μ keyCounts calibrationCounts p alignment n epsilon
      n_positive epsilon_nonnegative sample counts_eq independent measurable law)).trans
    budget

end Cryptopals.RC4CorrelationMeasure
