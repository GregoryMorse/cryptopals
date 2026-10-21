import RC4BernoulliMGF

/-! Variance-aware fresh-reference calibration for the two 256-bin RC4
    keystream distributions. The population bin cap is an explicit premise
    until the published table's relation to the exact key law is proved. -/
namespace Cryptopals.RC4BernoulliCalibration

open MeasureTheory ProbabilityTheory
open Cryptopals.RC4ReferenceCounts

abbrev Byte := Fin 256

def binCount {n : Nat} (samples : Fin n → Byte) (value : Byte) : Nat :=
  ((Finset.univ : Finset (Fin n)).filter fun index => samples index = value).card

theorem bin_count_total {n : Nat} (samples : Fin n → Byte) :
    (∑ value : Byte, binCount samples value) = n := by
  classical
  simpa [binCount] using
    (Finset.sum_card_fiberwise_eq_card_filter
      (Finset.univ : Finset (Fin n)) (Finset.univ : Finset Byte)
      samples)

theorem indicator_sum_eq_bin_count {n : Nat}
    (samples : Fin n → Byte) (value : Byte) :
    (∑ index : Fin n,
      RC4BinConcentration.binIndicator value (samples index)) =
        (binCount samples value : ℝ) := by
  classical
  simp [binCount, RC4BinConcentration.binIndicator]

/-- The exact Chernoff tilt selected for the conservative population cap. -/
noncomputable def tilt : ℝ :=
  (8000000 : ℝ) / (2 * 143000000000)

theorem tilt_nonnegative : 0 ≤ tilt := by norm_num [tilt]
theorem tilt_small : |tilt| ≤ 1 := by norm_num [tilt]

theorem tilt_exponent :
    -tilt * 8000000 +
        sampleCount * RC4BernoulliTailBudget.populationCap * tilt ^ 2 =
      -((8000000 : ℝ) ^ 2 /
        (4 * sampleCount * RC4BernoulliTailBudget.populationCap)) := by
  norm_num [tilt, RC4BernoulliTailBudget.populationCap, sampleCount]

theorem one_bin_tail
    {Ω : Type*} [Fintype Ω] [MeasurableSpace Ω]
    [MeasurableSingletonClass Ω]
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (sample : Fin sampleCount → Ω → Byte) (value : Byte)
    (probability : ℝ)
    (probability_cap : probability ≤
      RC4BernoulliTailBudget.populationCap)
    (independent : iIndepFun sample μ)
    (measurable : ∀ index, Measurable (sample index))
    (single_law : ∀ index,
      μ.real {outcome | sample index outcome = value} = probability) :
    μ.real {outcome | (8000000 : ℝ) ≤
      |(binCount (fun index => sample index outcome) value : ℝ) -
        sampleCount * probability|} ≤
      2 * Real.exp
        (-((8000000 : ℝ) ^ 2 /
          (4 * sampleCount * RC4BernoulliTailBudget.populationCap))) := by
  have tail := RC4BernoulliMGF.independent_bin_two_sided_tail
    μ sample value probability RC4BernoulliTailBudget.populationCap
    tilt 8000000 tilt_nonnegative tilt_small probability_cap
    independent measurable single_law
  have sum_eq (outcome : Ω) :
      (∑ index : Fin sampleCount,
        (RC4BinConcentration.binIndicator value (sample index outcome) -
          probability)) =
        (binCount (fun index => sample index outcome) value : ℝ) -
          sampleCount * probability := by
    rw [Finset.sum_sub_distrib,
      indicator_sum_eq_bin_count]
    simp only [Finset.sum_const, Finset.card_fin, nsmul_eq_mul]
  have event_eq :
      {outcome | (8000000 : ℝ) ≤
        |(binCount (fun index => sample index outcome) value : ℝ) -
          sampleCount * probability|} =
      {outcome | (8000000 : ℝ) ≤
        |∑ index : Fin sampleCount,
          (RC4BinConcentration.binIndicator value (sample index outcome) -
            probability)|} := by
    ext outcome
    simp only [Set.mem_ofPred_eq, sum_eq]
  rw [tilt_exponent] at tail
  rw [event_eq]
  exact tail

/-- Two independent-within-position fresh 128-bit-key RC4 samples have
    at most `2^-130` probability of any of their 512 bins missing the
    eight-million-count radius, provided the exact per-bin law is below
    the stated population cap. Correlation between the two positions is
    permitted. -/
theorem fresh_reference_accuracy_measure_130
    {Ω : Type*} [Fintype Ω] [MeasurableSpace Ω]
    [MeasurableSingletonClass Ω]
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (sample : Fin 2 → Fin sampleCount → Ω → Byte)
    (p : Fin 2 → Byte → ℝ)
    (p_cap : ∀ position value,
      p position value ≤ RC4BernoulliTailBudget.populationCap)
    (independent : ∀ position, iIndepFun (sample position) μ)
    (measurable : ∀ position index,
      Measurable (sample position index))
    (single_law : ∀ position value index,
      μ.real {outcome | sample position index outcome = value} =
        p position value) :
    μ.real {outcome | ∃ position : Fin 2, ∃ value : Byte,
      (8000000 : ℝ) ≤
        |(binCount (fun index => sample position index outcome) value : ℝ) -
          sampleCount * p position value|} ≤
      (1 / 2 : ℝ) ^ 130 := by
  let bad : Fin 2 × Byte → Set Ω := fun index =>
    {outcome | (8000000 : ℝ) ≤
      |(binCount (fun i => sample index.1 i outcome) index.2 : ℝ) -
        sampleCount * p index.1 index.2|}
  have htail (index : Fin 2 × Byte) :
      μ.real (bad index) ≤
        2 * Real.exp
          (-((8000000 : ℝ) ^ 2 /
            (4 * sampleCount * RC4BernoulliTailBudget.populationCap))) := by
    exact one_bin_tail μ (sample index.1) index.2 (p index.1 index.2)
      (p_cap index.1 index.2) (independent index.1)
      (measurable index.1) (single_law index.1 index.2)
  have event_eq :
      {outcome | ∃ position : Fin 2, ∃ value : Byte,
        (8000000 : ℝ) ≤
          |(binCount (fun index => sample position index outcome) value : ℝ) -
            sampleCount * p position value|} =
        ⋃ index : Fin 2 × Byte, bad index := by
    ext outcome
    simp only [Set.mem_ofPred_eq, Set.mem_iUnion, bad]
    exact ⟨fun ⟨position, value, h⟩ => ⟨(position, value), h⟩,
      fun ⟨index, h⟩ => ⟨index.1, index.2, h⟩⟩
  rw [event_eq]
  calc
    μ.real (⋃ index : Fin 2 × Byte, bad index) ≤
        ∑ index : Fin 2 × Byte, μ.real (bad index) :=
      measureReal_iUnion_fintype_le bad
    _ ≤ ∑ _index : Fin 2 × Byte,
        2 * Real.exp
          (-((8000000 : ℝ) ^ 2 /
            (4 * sampleCount * RC4BernoulliTailBudget.populationCap))) := by
          apply Finset.sum_le_sum
          intro index _
          exact htail index
    _ = 1024 * Real.exp
          (-((8000000 : ℝ) ^ 2 /
            (4 * sampleCount * RC4BernoulliTailBudget.populationCap))) := by
          norm_num
          ring
    _ ≤ (1 / 2 : ℝ) ^ 130 :=
      RC4BernoulliTailBudget.eight_million_tail_budget_130

end Cryptopals.RC4BernoulliCalibration
