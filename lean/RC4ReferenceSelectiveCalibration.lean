import RC4BernoulliCalibration

/-! A fresh calibration row can certify its own bin range without first
    assuming the historical RC4 table is accurate. The selective event
    bounds false acceptance; it does not bound rejection/exhaustion. -/
namespace Cryptopals.RC4ReferenceSelectiveCalibration

open MeasureTheory ProbabilityTheory
open Cryptopals.RC4ReferenceCounts

abbrev Byte := Fin 256

noncomputable def cap : ℝ := (150000000000 : ℝ) / sampleCount
noncomputable def smallTilt : ℝ := (8000000 : ℝ) / (2 * 150000000000)
noncomputable def largeTilt : ℝ := (7000000000 : ℝ) / (2 * sampleCount)

theorem small_tilt_nonnegative : 0 ≤ smallTilt := by norm_num [smallTilt]
theorem small_tilt_at_most_one : |smallTilt| ≤ 1 := by
  norm_num [smallTilt]
theorem large_tilt_nonnegative : 0 ≤ largeTilt := by
  norm_num [largeTilt, sampleCount]
theorem large_tilt_at_most_one : |largeTilt| ≤ 1 := by
  norm_num [largeTilt, sampleCount]

theorem small_exponent_le :
    -smallTilt * 8000000 + sampleCount * cap * smallTilt ^ 2 ≤
      -(106 : ℝ) := by
  norm_num [smallTilt, cap, sampleCount]

theorem large_exponent_le :
    -largeTilt * 7000000000 + sampleCount * largeTilt ^ 2 ≤
      -(106 : ℝ) := by
  norm_num [largeTilt, sampleCount]

theorem selective_union_budget_130 :
    1536 * Real.exp (-(106 : ℝ)) ≤ (1 / 2 : ℝ) ^ 130 := by
  have power : Real.exp (-(106 : ℝ)) =
      Real.exp (-1) ^ (106 : Nat) := by
    simpa using Real.exp_nat_mul (-1) 106
  calc
    1536 * Real.exp (-(106 : ℝ)) =
        1536 * Real.exp (-1) ^ (106 : Nat) := by rw [power]
    _ ≤ 1536 * (3 / 8 : ℝ) ^ (106 : Nat) := by
      gcongr
      exact RC4BernoulliTailBudget.exp_neg_one_le_three_eighths
    _ ≤ (1 / 2 : ℝ) ^ 130 := by norm_num

private theorem centered_count_eq
    {n : Nat} (samples : Fin n → Byte) (value : Byte)
    (probability : ℝ) :
    (∑ index : Fin n,
      (RC4BinConcentration.binIndicator value (samples index) -
        probability)) =
      (RC4BernoulliCalibration.binCount samples value : ℝ) -
        n * probability := by
  rw [Finset.sum_sub_distrib,
    RC4BernoulliCalibration.indicator_sum_eq_bin_count]
  simp only [Finset.sum_const, Finset.card_fin, nsmul_eq_mul]

private theorem reverse_centered_count_eq
    {n : Nat} (samples : Fin n → Byte) (value : Byte)
    (probability : ℝ) :
    (∑ index : Fin n,
      (probability -
        RC4BinConcentration.binIndicator value (samples index))) =
      n * probability -
        (RC4BernoulliCalibration.binCount samples value : ℝ) := by
  rw [Finset.sum_sub_distrib,
    RC4BernoulliCalibration.indicator_sum_eq_bin_count]
  simp only [Finset.sum_const, Finset.card_fin, nsmul_eq_mul]

/-- False acceptance of one empirical bin is tiny for every possible
    underlying byte law. When its population probability is small, use
    the variance-aware tail; otherwise a low observed count is itself an
    enormous lower-tail deviation. -/
theorem one_bin_selective_false_acceptance
    {Ω : Type*} [Fintype Ω] [MeasurableSpace Ω]
    [MeasurableSingletonClass Ω]
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (sample : Fin sampleCount → Ω → Byte) (value : Byte)
    (probability : ℝ) (probability_at_most_one : probability ≤ 1)
    (independent : iIndepFun sample μ)
    (measurable : ∀ index, Measurable (sample index))
    (single_law : ∀ index,
      μ.real {outcome | sample index outcome = value} = probability) :
    μ.real {outcome |
      (RC4BernoulliCalibration.binCount
        (fun index => sample index outcome) value : ℝ) ≤
          143000000000 ∧
      (8000000 : ℝ) ≤
        |(RC4BernoulliCalibration.binCount
            (fun index => sample index outcome) value : ℝ) -
          sampleCount * probability|} ≤
      3 * Real.exp (-(106 : ℝ)) := by
  by_cases small : probability ≤ cap
  · have tail := RC4BernoulliMGF.independent_bin_two_sided_tail
      μ sample value probability cap smallTilt 8000000
      small_tilt_nonnegative small_tilt_at_most_one small
      independent measurable single_law
    have event_subset :
        {outcome | (RC4BernoulliCalibration.binCount
            (fun index => sample index outcome) value : ℝ) ≤
              143000000000 ∧
          (8000000 : ℝ) ≤
            |(RC4BernoulliCalibration.binCount
              (fun index => sample index outcome) value : ℝ) -
                sampleCount * probability|} ⊆
        {outcome | (8000000 : ℝ) ≤
          |∑ index : Fin sampleCount,
            (RC4BinConcentration.binIndicator value
              (sample index outcome) - probability)|} := by
      intro outcome h
      simpa only [Set.mem_ofPred_eq,
        centered_count_eq] using h.2
    calc
      _ ≤ μ.real {outcome | (8000000 : ℝ) ≤
          |∑ index : Fin sampleCount,
            (RC4BinConcentration.binIndicator value
              (sample index outcome) - probability)|} :=
        measureReal_mono event_subset
      _ ≤ Real.exp (-smallTilt * 8000000 +
          sampleCount * cap * smallTilt ^ 2) * 2 := by
        nlinarith [tail]
      _ ≤ 3 * Real.exp (-(106 : ℝ)) := by
        have h := Real.exp_le_exp.mpr small_exponent_le
        have positive := Real.exp_pos (-(106 : ℝ))
        nlinarith
  · have large : cap < probability := lt_of_not_ge small
    have tail := RC4BernoulliMGF.independent_bin_lower_tail
      μ sample value probability 1 largeTilt 7000000000
      large_tilt_nonnegative large_tilt_at_most_one
      probability_at_most_one independent measurable single_law
    have event_subset :
        {outcome | (RC4BernoulliCalibration.binCount
            (fun index => sample index outcome) value : ℝ) ≤
              143000000000 ∧
          (8000000 : ℝ) ≤
            |(RC4BernoulliCalibration.binCount
              (fun index => sample index outcome) value : ℝ) -
                sampleCount * probability|} ⊆
        {outcome | (7000000000 : ℝ) ≤
          ∑ index : Fin sampleCount,
            (probability - RC4BinConcentration.binIndicator
              value (sample index outcome))} := by
      intro outcome h
      simp only [Set.mem_ofPred_eq,
        reverse_centered_count_eq] at h ⊢
      have scaled : (150000000000 : ℝ) <
          sampleCount * probability := by
        have positive : (0 : ℝ) < sampleCount := by
          norm_num [sampleCount]
        dsimp [cap] at large
        simpa only [mul_comm] using (div_lt_iff₀ positive).mp large
      linarith [h.1]
    calc
      _ ≤ μ.real {outcome | (7000000000 : ℝ) ≤
          ∑ index : Fin sampleCount,
            (probability - RC4BinConcentration.binIndicator
              value (sample index outcome))} :=
        measureReal_mono event_subset
      _ ≤ Real.exp (-largeTilt * 7000000000 +
          sampleCount * 1 * largeTilt ^ 2) := tail
      _ ≤ 3 * Real.exp (-(106 : ℝ)) := by
        have h : Real.exp (-largeTilt * 7000000000 +
            sampleCount * 1 * largeTilt ^ 2) ≤
            Real.exp (-(106 : ℝ)) := by
          apply Real.exp_le_exp.mpr
          simpa only [mul_one] using large_exponent_le
        have positive := Real.exp_pos (-(106 : ℝ))
        nlinarith

theorem all_bins_selective_false_acceptance
    {Ω : Type*} [Fintype Ω] [MeasurableSpace Ω]
    [MeasurableSingletonClass Ω]
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (sample : Fin 2 → Fin sampleCount → Ω → Byte)
    (p : Fin 2 → Byte → ℝ)
    (p_at_most_one : ∀ position value, p position value ≤ 1)
    (independent : ∀ position, iIndepFun (sample position) μ)
    (measurable : ∀ position index, Measurable (sample position index))
    (single_law : ∀ position value index,
      μ.real {outcome | sample position index outcome = value} =
        p position value) :
    μ.real {outcome | ∃ position : Fin 2, ∃ value : Byte,
      (RC4BernoulliCalibration.binCount
        (fun index => sample position index outcome) value : ℝ) ≤
          143000000000 ∧
      (8000000 : ℝ) ≤
        |(RC4BernoulliCalibration.binCount
          (fun index => sample position index outcome) value : ℝ) -
          sampleCount * p position value|} ≤
      (1 / 2 : ℝ) ^ 130 := by
  let bad : Fin 2 × Byte → Set Ω := fun index =>
    {outcome |
      (RC4BernoulliCalibration.binCount
        (fun i => sample index.1 i outcome) index.2 : ℝ) ≤
          143000000000 ∧
      (8000000 : ℝ) ≤
        |(RC4BernoulliCalibration.binCount
          (fun i => sample index.1 i outcome) index.2 : ℝ) -
          sampleCount * p index.1 index.2|}
  have htail (index : Fin 2 × Byte) :
      μ.real (bad index) ≤ 3 * Real.exp (-(106 : ℝ)) := by
    exact one_bin_selective_false_acceptance μ (sample index.1)
      index.2 (p index.1 index.2)
      (p_at_most_one index.1 index.2)
      (independent index.1) (measurable index.1)
      (single_law index.1 index.2)
  have event_eq :
      {outcome | ∃ position : Fin 2, ∃ value : Byte,
        (RC4BernoulliCalibration.binCount
          (fun index => sample position index outcome) value : ℝ) ≤
            143000000000 ∧
        (8000000 : ℝ) ≤
          |(RC4BernoulliCalibration.binCount
            (fun index => sample position index outcome) value : ℝ) -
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
        3 * Real.exp (-(106 : ℝ)) := by
      apply Finset.sum_le_sum
      intro index _
      exact htail index
    _ = 1536 * Real.exp (-(106 : ℝ)) := by
      norm_num
      ring
    _ ≤ (1 / 2 : ℝ) ^ 130 := selective_union_budget_130

end Cryptopals.RC4ReferenceSelectiveCalibration
