import Mathlib.Probability.Moments.SubGaussian

/-! The one-bin Hoeffding tail needed by the two-sample RC4 estimator. -/
namespace Cryptopals.RC4BinConcentration

open MeasureTheory ProbabilityTheory Real
open scoped NNReal

/-- An independent sequence of unit-interval variables has Hoeffding's
    `1/4` sub-Gaussian parameter after centering. -/
theorem unit_interval_centered_upper
    {Ω : Type*} [MeasurableSpace Ω] (μ : Measure Ω) [IsProbabilityMeasure μ]
    (X : ℕ → Ω → ℝ) (n : ℕ) (threshold : ℝ)
    (independent : iIndepFun X μ)
    (measurable : ∀ i < n, AEMeasurable (X i) μ)
    (bounded : ∀ i < n, ∀ᵐ ω ∂μ, X i ω ∈ Set.Icc 0 1)
    (threshold_nonnegative : 0 ≤ threshold) :
    μ.real {ω | threshold ≤ ∑ i ∈ Finset.range n, (X i ω - μ[X i])} ≤
      Real.exp (-threshold ^ 2 / (2 * n * (1 / 4 : ℝ))) := by
  let centered : ℕ → Ω → ℝ := fun i ω => X i ω - μ[X i]
  have centered_independent : iIndepFun centered μ := by
    simpa only [centered, Function.comp_def] using
      independent.comp (fun i x => x - μ[X i])
        (fun _ => measurable_id.sub measurable_const)
  have centered_subgaussian :
      ∀ i < n, HasSubgaussianMGF (centered i) (1 / 4) μ := by
    intro i hi
    have h := ProbabilityTheory.hasSubgaussianMGF_of_mem_Icc
      (X := X i) (a := 0) (b := 1) (measurable i hi) (bounded i hi)
    have parameter : ((‖(1 : ℝ) - (0 : ℝ)‖₊ / 2) ^ 2) = (1 / 4 : ℝ≥0) := by
      norm_num
    rw [parameter] at h
    simpa [centered] using h
  have htail := HasSubgaussianMGF.measure_sum_range_ge_le_of_iIndepFun
    (μ := μ) centered_independent centered_subgaussian threshold_nonnegative
  have coefficient : (((1 / 4 : ℝ≥0) : ℝ)) = (1 / 4 : ℝ) := by
    norm_num
  simpa only [centered, coefficient] using htail

/-- The lower tail follows by applying the same unit-width bound to `1-X`. -/
theorem unit_interval_centered_lower
    {Ω : Type*} [MeasurableSpace Ω] (μ : Measure Ω) [IsProbabilityMeasure μ]
    (X : ℕ → Ω → ℝ) (n : ℕ) (threshold : ℝ)
    (independent : iIndepFun X μ)
    (measurable : ∀ i < n, AEMeasurable (X i) μ)
    (bounded : ∀ i < n, ∀ᵐ ω ∂μ, X i ω ∈ Set.Icc 0 1)
    (threshold_nonnegative : 0 ≤ threshold) :
    μ.real {ω | threshold ≤ ∑ i ∈ Finset.range n, (μ[X i] - X i ω)} ≤
      Real.exp (-threshold ^ 2 / (2 * n * (1 / 4 : ℝ))) := by
  let complement : ℕ → Ω → ℝ := fun i ω => 1 - X i ω
  have complement_independent : iIndepFun complement μ := by
    simpa only [complement, Function.comp_def] using
      independent.comp (fun _ x => 1 - x)
        (fun _ => measurable_const.sub measurable_id)
  have complement_measurable : ∀ i < n, AEMeasurable (complement i) μ := by
    intro i hi
    exact aemeasurable_const.sub (measurable i hi)
  have complement_bounded : ∀ i < n, ∀ᵐ ω ∂μ,
      complement i ω ∈ Set.Icc 0 1 := by
    intro i hi
    filter_upwards [bounded i hi] with ω hω
    change 0 ≤ 1 - X i ω ∧ 1 - X i ω ≤ 1
    rcases hω with ⟨hl, hr⟩
    constructor <;> linarith
  have complement_mean (i : ℕ) (hi : i < n) :
      μ[complement i] = 1 - μ[X i] := by
    have integrable := Integrable.of_mem_Icc (a := 0) (b := 1)
      (measurable i hi) (bounded i hi)
    simp only [complement]
    rw [integral_sub (integrable_const _) integrable]
    simp
  have htail := unit_interval_centered_upper μ complement n threshold
    complement_independent complement_measurable complement_bounded
    threshold_nonnegative
  have sum_eq (ω : Ω) :
      (∑ i ∈ Finset.range n, (μ[X i] - X i ω)) =
        ∑ i ∈ Finset.range n, (complement i ω - μ[complement i]) := by
    apply Finset.sum_congr rfl
    intro i hi
    rw [complement_mean i (Finset.mem_range.mp hi)]
    dsimp [complement]
    ring
  have event_eq :
      {ω | threshold ≤ ∑ i ∈ Finset.range n, (μ[X i] - X i ω)} =
        {ω | threshold ≤ ∑ i ∈ Finset.range n,
          (complement i ω - μ[complement i])} := by
    ext ω
    simp only [Set.mem_ofPred_eq]
    rw [sum_eq ω]
  rw [event_eq]
  exact htail

theorem unit_interval_centered_two_sided
    {Ω : Type*} [MeasurableSpace Ω] (μ : Measure Ω) [IsProbabilityMeasure μ]
    (X : ℕ → Ω → ℝ) (n : ℕ) (threshold : ℝ)
    (independent : iIndepFun X μ)
    (measurable : ∀ i < n, AEMeasurable (X i) μ)
    (bounded : ∀ i < n, ∀ᵐ ω ∂μ, X i ω ∈ Set.Icc 0 1)
    (threshold_nonnegative : 0 ≤ threshold) :
    μ.real {ω | threshold ≤
      |∑ i ∈ Finset.range n, (X i ω - μ[X i])|} ≤
      2 * Real.exp (-threshold ^ 2 / (2 * n * (1 / 4 : ℝ))) := by
  let upper : Set Ω :=
    {ω | threshold ≤ ∑ i ∈ Finset.range n, (X i ω - μ[X i])}
  let lower : Set Ω :=
    {ω | threshold ≤ ∑ i ∈ Finset.range n, (μ[X i] - X i ω)}
  have neg_sum (ω : Ω) :
      (∑ i ∈ Finset.range n, (μ[X i] - X i ω)) =
        -(∑ i ∈ Finset.range n, (X i ω - μ[X i])) := by
    rw [← Finset.sum_neg_distrib]
    apply Finset.sum_congr rfl
    intro i _
    ring
  have included :
      {ω | threshold ≤ |∑ i ∈ Finset.range n, (X i ω - μ[X i])|} ⊆
        upper ∪ lower := by
    intro ω h
    by_cases nonnegative : 0 ≤
        ∑ i ∈ Finset.range n, (X i ω - μ[X i])
    · left
      simpa only [upper, Set.mem_ofPred_eq,
        abs_of_nonneg nonnegative] using h
    · right
      have nonpositive :
          ∑ i ∈ Finset.range n, (X i ω - μ[X i]) ≤ 0 := le_of_lt (lt_of_not_ge nonnegative)
      simpa only [lower, Set.mem_ofPred_eq, neg_sum,
        abs_of_nonpos nonpositive] using h
  have hupper := unit_interval_centered_upper μ X n threshold independent
    measurable bounded threshold_nonnegative
  have hlower := unit_interval_centered_lower μ X n threshold independent
    measurable bounded threshold_nonnegative
  calc
    μ.real {ω | threshold ≤ |∑ i ∈ Finset.range n, (X i ω - μ[X i])|} ≤
        μ.real (upper ∪ lower) := measureReal_mono included
    _ ≤ μ.real upper + μ.real lower := measureReal_union_le upper lower
    _ ≤ 2 * Real.exp (-threshold ^ 2 / (2 * n * (1 / 4 : ℝ))) := by
      linarith

abbrev Byte := Fin 256

def binIndicator (value sample : Byte) : ℝ :=
  if sample = value then 1 else 0

def byteCountRange (samples : ℕ → Byte) (n : ℕ) (value : Byte) : ℕ :=
  ((Finset.range n).filter fun i => samples i = value).card

theorem indicator_sum_eq_count (samples : ℕ → Byte) (n : ℕ) (value : Byte) :
    (∑ i ∈ Finset.range n, binIndicator value (samples i)) =
      (byteCountRange samples n value : ℝ) := by
  classical
  simp [binIndicator, byteCountRange]

theorem bin_indicator_mean
    {Ω : Type*} [MeasurableSpace Ω] (μ : Measure Ω) [IsProbabilityMeasure μ]
    (sample : Ω → Byte) (measurable : Measurable sample) (value : Byte) :
    μ[fun ω => binIndicator value (sample ω)] =
      μ.real {ω | sample ω = value} := by
  have hset : MeasurableSet {ω | sample ω = value} :=
    measurable (measurableSet_singleton value)
  have hindicator :
      (fun ω => binIndicator value (sample ω)) =
        ({ω | sample ω = value} : Set Ω).indicator 1 := by
    funext ω
    simp [binIndicator, Set.indicator]
  rw [hindicator]
  exact integral_indicator_one hset

theorem bin_indicator_bounded (value sample : Byte) :
    binIndicator value sample ∈ Set.Icc (0 : ℝ) 1 := by
  unfold binIndicator
  split_ifs <;> simp [Set.mem_Icc]

/-- A sampled byte bin has a two-sided Hoeffding count tail. The only
    distributional premise is its fixed one-query probability `probability`. -/
theorem fresh_byte_bin_count_tail
    {Ω : Type*} [MeasurableSpace Ω] (μ : Measure Ω) [IsProbabilityMeasure μ]
    (sample : ℕ → Ω → Byte) (value : Byte) (n : ℕ)
    (probability threshold : ℝ)
    (independent : iIndepFun sample μ)
    (measurable : ∀ i < n, Measurable (sample i))
    (same_probability : ∀ i < n,
      μ.real {ω | sample i ω = value} = probability)
    (threshold_nonnegative : 0 ≤ threshold) :
    μ.real {ω | threshold ≤
      |(byteCountRange (fun i => sample i ω) n value : ℝ) - n * probability|} ≤
      2 * Real.exp (-threshold ^ 2 / (2 * n * (1 / 4 : ℝ))) := by
  let X : ℕ → Ω → ℝ := fun i ω => binIndicator value (sample i ω)
  have indicator_measurable : Measurable (binIndicator value) :=
    measurable_of_finite _
  have X_independent : iIndepFun X μ := by
    simpa only [X, Function.comp_def] using independent.comp
      (fun _ b => binIndicator value b) (fun _ => indicator_measurable)
  have X_measurable : ∀ i < n, AEMeasurable (X i) μ := by
    intro i hi
    exact (indicator_measurable.comp (measurable i hi)).aemeasurable
  have X_bounded : ∀ i < n, ∀ᵐ ω ∂μ, X i ω ∈ Set.Icc 0 1 := by
    intro i _
    exact Filter.Eventually.of_forall (fun ω => bin_indicator_bounded _ _)
  have X_mean (i : ℕ) (hi : i < n) : μ[X i] = probability := by
    exact (bin_indicator_mean μ (sample i) (measurable i hi) value).trans
      (same_probability i hi)
  have htail := unit_interval_centered_two_sided μ X n threshold
    X_independent X_measurable X_bounded threshold_nonnegative
  have sum_eq (ω : Ω) :
      (∑ i ∈ Finset.range n, (X i ω - μ[X i])) =
        (byteCountRange (fun i => sample i ω) n value : ℝ) - n * probability := by
    have means : (∑ i ∈ Finset.range n, μ[X i]) = n * probability := by
      calc
        _ = ∑ _i ∈ Finset.range n, probability := by
          apply Finset.sum_congr rfl
          intro i hi
          exact X_mean i (Finset.mem_range.mp hi)
        _ = _ := by simp
    rw [Finset.sum_sub_distrib]
    rw [show (∑ i ∈ Finset.range n, X i ω) =
      (byteCountRange (fun i => sample i ω) n value : ℝ) from
      indicator_sum_eq_count _ _ _]
    rw [means]
  have event_eq :
      {ω | threshold ≤
        |(byteCountRange (fun i => sample i ω) n value : ℝ) - n * probability|} =
        {ω | threshold ≤ |∑ i ∈ Finset.range n, (X i ω - μ[X i])|} := by
    ext ω
    simp only [Set.mem_ofPred_eq]
    rw [sum_eq ω]
  rw [event_eq]
  exact htail

theorem fresh_byte_bin_frequency_tail
    {Ω : Type*} [MeasurableSpace Ω] (μ : Measure Ω) [IsProbabilityMeasure μ]
    (sample : ℕ → Ω → Byte) (value : Byte) (n : ℕ)
    (probability epsilon : ℝ) (n_positive : 0 < n)
    (epsilon_nonnegative : 0 ≤ epsilon)
    (independent : iIndepFun sample μ)
    (measurable : ∀ i < n, Measurable (sample i))
    (same_probability : ∀ i < n,
      μ.real {ω | sample i ω = value} = probability) :
    μ.real {ω | epsilon ≤
      |(byteCountRange (fun i => sample i ω) n value : ℝ) / n - probability|} ≤
      2 * Real.exp (-2 * n * epsilon ^ 2) := by
  have n_real_positive : 0 < (n : ℝ) := Nat.cast_pos.mpr n_positive
  have htail := fresh_byte_bin_count_tail μ sample value n probability
    (n * epsilon) independent measurable same_probability
    (mul_nonneg (le_of_lt n_real_positive) epsilon_nonnegative)
  have event_eq :
      {ω | epsilon ≤
        |(byteCountRange (fun i => sample i ω) n value : ℝ) / n - probability|} =
        {ω | n * epsilon ≤
          |(byteCountRange (fun i => sample i ω) n value : ℝ) - n * probability|} := by
    ext ω
    simp only [Set.mem_ofPred_eq]
    have quotient :
        (byteCountRange (fun i => sample i ω) n value : ℝ) / n - probability =
          ((byteCountRange (fun i => sample i ω) n value : ℝ) - n * probability) / n := by
      field_simp
    rw [quotient, abs_div, abs_of_pos n_real_positive]
    simpa only [mul_comm] using (le_div_iff₀ n_real_positive)
  have exponent :
      -(n * epsilon) ^ 2 / (2 * n * (1 / 4 : ℝ)) =
        -2 * n * epsilon ^ 2 := by
    field_simp
    ring
  rw [event_eq]
  rw [exponent] at htail
  exact htail

end Cryptopals.RC4BinConcentration
