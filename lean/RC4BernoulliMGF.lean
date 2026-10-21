import RC4BernoulliTailBudget
import RC4BinConcentration

/-! Exact one-draw MGF for a byte-bin indicator, followed by the
    variance-aware quadratic estimate used for fresh calibration. -/
namespace Cryptopals.RC4BernoulliMGF

open MeasureTheory ProbabilityTheory

abbrev Byte := Fin 256

theorem bin_indicator_mgf
    {Ω : Type*} [MeasurableSpace Ω]
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (sample : Ω → Byte) (measurable : Measurable sample)
    (value : Byte) (t : ℝ) :
    mgf (fun outcome => RC4BinConcentration.binIndicator value
        (sample outcome)) μ t =
      1 - μ.real {outcome | sample outcome = value} +
        μ.real {outcome | sample outcome = value} * Real.exp t := by
  let event : Set Ω := {outcome | sample outcome = value}
  have event_measurable : MeasurableSet event :=
    measurable (measurableSet_singleton value)
  have pointwise :
      (fun outcome => Real.exp (t *
        RC4BinConcentration.binIndicator value (sample outcome))) =
      (fun outcome => event.indicator (fun _ => Real.exp t - 1) outcome + 1) := by
    funext outcome
    by_cases h : sample outcome = value
    · simp [event, Set.indicator, RC4BinConcentration.binIndicator, h]
    · simp [event, Set.indicator, RC4BinConcentration.binIndicator, h]
  have integrable_indicator :
      Integrable (event.indicator (fun _ => Real.exp t - 1)) μ :=
    (integrable_const _).indicator event_measurable
  rw [mgf, pointwise, integral_add integrable_indicator (integrable_const _)]
  rw [integral_indicator_const _ event_measurable]
  simp only [integral_const, smul_eq_mul]
  simp
  ring

theorem centered_bin_indicator_mgf_le
    {Ω : Type*} [MeasurableSpace Ω]
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (sample : Ω → Byte) (measurable : Measurable sample)
    (value : Byte) (cap t : ℝ)
    (bounded_probability : μ.real {outcome | sample outcome = value} ≤ cap)
    (small : |t| ≤ 1) :
    mgf (fun outcome =>
      RC4BinConcentration.binIndicator value (sample outcome) -
        μ.real {outcome | sample outcome = value}) μ t ≤
      Real.exp (cap * t ^ 2) := by
  let p : ℝ := μ.real {outcome | sample outcome = value}
  let X : Ω → ℝ := fun outcome =>
    RC4BinConcentration.binIndicator value (sample outcome)
  have p_nonnegative : 0 ≤ p := measureReal_nonneg
  have shifted : mgf (fun outcome => X outcome - p) μ t =
      mgf X μ t * Real.exp (t * (-p)) := by
    simpa only [sub_eq_add_neg] using
      (mgf_add_const (X := X) (μ := μ) (t := t) (-p))
  have exact_mgf : mgf (fun outcome => X outcome - p) μ t =
      (1 - p) * Real.exp (-t * p) +
        p * Real.exp (t * (1 - p)) := by
    rw [shifted, bin_indicator_mgf μ sample measurable value t]
    rw [show t * (1 - p) = t + (-t * p) by ring, Real.exp_add]
    dsimp [p]
    ring_nf
  have bound := RC4BernoulliTailBudget.bernoulli_centered_mgf_quadratic
    p t p_nonnegative small
  have exponent : p * t ^ 2 ≤ cap * t ^ 2 :=
    mul_le_mul_of_nonneg_right bounded_probability (sq_nonneg t)
  exact exact_mgf.le.trans (bound.trans (Real.exp_le_exp.mpr exponent))

/-- Chernoff's finite-sum step with a variance-aware per-draw MGF cap.
    The bin-indicator specialization will use the preceding theorem. -/
theorem independent_quadratic_upper_tail
    {Ω : Type*} [MeasurableSpace Ω] {n : Nat}
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (X : Fin n → Ω → ℝ) (t radius cap : ℝ)
    (t_nonnegative : 0 ≤ t)
    (independent : iIndepFun X μ)
    (measurable : ∀ index, Measurable (X index))
    (integrable_sum : Integrable
      (fun outcome => Real.exp (t * (∑ index : Fin n, X index outcome))) μ)
    (one_mgf_bound : ∀ index,
      mgf (X index) μ t ≤ Real.exp (cap * t ^ 2)) :
    μ.real {outcome | radius ≤ ∑ index : Fin n, X index outcome} ≤
      Real.exp (-t * radius + n * cap * t ^ 2) := by
  have chernoff := measure_ge_le_exp_mul_mgf radius
    t_nonnegative integrable_sum
  have mgf_product :
      mgf (fun outcome => ∑ index : Fin n, X index outcome) μ t =
        ∏ index : Fin n, mgf (X index) μ t := by
    have sum_fun : (∑ index : Fin n, X index) =
        (fun outcome => ∑ index : Fin n, X index outcome) := by
      funext outcome
      simp
    rw [← sum_fun]
    exact independent.mgf_sum measurable Finset.univ
  rw [mgf_product] at chernoff
  have product_bound :
      (∏ index : Fin n, mgf (X index) μ t) ≤
        ∏ _index : Fin n, Real.exp (cap * t ^ 2) := by
    apply Finset.prod_le_prod₀
    · intro index _
      exact mgf_nonneg
    · intro index _
      exact one_mgf_bound index
  calc
    μ.real {outcome | radius ≤ ∑ index : Fin n, X index outcome} ≤
        Real.exp (-t * radius) *
          ∏ index : Fin n, mgf (X index) μ t := chernoff
    _ ≤ Real.exp (-t * radius) *
          ∏ _index : Fin n, Real.exp (cap * t ^ 2) := by
            exact mul_le_mul_of_nonneg_left product_bound (Real.exp_pos _).le
    _ = Real.exp (-t * radius + n * cap * t ^ 2) := by
      simp only [Finset.prod_const, Finset.card_fin]
      rw [← Real.exp_nat_mul, ← Real.exp_add]
      congr 1
      ring

/-- The upper centered-count tail for a finite independent byte-draw
    experiment, using the actual bin-probability cap. -/
theorem independent_bin_upper_tail
    {Ω : Type*} [Fintype Ω] [MeasurableSpace Ω]
    [MeasurableSingletonClass Ω] {n : Nat}
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (sample : Fin n → Ω → Byte) (value : Byte)
    (probability cap t radius : ℝ)
    (t_nonnegative : 0 ≤ t) (small : |t| ≤ 1)
    (probability_cap : probability ≤ cap)
    (independent : iIndepFun sample μ)
    (measurable : ∀ index, Measurable (sample index))
    (single_law : ∀ index,
      μ.real {outcome | sample index outcome = value} = probability) :
    μ.real {outcome | radius ≤
      ∑ index : Fin n,
        (RC4BinConcentration.binIndicator value (sample index outcome) -
          probability)} ≤
      Real.exp (-t * radius + n * cap * t ^ 2) := by
  let X : Fin n → Ω → ℝ := fun index outcome =>
    RC4BinConcentration.binIndicator value (sample index outcome) - probability
  have indicator_measurable : Measurable
      (fun byte : Byte =>
        RC4BinConcentration.binIndicator value byte - probability) :=
    measurable_of_finite _
  have X_independent : iIndepFun X μ := by
    simpa only [X, Function.comp_def] using independent.comp
      (fun _ byte => RC4BinConcentration.binIndicator value byte - probability)
      (fun _ => indicator_measurable)
  have X_measurable (index : Fin n) : Measurable (X index) := by
    exact indicator_measurable.comp (measurable index)
  have one_bound (index : Fin n) :
      mgf (X index) μ t ≤ Real.exp (cap * t ^ 2) := by
    have bound := centered_bin_indicator_mgf_le μ
      (sample index) (measurable index) value cap t
      ((single_law index).trans_le probability_cap) small
    simpa only [X, single_law index] using bound
  have integrable_sum : Integrable
      (fun outcome => Real.exp (t *
        (∑ index : Fin n, X index outcome))) μ :=
    Integrable.of_finite
  simpa only [X] using independent_quadratic_upper_tail
    μ X t radius cap t_nonnegative X_independent X_measurable
    integrable_sum one_bound

theorem independent_bin_lower_tail
    {Ω : Type*} [Fintype Ω] [MeasurableSpace Ω]
    [MeasurableSingletonClass Ω] {n : Nat}
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (sample : Fin n → Ω → Byte) (value : Byte)
    (probability cap t radius : ℝ)
    (t_nonnegative : 0 ≤ t) (small : |t| ≤ 1)
    (probability_cap : probability ≤ cap)
    (independent : iIndepFun sample μ)
    (measurable : ∀ index, Measurable (sample index))
    (single_law : ∀ index,
      μ.real {outcome | sample index outcome = value} = probability) :
    μ.real {outcome | radius ≤
      ∑ index : Fin n,
        (probability -
          RC4BinConcentration.binIndicator value (sample index outcome))} ≤
      Real.exp (-t * radius + n * cap * t ^ 2) := by
  let Y : Fin n → Ω → ℝ := fun index outcome =>
    probability - RC4BinConcentration.binIndicator value (sample index outcome)
  have indicator_measurable : Measurable
      (fun byte : Byte =>
        probability - RC4BinConcentration.binIndicator value byte) :=
    measurable_of_finite _
  have Y_independent : iIndepFun Y μ := by
    simpa only [Y, Function.comp_def] using independent.comp
      (fun _ byte => probability - RC4BinConcentration.binIndicator value byte)
      (fun _ => indicator_measurable)
  have Y_measurable (index : Fin n) : Measurable (Y index) := by
    exact indicator_measurable.comp (measurable index)
  have one_bound (index : Fin n) :
      mgf (Y index) μ t ≤ Real.exp (cap * t ^ 2) := by
    have bound := centered_bin_indicator_mgf_le μ
      (sample index) (measurable index) value cap (-t)
      ((single_law index).trans_le probability_cap)
      (by simpa using small)
    have neg_identity : (Y index) =
        -(fun outcome =>
          RC4BinConcentration.binIndicator value (sample index outcome) -
            μ.real {outcome | sample index outcome = value}) := by
      funext outcome
      simp [Y, single_law index]
    rw [neg_identity, mgf_neg]
    simpa using bound
  have integrable_sum : Integrable
      (fun outcome => Real.exp (t *
        (∑ index : Fin n, Y index outcome))) μ :=
    Integrable.of_finite
  simpa only [Y] using independent_quadratic_upper_tail
    μ Y t radius cap t_nonnegative Y_independent Y_measurable
    integrable_sum one_bound

theorem independent_bin_two_sided_tail
    {Ω : Type*} [Fintype Ω] [MeasurableSpace Ω]
    [MeasurableSingletonClass Ω] {n : Nat}
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (sample : Fin n → Ω → Byte) (value : Byte)
    (probability cap t radius : ℝ)
    (t_nonnegative : 0 ≤ t) (small : |t| ≤ 1)
    (probability_cap : probability ≤ cap)
    (independent : iIndepFun sample μ)
    (measurable : ∀ index, Measurable (sample index))
    (single_law : ∀ index,
      μ.real {outcome | sample index outcome = value} = probability) :
    μ.real {outcome | radius ≤
      |∑ index : Fin n,
        (RC4BinConcentration.binIndicator value (sample index outcome) -
          probability)|} ≤
      2 * Real.exp (-t * radius + n * cap * t ^ 2) := by
  let upper : Set Ω := {outcome | radius ≤
    ∑ index : Fin n,
      (RC4BinConcentration.binIndicator value (sample index outcome) -
        probability)}
  let lower : Set Ω := {outcome | radius ≤
    ∑ index : Fin n,
      (probability -
        RC4BinConcentration.binIndicator value (sample index outcome))}
  have neg_sum (outcome : Ω) :
      (∑ index : Fin n,
        (probability -
          RC4BinConcentration.binIndicator value (sample index outcome))) =
      -(∑ index : Fin n,
        (RC4BinConcentration.binIndicator value (sample index outcome) -
          probability)) := by
    rw [← Finset.sum_neg_distrib]
    apply Finset.sum_congr rfl
    intro index _
    ring
  have inclusion :
      {outcome | radius ≤
        |∑ index : Fin n,
          (RC4BinConcentration.binIndicator value (sample index outcome) -
            probability)|} ⊆ upper ∪ lower := by
    intro outcome h
    by_cases nonnegative : 0 ≤
        ∑ index : Fin n,
          (RC4BinConcentration.binIndicator value (sample index outcome) -
            probability)
    · left
      simpa only [upper, Set.mem_ofPred_eq, abs_of_nonneg nonnegative] using h
    · right
      have nonpositive :
          (∑ index : Fin n,
            (RC4BinConcentration.binIndicator value (sample index outcome) -
              probability)) ≤ 0 := le_of_lt (lt_of_not_ge nonnegative)
      simpa only [lower, Set.mem_ofPred_eq, neg_sum,
        abs_of_nonpos nonpositive] using h
  have upper_bound := independent_bin_upper_tail μ sample value
    probability cap t radius t_nonnegative small probability_cap
    independent measurable single_law
  have lower_bound := independent_bin_lower_tail μ sample value
    probability cap t radius t_nonnegative small probability_cap
    independent measurable single_law
  calc
    μ.real {outcome | radius ≤
      |∑ index : Fin n,
        (RC4BinConcentration.binIndicator value (sample index outcome) -
          probability)|} ≤ μ.real (upper ∪ lower) := measureReal_mono inclusion
    _ ≤ μ.real upper + μ.real lower := measureReal_union_le upper lower
    _ ≤ 2 * Real.exp (-t * radius + n * cap * t ^ 2) := by
      linarith

end Cryptopals.RC4BernoulliMGF
