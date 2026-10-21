import Solution7_56
import RC4Core
import Mathlib.Probability.Moments.SubGaussian
import Mathlib.Analysis.Complex.ExponentialBounds
import Mathlib.Tactic.Linarith

/-! Concentration for empirical RC4 byte-frequency comparisons. The only
    probabilistic hypotheses are independent fresh samples, bounded comparison
    variables, and a nonpositive mean for a rival of the true mode. -/
namespace Cryptopals.RC4Concentration

open MeasureTheory ProbabilityTheory Real
open scoped NNReal

/-- Deterministic RC4 output preserves independence across fresh keys. No
    assumption about the keystream's bias is required for this step. -/
theorem keystream_samples_independent
    {Ω : Type*} [MeasurableSpace Ω] (μ : Measure Ω)
    (keys : ℕ → Ω → RC4Core.Key) (position : ℕ)
    (fresh_keys : iIndepFun keys μ) :
    iIndepFun (fun i ω => RC4Core.keyByte (keys i ω) position) μ := by
  have hmeasurable : Measurable (fun key : RC4Core.Key => RC4Core.keyByte key position) :=
    measurable_of_finite _
  simpa only [Function.comp_def] using fresh_keys.comp
    (fun _ key => RC4Core.keyByte key position) (fun _ => hmeasurable)

theorem ciphertext_samples_independent
    {Ω : Type*} [MeasurableSpace Ω] (μ : Measure Ω)
    (keys : ℕ → Ω → RC4Core.Key) (position : ℕ) (plaintext : RC4Core.Byte)
    (fresh_keys : iIndepFun keys μ) :
    iIndepFun (fun i ω => RC4Core.encryptByte (keys i ω) position plaintext) μ := by
  have hmeasurable : Measurable
      (fun key : RC4Core.Key => RC4Core.encryptByte key position plaintext) :=
    measurable_of_finite _
  simpa only [Function.comp_def] using fresh_keys.comp
    (fun _ key => RC4Core.encryptByte key position plaintext) (fun _ => hmeasurable)

/-- RC4 encryption permutes the byte distribution by XOR with the fixed
    plaintext; this equality is exact for any probability law on keys. -/
theorem ciphertext_probability_shift (μ : Measure RC4Core.Key)
    (position : ℕ) (plaintext ciphertext : RC4Core.Byte) :
    μ.real {key | RC4Core.encryptByte key position plaintext = ciphertext} =
      μ.real {key | RC4Core.keyByte key position = plaintext ^^^ ciphertext} := by
  congr 1
  ext key
  exact RC4Core.encryptByte_eq_iff_keyByte_eq key position plaintext ciphertext

theorem ciphertext_mode_of_keystream_mode (μ : Measure RC4Core.Key)
    (position : ℕ) (plaintext bias ciphertext : RC4Core.Byte)
    (mode : ∀ value,
      μ.real {key | RC4Core.keyByte key position = value} ≤
        μ.real {key | RC4Core.keyByte key position = bias}) :
    μ.real {key | RC4Core.encryptByte key position plaintext = ciphertext} ≤
      μ.real {key | RC4Core.encryptByte key position plaintext = plaintext ^^^ bias} := by
  rw [ciphertext_probability_shift, ciphertext_probability_shift]
  simpa only [RC4Core.xor_left_twice] using mode (plaintext ^^^ ciphertext)

/-- One fresh encryption contributes +1 for a rival ciphertext byte, -1 for
    the target byte, and zero otherwise. -/
def byteComparison (rival target sample : Fin 256) : ℝ :=
  (if sample = rival then 1 else 0) - (if sample = target then 1 else 0)

theorem byteComparison_bounded (rival target sample : Fin 256) :
    byteComparison rival target sample ∈ Set.Icc (-1) 1 := by
  unfold byteComparison
  split_ifs <;> simp [Set.mem_Icc]

def byteCount {n : ℕ} (samples : Fin n → Fin 256) (value : Fin 256) : ℕ :=
  (Finset.univ.filter fun i => samples i = value).card

/-- The sum of per-encryption comparisons is exactly the difference between
    the two integer bins used by the Python and C# estimators. -/
theorem byteComparison_sum_eq_count_difference {n : ℕ}
    (samples : Fin n → Fin 256) (rival target : Fin 256) :
    (∑ i : Fin n, byteComparison rival target (samples i)) =
      (byteCount samples rival : ℝ) - (byteCount samples target : ℝ) := by
  classical
  simp [byteComparison, byteCount, Finset.sum_sub_distrib]

def byteCountRange (samples : ℕ → Fin 256) (n : ℕ) (value : Fin 256) : ℕ :=
  (Finset.range n |>.filter fun i => samples i = value).card

theorem byteComparison_sum_range_eq_count_difference
    (samples : ℕ → Fin 256) (n : ℕ) (rival target : Fin 256) :
    (∑ i ∈ Finset.range n, byteComparison rival target (samples i)) =
      (byteCountRange samples n rival : ℝ) -
        (byteCountRange samples n target : ℝ) := by
  classical
  simp [byteComparison, byteCountRange, Finset.sum_sub_distrib]

/-- A comparison's mean is the rival's byte probability minus the target's.
    Thus choosing a true distributional mode makes this mean nonpositive. -/
theorem byteComparison_mean
    {Ω : Type*} [MeasurableSpace Ω] (μ : Measure Ω) [IsProbabilityMeasure μ]
    (sample : Ω → Fin 256) (measurable : Measurable sample)
    (rival target : Fin 256) :
    μ[fun ω => byteComparison rival target (sample ω)] =
      μ.real {ω | sample ω = rival} - μ.real {ω | sample ω = target} := by
  have hset (value : Fin 256) : MeasurableSet {ω | sample ω = value} := by
    exact measurable (measurableSet_singleton value)
  have hindicator (value : Fin 256) :
      (fun ω => if sample ω = value then (1 : ℝ) else 0) =
        ({ω | sample ω = value} : Set Ω).indicator 1 := by
    funext ω
    simp [Set.indicator]
  have hrint : Integrable (fun ω => if sample ω = rival then (1 : ℝ) else 0) μ := by
    rw [hindicator rival]
    exact (integrable_const 1).indicator (hset rival)
  have htint : Integrable (fun ω => if sample ω = target then (1 : ℝ) else 0) μ := by
    rw [hindicator target]
    exact (integrable_const 1).indicator (hset target)
  have h := integral_sub hrint htint
  simpa only [byteComparison, hindicator, integral_indicator_one (hset rival),
    integral_indicator_one (hset target)] using h

theorem byteComparison_mean_nonpositive_of_mode
    {Ω : Type*} [MeasurableSpace Ω] (μ : Measure Ω) [IsProbabilityMeasure μ]
    (sample : Ω → Fin 256) (measurable : Measurable sample)
    (rival target : Fin 256)
    (mode : μ.real {ω | sample ω = rival} ≤
      μ.real {ω | sample ω = target}) :
    μ[fun ω => byteComparison rival target (sample ω)] ≤ 0 := by
  rw [byteComparison_mean μ sample measurable rival target]
  linarith

/-- Hoeffding's inequality for an independent sequence of bounded comparison
    variables. The true mode need only tie or beat the rival in expectation;
    no strict RC4 bias gap is assumed. -/
theorem bounded_mode_comparison
    {Ω : Type*} [MeasurableSpace Ω] (μ : Measure Ω) [IsProbabilityMeasure μ]
    (X : ℕ → Ω → ℝ) (n : ℕ) (threshold : ℝ)
    (independent : iIndepFun X μ)
    (measurable : ∀ i < n, AEMeasurable (X i) μ)
    (bounded : ∀ i < n, ∀ᵐ ω ∂μ, X i ω ∈ Set.Icc (-1) 1)
    (nonpositive_mean : ∀ i < n, μ[X i] ≤ 0)
    (nonnegative_threshold : 0 ≤ threshold) :
    μ.real {ω | threshold ≤ ∑ i ∈ Finset.range n, X i ω} ≤
      Real.exp (-threshold ^ 2 / (2 * n)) := by
  let Y : ℕ → Ω → ℝ := fun i ω => X i ω - μ[X i]
  have centered_independent : iIndepFun Y μ := by
    simpa only [Y, Function.comp_def] using
      independent.comp (fun i x => x - μ[X i])
        (fun i => measurable_id.sub measurable_const)
  have centered_subgaussian : ∀ i < n, HasSubgaussianMGF (Y i) 1 μ := by
    intro i hi
    have h := ProbabilityTheory.hasSubgaussianMGF_of_mem_Icc
      (X := X i) (a := -1) (b := 1)
      (measurable i hi) (bounded i hi)
    have hc : ((‖(1 : ℝ) - (-1 : ℝ)‖₊ / 2) ^ 2) = (1 : ℝ≥0) := by
      norm_num
    rw [hc] at h
    simpa [Y] using h
  have htail := HasSubgaussianMGF.measure_sum_range_ge_le_of_iIndepFun
    (μ := μ) centered_independent centered_subgaussian nonnegative_threshold
  have hsubset :
      {ω | threshold ≤ ∑ i ∈ Finset.range n, X i ω} ⊆
        {ω | threshold ≤ ∑ i ∈ Finset.range n, Y i ω} := by
    intro ω hω
    change threshold ≤ ∑ i ∈ Finset.range n, Y i ω
    calc
      threshold ≤ ∑ i ∈ Finset.range n, X i ω := hω
      _ ≤ ∑ i ∈ Finset.range n, Y i ω := by
        apply Finset.sum_le_sum
        intro i hi
        dsimp [Y]
        linarith [nonpositive_mean i (Finset.mem_range.mp hi)]
  exact (measureReal_mono hsubset).trans (by simpa using htail)

/-- A known positive probability gap also bounds the chance that the true
    histogram bin fails to clear a chosen margin. Unlike the certified-error
    bound, this is a conditional completeness statement. -/
theorem bounded_gap_comparison
    {Ω : Type*} [MeasurableSpace Ω] (μ : Measure Ω) [IsProbabilityMeasure μ]
    (X : ℕ → Ω → ℝ) (n : ℕ) (gap threshold : ℝ)
    (independent : iIndepFun X μ)
    (measurable : ∀ i < n, AEMeasurable (X i) μ)
    (bounded : ∀ i < n, ∀ᵐ ω ∂μ, X i ω ∈ Set.Icc (-1) 1)
    (mean_gap : ∀ i < n, μ[X i] ≤ -gap)
    (nonnegative_threshold : 0 ≤ threshold) :
    μ.real {ω | threshold ≤ (∑ i ∈ Finset.range n, X i ω) + n * gap} ≤
      Real.exp (-threshold ^ 2 / (2 * n)) := by
  let Y : ℕ → Ω → ℝ := fun i ω => X i ω - μ[X i]
  have centered_independent : iIndepFun Y μ := by
    simpa only [Y, Function.comp_def] using
      independent.comp (fun i x => x - μ[X i])
        (fun i => measurable_id.sub measurable_const)
  have centered_subgaussian : ∀ i < n, HasSubgaussianMGF (Y i) 1 μ := by
    intro i hi
    have h := ProbabilityTheory.hasSubgaussianMGF_of_mem_Icc
      (X := X i) (a := -1) (b := 1)
      (measurable i hi) (bounded i hi)
    have hc : ((‖(1 : ℝ) - (-1 : ℝ)‖₊ / 2) ^ 2) = (1 : ℝ≥0) := by
      norm_num
    rw [hc] at h
    simpa [Y] using h
  have htail := HasSubgaussianMGF.measure_sum_range_ge_le_of_iIndepFun
    (μ := μ) centered_independent centered_subgaussian nonnegative_threshold
  have hsum : ∀ ω, (∑ i ∈ Finset.range n, X i ω) + n * gap ≤
      ∑ i ∈ Finset.range n, Y i ω := by
    intro ω
    have hpoint : ∀ i ∈ Finset.range n, X i ω + gap ≤ Y i ω := by
      intro i hi
      dsimp [Y]
      linarith [mean_gap i (Finset.mem_range.mp hi)]
    have h := Finset.sum_le_sum hpoint
    simpa [Finset.sum_add_distrib, mul_comm] using h
  have hsubset :
      {ω | threshold ≤ (∑ i ∈ Finset.range n, X i ω) + n * gap} ⊆
        {ω | threshold ≤ ∑ i ∈ Finset.range n, Y i ω} := by
    intro ω hω
    exact hω.trans (hsum ω)
  exact (measureReal_mono hsubset).trans (by simpa using htail)

/-- The executable attack's single-byte comparison has a Hoeffding tail
    whenever its fresh-key output bytes are independent and the target is a
    true mode. This proves the pairwise concentration step without assuming a
    positive gap between the target and rival. -/
theorem fresh_byte_mode_comparison
    {Ω : Type*} [MeasurableSpace Ω] (μ : Measure Ω) [IsProbabilityMeasure μ]
    (sample : ℕ → Ω → Fin 256) (rival target : Fin 256)
    (n : ℕ) (threshold : ℝ)
    (independent : iIndepFun sample μ)
    (measurable : ∀ i < n, Measurable (sample i))
    (mode : ∀ i < n, μ.real {ω | sample i ω = rival} ≤
      μ.real {ω | sample i ω = target})
    (nonnegative_threshold : 0 ≤ threshold) :
    μ.real {ω | threshold ≤ ∑ i ∈ Finset.range n,
      byteComparison rival target (sample i ω)} ≤
      Real.exp (-threshold ^ 2 / (2 * n)) := by
  let X : ℕ → Ω → ℝ := fun i ω => byteComparison rival target (sample i ω)
  have hcomparison : Measurable (byteComparison rival target) :=
    measurable_of_finite _
  have hX_independent : iIndepFun X μ := by
    simpa only [X, Function.comp_def] using independent.comp
      (fun _ b => byteComparison rival target b)
      (fun _ => hcomparison)
  have hX_measurable : ∀ i < n, AEMeasurable (X i) μ := by
    intro i hi
    exact (hcomparison.comp (measurable i hi)).aemeasurable
  have hX_bounded : ∀ i < n, ∀ᵐ ω ∂μ, X i ω ∈ Set.Icc (-1) 1 := by
    intro i hi
    exact Filter.Eventually.of_forall (fun ω => byteComparison_bounded _ _ _)
  have hX_mean : ∀ i < n, μ[X i] ≤ 0 := by
    intro i hi
    exact byteComparison_mean_nonpositive_of_mode μ (sample i)
      (measurable i hi) rival target (mode i hi)
  exact bounded_mode_comparison μ X n threshold hX_independent
    hX_measurable hX_bounded hX_mean nonnegative_threshold

/-- Direct concentration bound for the integer histogram margin used by the
    executable estimator, under independent fresh-byte samples. -/
theorem fresh_byte_count_comparison
    {Ω : Type*} [MeasurableSpace Ω] (μ : Measure Ω) [IsProbabilityMeasure μ]
    (sample : ℕ → Ω → Fin 256) (rival target : Fin 256)
    (n threshold : ℕ)
    (independent : iIndepFun sample μ)
    (measurable : ∀ i < n, Measurable (sample i))
    (mode : ∀ i < n, μ.real {ω | sample i ω = rival} ≤
      μ.real {ω | sample i ω = target}) :
    μ.real {ω | byteCountRange (fun i => sample i ω) n target + threshold ≤
      byteCountRange (fun i => sample i ω) n rival} ≤
      Real.exp (- (threshold : ℝ) ^ 2 / (2 * n)) := by
  have htail := fresh_byte_mode_comparison μ sample rival target n
    (threshold : ℝ) independent measurable mode (by positivity)
  have hsubset :
      {ω | byteCountRange (fun i => sample i ω) n target + threshold ≤
        byteCountRange (fun i => sample i ω) n rival} ⊆
      {ω | (threshold : ℝ) ≤ ∑ i ∈ Finset.range n,
        byteComparison rival target (sample i ω)} := by
    intro ω hω
    change (threshold : ℝ) ≤ ∑ i ∈ Finset.range n,
      byteComparison rival target (sample i ω)
    rw [byteComparison_sum_range_eq_count_difference]
    have hreal :
        (byteCountRange (fun i => sample i ω) n target : ℝ) + threshold ≤
          byteCountRange (fun i => sample i ω) n rival := by exact_mod_cast hω
    linarith
  exact (measureReal_mono hsubset).trans htail

/-- If every true byte has probability advantage at least `gap`, a fixed
    sample histogram rarely gives that byte a margin of at most `margin`.
    This is the exhaustion counterpart of the wrong-certificate bound. -/
theorem fresh_byte_margin_shortfall
    {Ω : Type*} [MeasurableSpace Ω] (μ : Measure Ω) [IsProbabilityMeasure μ]
    (sample : ℕ → Ω → Fin 256) (rival target : Fin 256)
    (n margin : ℕ) (gap : ℝ)
    (independent : iIndepFun sample μ)
    (measurable : ∀ i < n, Measurable (sample i))
    (probability_gap : ∀ i < n,
      μ.real {ω | sample i ω = rival} + gap ≤
        μ.real {ω | sample i ω = target})
    (margin_below_gap : 0 ≤ n * gap - margin) :
    μ.real {ω | byteCountRange (fun i => sample i ω) n target ≤
      byteCountRange (fun i => sample i ω) n rival + margin} ≤
      Real.exp (- (n * gap - margin) ^ 2 / (2 * n)) := by
  let X : ℕ → Ω → ℝ := fun i ω => byteComparison rival target (sample i ω)
  have hcomparison : Measurable (byteComparison rival target) :=
    measurable_of_finite _
  have hX_independent : iIndepFun X μ := by
    simpa only [X, Function.comp_def] using independent.comp
      (fun _ b => byteComparison rival target b) (fun _ => hcomparison)
  have hX_measurable : ∀ i < n, AEMeasurable (X i) μ := by
    intro i hi
    exact (hcomparison.comp (measurable i hi)).aemeasurable
  have hX_bounded : ∀ i < n, ∀ᵐ ω ∂μ, X i ω ∈ Set.Icc (-1) 1 := by
    intro i hi
    exact Filter.Eventually.of_forall (fun ω => byteComparison_bounded _ _ _)
  have hX_mean : ∀ i < n, μ[X i] ≤ -gap := by
    intro i hi
    rw [byteComparison_mean μ (sample i) (measurable i hi) rival target]
    linarith [probability_gap i hi]
  have htail := bounded_gap_comparison μ X n gap (n * gap - margin)
    hX_independent hX_measurable hX_bounded hX_mean margin_below_gap
  have hsubset :
      {ω | byteCountRange (fun i => sample i ω) n target ≤
        byteCountRange (fun i => sample i ω) n rival + margin} ⊆
      {ω | n * gap - margin ≤ (∑ i ∈ Finset.range n, X i ω) + n * gap} := by
    intro ω hω
    change (n : ℝ) * gap - margin ≤
      (∑ i ∈ Finset.range n, byteComparison rival target (sample i ω)) + n * gap
    rw [byteComparison_sum_range_eq_count_difference]
    have hreal :
        (byteCountRange (fun i => sample i ω) n target : ℝ) ≤
          byteCountRange (fun i => sample i ω) n rival + margin := by
      exact_mod_cast hω
    linarith
  exact (measureReal_mono hsubset).trans htail

/-- One conditional completeness bound for all 32 histograms. It counts
    32 × 255 true-mode/rival comparisons. Dependence between histograms is
    allowed; only samples within each histogram must be independent. -/
theorem whole_cookie_margin_shortfall
    {Ω : Type*} [MeasurableSpace Ω] (μ : Measure Ω) [IsProbabilityMeasure μ]
    (sample : Fin 32 → ℕ → Ω → Fin 256)
    (target : Fin 32 → Fin 256) (n margin : ℕ) (gap : ℝ)
    (independent : ∀ h, iIndepFun (sample h) μ)
    (measurable : ∀ h, ∀ i < n, Measurable (sample h i))
    (probability_gap : ∀ h, ∀ i < n, ∀ rival, rival ≠ target h →
      μ.real {ω | sample h i ω = rival} + gap ≤
        μ.real {ω | sample h i ω = target h})
    (margin_below_gap : 0 ≤ n * gap - margin) :
    μ.real {ω | ∃ h rival, rival ≠ target h ∧
      byteCountRange (fun i => sample h i ω) n (target h) ≤
        byteCountRange (fun i => sample h i ω) n rival + margin} ≤
      8160 * Real.exp (- (n * gap - margin) ^ 2 / (2 * n)) := by
  let bad : (Fin 32 × Fin 255) → Set Ω := fun pair =>
    {ω | byteCountRange (fun i => sample pair.1 i ω) n (target pair.1) ≤
      byteCountRange (fun i => sample pair.1 i ω) n
        ((target pair.1).succAbove pair.2) + margin}
  have covered :
      {ω | ∃ h rival, rival ≠ target h ∧
        byteCountRange (fun i => sample h i ω) n (target h) ≤
          byteCountRange (fun i => sample h i ω) n rival + margin} ⊆
        ⋃ pair, bad pair := by
    intro ω hω
    rcases hω with ⟨h, rival, hne, hshort⟩
    obtain ⟨r, hr⟩ := Fin.exists_succAbove_eq (x := rival) (y := target h) hne
    refine Set.mem_iUnion.mpr ⟨(h, r), ?_⟩
    simpa only [bad, hr, Set.mem_ofPred_eq] using hshort
  have pairwise (pair : Fin 32 × Fin 255) :
      μ.real (bad pair) ≤
        Real.exp (- (n * gap - margin) ^ 2 / (2 * n)) := by
    exact fresh_byte_margin_shortfall μ (sample pair.1)
      ((target pair.1).succAbove pair.2) (target pair.1) n margin gap
      (independent pair.1) (measurable pair.1)
      (fun i hi => probability_gap pair.1 i hi _
        (Fin.succAbove_ne _ _)) margin_below_gap
  calc
    μ.real {ω | ∃ h rival, rival ≠ target h ∧
        byteCountRange (fun i => sample h i ω) n (target h) ≤
          byteCountRange (fun i => sample h i ω) n rival + margin}
        ≤ μ.real (⋃ pair, bad pair) := measureReal_mono covered
    _ ≤ ∑ pair, μ.real (bad pair) := measureReal_iUnion_fintype_le bad
    _ ≤ ∑ _pair : Fin 32 × Fin 255,
          Real.exp (- (n * gap - margin) ^ 2 / (2 * n)) := by
      exact Finset.sum_le_sum (by intro pair hi; exact pairwise pair)
    _ = 8160 * Real.exp (- (n * gap - margin) ^ 2 / (2 * n)) := by
      simp [nsmul_eq_mul]

/-- A dyadic tail budget for every requested bit strength, including the
    reserve bit needed when wrong answers and exhaustion are combined. -/
theorem exponential_dyadic_budget (bits : ℕ) :
    (2088960 : ℝ) * Real.exp (-((bits + 21 : ℕ) : ℝ)) ≤
      (2 : ℝ) ^ (-(bits : ℤ)) := by
  have hbase : Real.exp (-1) ≤ (1 : ℝ) / 2 :=
    le_of_lt Real.exp_neg_one_lt_half
  have hpow : Real.exp (-1) ^ (bits + 21) ≤
      ((1 : ℝ) / 2) ^ (bits + 21) :=
    pow_le_pow_left₀ (le_of_lt (Real.exp_pos _)) hbase _
  have heq : Real.exp (-((bits + 21 : ℕ) : ℝ)) =
      Real.exp (-1) ^ (bits + 21) := by
    simpa using (Real.exp_nat_mul (-1) (bits + 21))
  calc
    (2088960 : ℝ) * Real.exp (-((bits + 21 : ℕ) : ℝ))
        = 2088960 * Real.exp (-1) ^ (bits + 21) := by rw [heq]
    _ ≤ 2088960 * ((1 : ℝ) / 2) ^ (bits + 21) := by
      exact mul_le_mul_of_nonneg_left hpow (by norm_num)
    _ ≤ (2 : ℝ) ^ (-(bits : ℤ)) := by
      simp only [one_div, pow_add, zpow_neg, zpow_natCast, inv_pow]
      have hfactor : (2088960 : ℝ) * (2 ^ 21)⁻¹ ≤ 1 := by norm_num
      have hpositive : (0 : ℝ) ≤ (2 ^ bits)⁻¹ := by positivity
      calc
        (2088960 : ℝ) * ((2 ^ bits)⁻¹ * (2 ^ 21)⁻¹)
            = (2088960 * (2 ^ 21)⁻¹) * (2 ^ bits)⁻¹ := by ring
        _ ≤ 1 * (2 ^ bits)⁻¹ :=
          mul_le_mul_of_nonneg_right hfactor hpositive
        _ = (2 ^ bits)⁻¹ := one_mul _

/-- The conservative dyadic conversion has enough room for all 2,088,960
    ordered comparisons once the Hoeffding exponent reaches 149. -/
theorem exponential_149_budget :
    (2088960 : ℝ) * Real.exp (-(149 : ℝ)) ≤ (2 : ℝ) ^ (-128 : ℤ) := by
  simpa using exponential_dyadic_budget 128

/-- The integer margin test implies the real tail budget at any bit strength,
    without floating-point rounding. -/
theorem exponential_budget_of_integer_margin_bits (bits n threshold : ℕ)
    (positive_samples : 0 < n)
    (margin : 2 * n * (bits + 21) ≤ threshold ^ 2) :
    (2088960 : ℝ) * Real.exp (- (threshold : ℝ) ^ 2 / (2 * n)) ≤
      (2 : ℝ) ^ (-(bits : ℤ)) := by
  have hden : (0 : ℝ) < 2 * n := by positivity
  have hcast : (2 : ℝ) * n * (bits + 21) ≤ (threshold : ℝ) ^ 2 := by
    exact_mod_cast margin
  have hratio : (bits : ℝ) + 21 ≤ (threshold : ℝ) ^ 2 / (2 * n) := by
    apply (le_div_iff₀ hden).2
    nlinarith [hcast]
  have hexp : Real.exp (- (threshold : ℝ) ^ 2 / (2 * n)) ≤
      Real.exp (-((bits + 21 : ℕ) : ℝ)) :=
    Real.exp_le_exp.mpr (by
      simpa only [Nat.cast_add, Nat.cast_ofNat, neg_div] using neg_le_neg hratio)
  calc
    (2088960 : ℝ) * Real.exp (- (threshold : ℝ) ^ 2 / (2 * n))
        ≤ 2088960 * Real.exp (-((bits + 21 : ℕ) : ℝ)) := by
          exact mul_le_mul_of_nonneg_left hexp (by norm_num)
    _ ≤ (2 : ℝ) ^ (-(bits : ℤ)) := exponential_dyadic_budget bits

/-- The original 128-bit certified-error threshold is an instance of the
    generalized integer-margin theorem. -/
theorem exponential_budget_of_integer_margin (n threshold : ℕ)
    (positive_samples : 0 < n)
    (margin : 2 * n * (128 + 21) ≤ threshold ^ 2) :
    (2088960 : ℝ) * Real.exp (- (threshold : ℝ) ^ 2 / (2 * n)) ≤
      (2 : ℝ) ^ (-128 : ℤ) := by
  simpa using exponential_budget_of_integer_margin_bits 128 n threshold
    positive_samples margin

/-- A gap large enough to clear the proposed margin yields a dyadic
    whole-cookie exhaustion bound. The 21-bit allowance also covers the
    smaller 8,160-event shortfall union. -/
theorem whole_cookie_shortfall_probability_bits
    {Ω : Type*} [MeasurableSpace Ω] (μ : Measure Ω) [IsProbabilityMeasure μ]
    (sample : Fin 32 → ℕ → Ω → Fin 256)
    (target : Fin 32 → Fin 256) (bits n margin : ℕ) (gap : ℝ)
    (independent : ∀ h, iIndepFun (sample h) μ)
    (measurable : ∀ h, ∀ i < n, Measurable (sample h i))
    (probability_gap : ∀ h, ∀ i < n, ∀ rival, rival ≠ target h →
      μ.real {ω | sample h i ω = rival} + gap ≤
        μ.real {ω | sample h i ω = target h})
    (positive_samples : 0 < n)
    (margin_below_gap : 0 ≤ n * gap - margin)
    (shortfall_budget : 2 * n * (bits + 21) ≤ (n * gap - margin) ^ 2) :
    μ.real {ω | ∃ h rival, rival ≠ target h ∧
      byteCountRange (fun i => sample h i ω) n (target h) ≤
        byteCountRange (fun i => sample h i ω) n rival + margin} ≤
      (2 : ℝ) ^ (-(bits : ℤ)) := by
  have htail := whole_cookie_margin_shortfall μ sample target n margin gap
    independent measurable probability_gap margin_below_gap
  have hden : (0 : ℝ) < 2 * n := by positivity
  have hratio : (bits : ℝ) + 21 ≤ (n * gap - margin) ^ 2 / (2 * n) := by
    apply (le_div_iff₀ hden).2
    nlinarith [shortfall_budget]
  have hexp : Real.exp (- (n * gap - margin) ^ 2 / (2 * n)) ≤
      Real.exp (-((bits + 21 : ℕ) : ℝ)) := by
    apply Real.exp_le_exp.mpr
    simpa only [Nat.cast_add, Nat.cast_ofNat, neg_div] using neg_le_neg hratio
  calc
    μ.real {ω | ∃ h rival, rival ≠ target h ∧
        byteCountRange (fun i => sample h i ω) n (target h) ≤
          byteCountRange (fun i => sample h i ω) n rival + margin}
        ≤ 8160 * Real.exp (- (n * gap - margin) ^ 2 / (2 * n)) := htail
    _ ≤ 2088960 * Real.exp (-((bits + 21 : ℕ) : ℝ)) := by
      have hpositive : 0 ≤ Real.exp (- (n * gap - margin) ^ 2 / (2 * n)) :=
        le_of_lt (Real.exp_pos _)
      nlinarith
    _ ≤ (2 : ℝ) ^ (-(bits : ℤ)) := exponential_dyadic_budget bits

set_option maxRecDepth 4096

/-- A whole-cookie certified-error theorem with its concentration bound
    discharged by Mathlib's Hoeffding lemma. Independent fresh samples are
    needed within each histogram, but histograms may depend on each other.
    The integer margin condition is exactly the executable threshold. -/
theorem certified_wrong_cookie_probability_bits
    {Ω : Type*} [MeasurableSpace Ω] (μ : Measure Ω) [IsProbabilityMeasure μ]
    (sample : Fin 32 → ℕ → Ω → Fin 256)
    (counts : Ω → Fin 32 → Fin 256 → Nat)
    (winner : Ω → Fin 32 → Fin 256) (target : Fin 32 → Fin 256)
    (certified : Ω → Prop) (bits n threshold : Nat)
    (counts_eq : ∀ ω h value, counts ω h value =
      byteCountRange (fun i => sample h i ω) n value)
    (margin : ∀ ω, certified ω → ∀ h rival, rival ≠ winner ω h →
      counts ω h rival + threshold ≤ counts ω h (winner ω h))
    (independent : ∀ h, iIndepFun (sample h) μ)
    (measurable : ∀ h, ∀ i < n, Measurable (sample h i))
    (mode : ∀ h, ∀ i < n, ∀ rival,
      μ.real {ω | sample h i ω = rival} ≤
        μ.real {ω | sample h i ω = target h})
    (positive_samples : 0 < n)
    (integer_margin : 2 * n * (bits + 21) ≤ threshold ^ 2) :
    μ.real {ω | certified ω ∧ ∃ h, winner ω h ≠ target h} ≤
      (2 : ℝ) ^ (-(bits : ℤ)) := by
  let bad : (Fin 32 × Fin 256 × Fin 255) → Set Ω := fun i =>
    {ω | counts ω i.1 (i.2.1.succAbove i.2.2) + threshold ≤
        counts ω i.1 i.2.1 ∧ winner ω i.1 = i.2.1 ∧
        target i.1 = i.2.1.succAbove i.2.2}
  have covered :
      {ω | certified ω ∧ ∃ h, winner ω h ≠ target h} ⊆ ⋃ i, bad i :=
    RC4Bias.certified_wrong_mode_covered counts winner target certified threshold margin
  have pairwise (i : Fin 32 × Fin 256 × Fin 255) :
      μ.real (bad i) ≤ Real.exp (- (threshold : ℝ) ^ 2 / (2 * n)) := by
    by_cases heq : target i.1 = i.2.1.succAbove i.2.2
    · have htail := fresh_byte_count_comparison μ (sample i.1) i.2.1
        (target i.1) n threshold (independent i.1)
        (measurable i.1) (fun j hj => mode i.1 j hj i.2.1)
      have hsubset : bad i ⊆
          {ω | byteCountRange (fun j => sample i.1 j ω) n (target i.1) +
            threshold ≤ byteCountRange (fun j => sample i.1 j ω) n i.2.1} := by
        intro ω hω
        have hgap := hω.1
        rw [← heq] at hgap
        simpa [counts_eq] using hgap
      exact (measureReal_mono hsubset).trans htail
    · have hempty : bad i = ∅ := by
        ext ω
        simp [bad, heq]
      simp [hempty, Real.exp_nonneg]
  calc
    μ.real {ω | certified ω ∧ ∃ h, winner ω h ≠ target h}
        ≤ μ.real (⋃ i, bad i) := measureReal_mono covered
    _ ≤ ∑ i, μ.real (bad i) := measureReal_iUnion_fintype_le bad
    _ ≤ ∑ _i : Fin 32 × Fin 256 × Fin 255,
          Real.exp (- (threshold : ℝ) ^ 2 / (2 * n)) :=
      Finset.sum_le_sum (by intro i hi; exact pairwise i)
    _ = (2088960 : ℝ) * Real.exp (- (threshold : ℝ) ^ 2 / (2 * n)) := by
      simp [nsmul_eq_mul]
    _ ≤ (2 : ℝ) ^ (-(bits : ℤ)) :=
      exponential_budget_of_integer_margin_bits bits n threshold
        positive_samples integer_margin

/-- The 128-bit certified-error guarantee retained for callers that do not
    need to reserve a second tail for exhaustion. -/
theorem certified_wrong_cookie_probability
    {Ω : Type*} [MeasurableSpace Ω] (μ : Measure Ω) [IsProbabilityMeasure μ]
    (sample : Fin 32 → ℕ → Ω → Fin 256)
    (counts : Ω → Fin 32 → Fin 256 → Nat)
    (winner : Ω → Fin 32 → Fin 256) (target : Fin 32 → Fin 256)
    (certified : Ω → Prop) (n threshold : Nat)
    (counts_eq : ∀ ω h value, counts ω h value =
      byteCountRange (fun i => sample h i ω) n value)
    (margin : ∀ ω, certified ω → ∀ h rival, rival ≠ winner ω h →
      counts ω h rival + threshold ≤ counts ω h (winner ω h))
    (independent : ∀ h, iIndepFun (sample h) μ)
    (measurable : ∀ h, ∀ i < n, Measurable (sample h i))
    (mode : ∀ h, ∀ i < n, ∀ rival,
      μ.real {ω | sample h i ω = rival} ≤
        μ.real {ω | sample h i ω = target h})
    (positive_samples : 0 < n)
    (integer_margin : 2 * n * (128 + 21) ≤ threshold ^ 2) :
    μ.real {ω | certified ω ∧ ∃ h, winner ω h ≠ target h} ≤
      (2 : ℝ) ^ (-128 : ℤ) :=
  certified_wrong_cookie_probability_bits μ sample counts winner target
    certified 128 n threshold counts_eq margin independent measurable mode
    positive_samples integer_margin

/-- A missing fixed-margin certificate forces some true histogram bin to be
    within that margin of a rival, provided the reported winner is maximal. -/
theorem no_certificate_shortfall_of_maximal_winner
    {Ω : Type*} (sample : Fin 32 → ℕ → Ω → Fin 256)
    (counts : Ω → Fin 32 → Fin 256 → Nat)
    (winner : Ω → Fin 32 → Fin 256) (target : Fin 32 → Fin 256)
    (certified : Ω → Prop) (n threshold : Nat)
    (counts_eq : ∀ ω h value, counts ω h value =
      byteCountRange (fun i => sample h i ω) n value)
    (winner_max : ∀ ω h rival,
      counts ω h rival ≤ counts ω h (winner ω h))
    (certificate_complete : ∀ ω,
      (∀ h rival, rival ≠ winner ω h →
        counts ω h rival + threshold ≤ counts ω h (winner ω h)) → certified ω)
    (ω : Ω) (not_certified : ¬certified ω) :
    ∃ h rival, rival ≠ target h ∧
      byteCountRange (fun i => sample h i ω) n (target h) ≤
        byteCountRange (fun i => sample h i ω) n rival + threshold := by
  have missing : ¬∀ h rival, rival ≠ winner ω h →
      counts ω h rival + threshold ≤ counts ω h (winner ω h) := by
    intro all_margins
    exact not_certified (certificate_complete ω all_margins)
  simp only [not_forall, not_le] at missing
  rcases missing with ⟨h, rival, hne, hshort⟩
  by_cases hcorrect : winner ω h = target h
  · refine ⟨h, rival, ?_, ?_⟩
    · simpa only [← hcorrect] using hne
    · rw [← counts_eq, ← counts_eq]
      rw [← hcorrect]
      omega
  · refine ⟨h, winner ω h, hcorrect, ?_⟩
    rw [← counts_eq, ← counts_eq]
    have hmax := winner_max ω h (target h)
    omega

/-- Conditional total failure: a wrong certified mode or no certificate.
    Each side receives a 129-bit allocation, so their union is at most 2^-128.
    The strict RC4 gap and the estimator-completeness premise remain explicit. -/
theorem conditional_total_failure_probability
    {Ω : Type*} [MeasurableSpace Ω] (μ : Measure Ω) [IsProbabilityMeasure μ]
    (sample : Fin 32 → ℕ → Ω → Fin 256)
    (counts : Ω → Fin 32 → Fin 256 → Nat)
    (winner : Ω → Fin 32 → Fin 256) (target : Fin 32 → Fin 256)
    (certified : Ω → Prop) (n threshold : Nat) (gap : ℝ)
    (counts_eq : ∀ ω h value, counts ω h value =
      byteCountRange (fun i => sample h i ω) n value)
    (margin : ∀ ω, certified ω → ∀ h rival, rival ≠ winner ω h →
      counts ω h rival + threshold ≤ counts ω h (winner ω h))
    (winner_max : ∀ ω h rival,
      counts ω h rival ≤ counts ω h (winner ω h))
    (certificate_complete : ∀ ω,
      (∀ h rival, rival ≠ winner ω h →
        counts ω h rival + threshold ≤ counts ω h (winner ω h)) → certified ω)
    (independent : ∀ h, iIndepFun (sample h) μ)
    (measurable : ∀ h, ∀ i < n, Measurable (sample h i))
    (probability_gap : ∀ h, ∀ i < n, ∀ rival, rival ≠ target h →
      μ.real {ω | sample h i ω = rival} + gap ≤
        μ.real {ω | sample h i ω = target h})
    (positive_samples : 0 < n) (gap_nonnegative : 0 ≤ gap)
    (margin_below_gap : 0 ≤ n * gap - threshold)
    (wrong_answer_budget : 2 * n * (129 + 21) ≤ threshold ^ 2)
    (exhaustion_budget : 2 * n * (129 + 21) ≤ (n * gap - threshold) ^ 2) :
    μ.real {ω | ¬certified ω ∨
      (certified ω ∧ ∃ h, winner ω h ≠ target h)} ≤
      (2 : ℝ) ^ (-128 : ℤ) := by
  let shortfall : Set Ω := {ω | ∃ h rival, rival ≠ target h ∧
      byteCountRange (fun i => sample h i ω) n (target h) ≤
        byteCountRange (fun i => sample h i ω) n rival + threshold}
  let wrong : Set Ω :=
    {ω | certified ω ∧ ∃ h, winner ω h ≠ target h}
  have mode : ∀ h, ∀ i < n, ∀ rival,
      μ.real {ω | sample h i ω = rival} ≤
        μ.real {ω | sample h i ω = target h} := by
    intro h i hi rival
    by_cases heq : rival = target h
    · simp [heq]
    · linarith [probability_gap h i hi rival heq]
  have hwrong : μ.real wrong ≤ (2 : ℝ) ^ (-129 : ℤ) :=
    certified_wrong_cookie_probability_bits μ sample counts winner target
      certified 129 n threshold counts_eq margin independent measurable mode
      positive_samples wrong_answer_budget
  have hshort : μ.real shortfall ≤ (2 : ℝ) ^ (-129 : ℤ) :=
    whole_cookie_shortfall_probability_bits μ sample target 129 n threshold gap
      independent measurable probability_gap positive_samples margin_below_gap
      exhaustion_budget
  have covered :
      {ω | ¬certified ω ∨ (certified ω ∧ ∃ h, winner ω h ≠ target h)} ⊆
        shortfall ∪ wrong := by
    intro ω hω
    rcases hω with hno | hbad
    · exact Or.inl (no_certificate_shortfall_of_maximal_winner sample counts
        winner target certified n threshold counts_eq winner_max
        certificate_complete ω hno)
    · exact Or.inr hbad
  calc
    μ.real {ω | ¬certified ω ∨
        (certified ω ∧ ∃ h, winner ω h ≠ target h)}
        ≤ μ.real (shortfall ∪ wrong) := measureReal_mono covered
    _ ≤ μ.real shortfall + μ.real wrong := measureReal_union_le _ _
    _ ≤ (2 : ℝ) ^ (-129 : ℤ) + (2 : ℝ) ^ (-129 : ℤ) :=
      add_le_add hshort hwrong
    _ = (2 : ℝ) ^ (-128 : ℤ) := by norm_num [zpow_neg]

end Cryptopals.RC4Concentration
