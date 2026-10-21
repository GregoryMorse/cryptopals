import RC4ReferenceCounts
import RC4CorrelationSampling
import RC4BinConcentration
import RC4UniformKeyMeasure
import RC4UniformJoint
import RC4Budget
import Mathlib.Analysis.Complex.ExponentialBounds

/-! Deterministic interpretation of the published count margins.
    Sampling accuracy is a separate probabilistic premise, not a proof
    that the published table is the exact uniform-key population. -/
namespace Cryptopals.RC4ReferenceCalibration

open MeasureTheory ProbabilityTheory

abbrev Byte := Fin 256

theorem mode_gap_of_bin_accuracy
    (counts : Byte → Nat) (p : Byte → ℝ)
    (n margin radius lower : Nat) (mode : Byte)
    (n_positive : 0 < n)
    (count_margin : ∀ value ≠ mode,
      counts value + margin ≤ counts mode)
    (close : ∀ value,
      |p value - (counts value : ℝ) / n| ≤ (radius : ℝ) / n)
    (lower_margin : lower + 2 * radius ≤ margin)
    (value : Byte) (different : value ≠ mode) :
    (lower : ℝ) / n ≤ p mode - p value := by
  have hn : 0 < (n : ℝ) := Nat.cast_pos.mpr n_positive
  have hcount : (counts value : ℝ) + margin ≤ counts mode := by
    exact_mod_cast count_margin value different
  have hmargin : (lower : ℝ) + 2 * radius ≤ margin := by
    exact_mod_cast lower_margin
  have hmode := abs_le.mp (close mode)
  have hvalue := abs_le.mp (close value)
  have count_gap : ((lower : ℝ) + 2 * radius) / n ≤
      (counts mode : ℝ) / n - (counts value : ℝ) / n := by
    rw [← sub_div]
    exact (div_le_div_iff_of_pos_right hn).mpr (by linarith)
  have decomposed : ((lower : ℝ) + 2 * radius) / n =
      (lower : ℝ) / n + 2 * ((radius : ℝ) / n) := by ring
  rw [decomposed] at count_gap
  linarith

theorem z16_gap_of_reference_accuracy
    (p : Byte → ℝ)
    (close : ∀ value : Byte,
      |p value - (RC4ReferenceCounts.z16Count value : ℝ) /
        RC4ReferenceCounts.sampleCount| ≤
        (RC4ReferenceCounts.radiusCount : ℝ) /
          RC4ReferenceCounts.sampleCount)
    (value : Byte) (different : value ≠ 240) :
    (4139207397 : ℝ) / RC4ReferenceCounts.sampleCount ≤
      p 240 - p value := by
  exact mode_gap_of_bin_accuracy RC4ReferenceCounts.z16Count p
    RC4ReferenceCounts.sampleCount 4238462747 RC4ReferenceCounts.radiusCount
    4139207397 240 (by decide) RC4ReferenceCounts.z16Count_mode_margin
    close (by decide) value different

theorem z32_gap_of_reference_accuracy
    (p : Byte → ℝ)
    (close : ∀ value : Byte,
      |p value - (RC4ReferenceCounts.z32Count value : ℝ) /
        RC4ReferenceCounts.sampleCount| ≤
        (RC4ReferenceCounts.radiusCount : ℝ) /
          RC4ReferenceCounts.sampleCount)
    (value : Byte) (different : value ≠ 224) :
    (2608348203 : ℝ) / RC4ReferenceCounts.sampleCount ≤
      p 224 - p value := by
  exact mode_gap_of_bin_accuracy RC4ReferenceCounts.z32Count p
    RC4ReferenceCounts.sampleCount 2707603553 RC4ReferenceCounts.radiusCount
    2608348203 224 (by decide) RC4ReferenceCounts.z32Count_mode_margin
    close (by decide) value different

/-- For the published sample size, this radius clears the conservative
    70-unit Hoeffding exponent threshold. -/
theorem reference_radius_guard :
    70 * RC4ReferenceCounts.sampleCount ≤
      RC4ReferenceCounts.radiusCount ^ 2 := by decide

/-- Union-bound budget for two positions, 256 bins each, and both tails.
    It applies to a fresh, independent calibration experiment; the table's
    observed values alone do not establish its sampling premise. -/
theorem reference_bin_tail_budget :
    (1024 : ℝ) * Real.exp
      (-2 * RC4ReferenceCounts.sampleCount *
        ((RC4ReferenceCounts.radiusCount : ℝ) /
          RC4ReferenceCounts.sampleCount) ^ 2) ≤
      (2 : ℝ) ^ (-130 : ℤ) := by
  have hn : (0 : ℝ) < RC4ReferenceCounts.sampleCount := by
    norm_num [RC4ReferenceCounts.sampleCount]
  have hg : (70 : ℝ) * RC4ReferenceCounts.sampleCount ≤
      RC4ReferenceCounts.radiusCount ^ 2 := by
    exact_mod_cast reference_radius_guard
  have hexponent : (70 : ℝ) ≤
      RC4ReferenceCounts.sampleCount *
        ((RC4ReferenceCounts.radiusCount : ℝ) /
          RC4ReferenceCounts.sampleCount) ^ 2 := by
    have hq : (70 : ℝ) ≤
        (RC4ReferenceCounts.radiusCount : ℝ) ^ 2 /
          RC4ReferenceCounts.sampleCount :=
      (le_div_iff₀ hn).mpr hg
    convert hq using 1; field_simp
  have hbase : Real.exp (-1) ≤ (1 : ℝ) / 2 :=
    le_of_lt Real.exp_neg_one_lt_half
  have hpow : Real.exp (-1) ^ 140 ≤ ((1 : ℝ) / 2) ^ 140 :=
    pow_le_pow_left₀ (le_of_lt (Real.exp_pos _)) hbase _
  have heq : Real.exp (-(140 : ℝ)) = Real.exp (-1) ^ 140 := by
    simpa using (Real.exp_nat_mul (-1) 140)
  have hmono : Real.exp
      (-2 * RC4ReferenceCounts.sampleCount *
        ((RC4ReferenceCounts.radiusCount : ℝ) /
          RC4ReferenceCounts.sampleCount) ^ 2) ≤
      Real.exp (-(140 : ℝ)) :=
    Real.exp_le_exp.mpr (by linarith)
  calc
    _ ≤ 1024 * Real.exp (-(140 : ℝ)) :=
      mul_le_mul_of_nonneg_left hmono (by norm_num)
    _ = 1024 * Real.exp (-1) ^ 140 := by rw [heq]
    _ ≤ 1024 * ((1 : ℝ) / 2) ^ 140 :=
      mul_le_mul_of_nonneg_left hpow (by norm_num)
    _ = (2 : ℝ) ^ (-130 : ℤ) := by norm_num [zpow_neg]

/-- A fresh calibration experiment has at most the stated chance that
    *any* of its 512 byte bins misses the selected accuracy radius.
    Samples need only be independent within each position's sequence. -/
theorem fresh_reference_accuracy_measure_130
    {Ω : Type*} [MeasurableSpace Ω]
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (sample : Fin 2 → ℕ → Ω → Byte)
    (p : Fin 2 → Byte → ℝ)
    (independent : ∀ position, iIndepFun (sample position) μ)
    (measurable : ∀ position i, i < RC4ReferenceCounts.sampleCount →
      Measurable (sample position i))
    (same_probability : ∀ position value i,
      i < RC4ReferenceCounts.sampleCount →
      μ.real {outcome | sample position i outcome = value} = p position value) :
    μ.real {outcome | ∃ position : Fin 2, ∃ value : Byte,
      (RC4ReferenceCounts.radiusCount : ℝ) /
        RC4ReferenceCounts.sampleCount ≤
      |(RC4BinConcentration.byteCountRange
        (fun i => sample position i outcome)
        RC4ReferenceCounts.sampleCount value : ℝ) /
          RC4ReferenceCounts.sampleCount - p position value|} ≤
      (2 : ℝ) ^ (-130 : ℤ) := by
  let epsilon : ℝ := (RC4ReferenceCounts.radiusCount : ℝ) /
    RC4ReferenceCounts.sampleCount
  let bad : Fin 2 × Byte → Set Ω := fun index =>
    {outcome | epsilon ≤
      |(RC4BinConcentration.byteCountRange
        (fun i => sample index.1 i outcome)
        RC4ReferenceCounts.sampleCount index.2 : ℝ) /
          RC4ReferenceCounts.sampleCount - p index.1 index.2|}
  have htail (index : Fin 2 × Byte) :
      μ.real (bad index) ≤
        2 * Real.exp (-2 * RC4ReferenceCounts.sampleCount * epsilon ^ 2) := by
    exact RC4BinConcentration.fresh_byte_bin_frequency_tail μ
      (sample index.1) index.2 RC4ReferenceCounts.sampleCount
      (p index.1 index.2) epsilon (by decide) (by positivity)
      (independent index.1) (measurable index.1)
      (same_probability index.1 index.2)
  have event_eq :
      {outcome | ∃ position : Fin 2, ∃ value : Byte,
        (RC4ReferenceCounts.radiusCount : ℝ) /
          RC4ReferenceCounts.sampleCount ≤
        |(RC4BinConcentration.byteCountRange
          (fun i => sample position i outcome)
          RC4ReferenceCounts.sampleCount value : ℝ) /
            RC4ReferenceCounts.sampleCount - p position value|} =
        ⋃ index : Fin 2 × Byte, bad index := by
    ext outcome
    simp only [Set.mem_ofPred_eq, Set.mem_iUnion, bad, epsilon]
    exact ⟨fun ⟨position, value, h⟩ => ⟨(position, value), h⟩,
      fun ⟨index, h⟩ => ⟨index.1, index.2, h⟩⟩
  rw [event_eq]
  calc
    μ.real (⋃ index : Fin 2 × Byte, bad index) ≤
        ∑ index : Fin 2 × Byte, μ.real (bad index) :=
      measureReal_iUnion_fintype_le bad
    _ ≤ ∑ _index : Fin 2 × Byte,
        2 * Real.exp (-2 * RC4ReferenceCounts.sampleCount * epsilon ^ 2) := by
      apply Finset.sum_le_sum
      intro index _
      exact htail index
    _ = 1024 * Real.exp (-2 * RC4ReferenceCounts.sampleCount * epsilon ^ 2) := by
      norm_num; ring
    _ ≤ (2 : ℝ) ^ (-130 : ℤ) := reference_bin_tail_budget

def referenceCount (position : Fin 2) (value : Byte) : Nat :=
  if position = 0 then RC4ReferenceCounts.z16Count value
  else RC4ReferenceCounts.z32Count value

def referenceSeparated (p : Fin 2 → Byte → ℝ) : Prop :=
  (∀ value : Byte, value ≠ 240 →
    (4139207397 : ℝ) / RC4ReferenceCounts.sampleCount ≤
      p 0 240 - p 0 value) ∧
  (∀ value : Byte, value ≠ 224 →
    (2608348203 : ℝ) / RC4ReferenceCounts.sampleCount ≤
      p 1 224 - p 1 value)

/-- An observed table exactly matching the published rows gives the
    stated population gaps whenever every empirical bin is accurate. -/
theorem reference_match_and_accuracy_imply_separation
    (sample : Fin 2 → ℕ → Ω → Byte)
    (p : Fin 2 → Byte → ℝ) (outcome : Ω)
    (count_match : ∀ position value,
      RC4BinConcentration.byteCountRange
        (fun i => sample position i outcome)
        RC4ReferenceCounts.sampleCount value = referenceCount position value)
    (accurate : ∀ position value,
      ¬ (RC4ReferenceCounts.radiusCount : ℝ) /
        RC4ReferenceCounts.sampleCount ≤
      |(RC4BinConcentration.byteCountRange
        (fun i => sample position i outcome)
        RC4ReferenceCounts.sampleCount value : ℝ) /
          RC4ReferenceCounts.sampleCount - p position value|) :
    referenceSeparated p := by
  have close16 (value : Byte) :
      |p 0 value - (RC4ReferenceCounts.z16Count value : ℝ) /
        RC4ReferenceCounts.sampleCount| ≤
        (RC4ReferenceCounts.radiusCount : ℝ) /
          RC4ReferenceCounts.sampleCount := by
    have h := accurate 0 value
    rw [count_match 0 value] at h
    simp only [referenceCount, ↓reduceIte] at h
    rw [abs_sub_comm]
    exact le_of_lt (lt_of_not_ge h)
  have close32 (value : Byte) :
      |p 1 value - (RC4ReferenceCounts.z32Count value : ℝ) /
        RC4ReferenceCounts.sampleCount| ≤
        (RC4ReferenceCounts.radiusCount : ℝ) /
          RC4ReferenceCounts.sampleCount := by
    have h := accurate 1 value
    rw [count_match 1 value] at h
    simp only [referenceCount, Fin.isValue, one_ne_zero, ↓reduceIte] at h
    rw [abs_sub_comm]
    exact le_of_lt (lt_of_not_ge h)
  exact ⟨z16_gap_of_reference_accuracy (p 0) close16,
    z32_gap_of_reference_accuracy (p 1) close32⟩

/-- For a predeclared fresh calibration experiment, seeing the exact
    published table while its claimed population separation is false is
    an event of probability at most `2^-130`. This is a frequentist
    coverage statement, not a deterministic proof that the fixed table
    has the claimed population parameters. -/
theorem reference_match_false_separation_measure_130
    {Ω : Type*} [MeasurableSpace Ω]
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (sample : Fin 2 → ℕ → Ω → Byte)
    (p : Fin 2 → Byte → ℝ)
    (independent : ∀ position, iIndepFun (sample position) μ)
    (measurable : ∀ position i, i < RC4ReferenceCounts.sampleCount →
      Measurable (sample position i))
    (same_probability : ∀ position value i,
      i < RC4ReferenceCounts.sampleCount →
      μ.real {outcome | sample position i outcome = value} = p position value) :
    μ.real {outcome |
      (∀ position value,
        RC4BinConcentration.byteCountRange
          (fun i => sample position i outcome)
          RC4ReferenceCounts.sampleCount value = referenceCount position value) ∧
      ¬ referenceSeparated p} ≤
      (2 : ℝ) ^ (-130 : ℤ) := by
  have hbound := fresh_reference_accuracy_measure_130 μ sample p independent
    measurable same_probability
  exact (measureReal_mono (by
    intro outcome ⟨count_match, not_separated⟩
    by_contra no_bad_bin
    have accurate (position : Fin 2) (value : Byte) :
        ¬ (RC4ReferenceCounts.radiusCount : ℝ) /
          RC4ReferenceCounts.sampleCount ≤
        |(RC4BinConcentration.byteCountRange
          (fun i => sample position i outcome)
          RC4ReferenceCounts.sampleCount value : ℝ) /
            RC4ReferenceCounts.sampleCount - p position value| := by
      intro bad_bin
      exact no_bad_bin ⟨position, value, bad_bin⟩
    exact not_separated (reference_match_and_accuracy_imply_separation
      sample p outcome count_match accurate))
    (by finiteness)).trans hbound

def outputPosition (position : Fin 2) : Nat :=
  if position = 0 then 15 else 31

/-- The RC4 population used by the calibration claim is the exact
    128-bit-key finite distribution, not a paper approximation. -/
noncomputable def uniformKeyPopulation (position : Fin 2) (value : Byte) : ℝ :=
  RC4UniformBias.byteProbability (outputPosition position) value

def modeByte (position : Fin 2) : Byte :=
  if position = 0 then 240 else 224

/-- The weaker of the two concrete reference margins is a common
    gap for every rival at either RC4 position. -/
theorem reference_minimum_mode_gap
    (separated : referenceSeparated uniformKeyPopulation)
    (position : Fin 2) (rival : Byte)
    (different : rival ≠ modeByte position) :
    (2608348203 : ℝ) / RC4ReferenceCounts.sampleCount ≤
      uniformKeyPopulation position (modeByte position) -
        uniformKeyPopulation position rival := by
  fin_cases position
  · have h := separated.1 rival (by simpa [modeByte] using different)
    have hn : (0 : ℝ) < RC4ReferenceCounts.sampleCount := by
      norm_num [RC4ReferenceCounts.sampleCount]
    simpa [modeByte] using
      (show (2608348203 : ℝ) / RC4ReferenceCounts.sampleCount ≤
          uniformKeyPopulation 0 240 - uniformKeyPopulation 0 rival from
        le_trans (by apply (div_le_div_iff_of_pos_right hn).mpr; norm_num) h)
  · simpa [modeByte] using
      separated.2 rival (by simpa [modeByte] using different)

/-- XOR by the unknown cookie byte moves the unique population mode and
    preserves its numerical gap against every incorrect ciphertext byte. -/
theorem reference_ciphertext_mode_gap
    (separated : referenceSeparated uniformKeyPopulation)
    (position : Fin 2) (plaintext rival : Byte)
    (different : rival ≠ plaintext ^^^ modeByte position) :
    uniformKeyPopulation position (plaintext ^^^ rival) +
        (2608348203 : ℝ) / RC4ReferenceCounts.sampleCount ≤
      uniformKeyPopulation position (plaintext ^^^
        (plaintext ^^^ modeByte position)) := by
  have shifted_different : plaintext ^^^ rival ≠ modeByte position := by
    intro equal
    apply different
    calc
      rival = plaintext ^^^ (plaintext ^^^ rival) :=
        (RC4Core.xor_left_twice plaintext rival).symm
      _ = plaintext ^^^ modeByte position := by rw [equal]
  have gap := reference_minimum_mode_gap separated position
    (plaintext ^^^ rival) shifted_different
  rw [RC4Core.xor_left_twice]
  linarith

theorem uniform_population_eq_joint_distribution
    (position : Fin 2) (value : Byte) :
    uniformKeyPopulation position value =
      RC4UniformJoint.distribution position value := by
  fin_cases position <;>
    rfl

theorem reference_gap_for_modeled_cookie_position
    (separated : referenceSeparated uniformKeyPopulation)
    (cookie : Fin 30 → Byte) (position : Fin 30) (rival : Byte)
    (different : rival ≠ cookie position ^^^
      modeByte (RC4SampleHist.alignment position)) :
    RC4UniformJoint.distribution (RC4SampleHist.alignment position)
        (cookie position ^^^ rival) +
      (2608348203 : ℝ) / RC4ReferenceCounts.sampleCount ≤
    RC4UniformJoint.distribution (RC4SampleHist.alignment position)
      (cookie position ^^^
        (cookie position ^^^ modeByte (RC4SampleHist.alignment position))) := by
  simpa only [uniform_population_eq_joint_distribution] using
    reference_ciphertext_mode_gap separated
      (RC4SampleHist.alignment position) (cookie position) rival different

/-- Exact host mode-estimator budget if the true population gap is at least
    the empirical lower bound established on the calibration-accuracy event. -/
theorem reference_conditional_mode_budget :
    RC4Budget.sampleBudget 2608348203 RC4ReferenceCounts.sampleCount 150 =
      218348306783 := by
  norm_num [RC4Budget.sampleBudget, RC4ReferenceCounts.sampleCount]

theorem reference_conditional_query_count :
    17 * RC4Budget.sampleBudget 2608348203
      RC4ReferenceCounts.sampleCount 150 = 3711921215311 := by
  rw [reference_conditional_mode_budget]

/-- Both hosts make one additional oracle call to discover cookie length. -/
theorem reference_conditional_host_query_count :
    1 + 17 * RC4Budget.sampleBudget 2608348203
      RC4ReferenceCounts.sampleCount 150 = 3711921215312 := by
  rw [reference_conditional_query_count]

/-- Uniform, independent 128-bit RC4 keys instantiate the reference-table
    confidence theorem. The observed table must still be verified to come
    from such a predeclared draw; this theorem does not infer that from its
    published hash. -/
theorem uniform_key_reference_match_false_separation_130
    {Ω : Type*} [MeasurableSpace Ω]
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (draw : Fin 2 → ℕ → Ω → RC4Core.Key)
    (independent : ∀ position, iIndepFun (draw position) μ)
    (measurable : ∀ position i, i < RC4ReferenceCounts.sampleCount →
      Measurable (draw position i))
    (uniform : ∀ position i, i < RC4ReferenceCounts.sampleCount →
      ∀ key : RC4Core.Key,
        μ.real {outcome | draw position i outcome = key} =
          1 / (Fintype.card RC4Core.Key : ℝ)) :
    μ.real {outcome |
      (∀ position value,
        RC4BinConcentration.byteCountRange
          (fun i => RC4Core.keyByte (draw position i outcome)
            (outputPosition position))
          RC4ReferenceCounts.sampleCount value = referenceCount position value) ∧
      ¬ referenceSeparated uniformKeyPopulation} ≤
      (2 : ℝ) ^ (-130 : ℤ) := by
  let sample : Fin 2 → ℕ → Ω → Byte :=
    fun position i outcome => RC4Core.keyByte (draw position i outcome)
      (outputPosition position)
  have byte_measurable (position : Fin 2) :
      Measurable (fun key : RC4Core.Key =>
        RC4Core.keyByte key (outputPosition position)) :=
    measurable_of_finite _
  have sample_independent (position : Fin 2) : iIndepFun (sample position) μ := by
    exact (independent position).comp
      (fun _ key => RC4Core.keyByte key (outputPosition position))
      (fun _ => byte_measurable position)
  have sample_measurable (position : Fin 2) (i : ℕ)
      (hi : i < RC4ReferenceCounts.sampleCount) :
      Measurable (sample position i) :=
    (byte_measurable position).comp (measurable position i hi)
  have sample_law (position : Fin 2) (value : Byte) (i : ℕ)
      (hi : i < RC4ReferenceCounts.sampleCount) :
      μ.real {outcome | sample position i outcome = value} =
        uniformKeyPopulation position value := by
    exact RC4UniformKeyMeasure.key_byte_law_of_uniform_key μ
      (draw position i) (measurable position i hi)
      (uniform position i hi) (outputPosition position) value
  exact reference_match_false_separation_measure_130 μ sample
    uniformKeyPopulation sample_independent sample_measurable sample_law

/-- The published table sampled both bytes from each generated key. The
    two byte streams may be dependent within a key; only distinct keys in
    the sequence must be independent. -/
theorem shared_key_reference_match_false_separation_130
    {Ω : Type*} [MeasurableSpace Ω]
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (draw : ℕ → Ω → RC4Core.Key)
    (independent : iIndepFun draw μ)
    (measurable : ∀ i < RC4ReferenceCounts.sampleCount, Measurable (draw i))
    (uniform : ∀ i, i < RC4ReferenceCounts.sampleCount →
      ∀ key : RC4Core.Key,
        μ.real {outcome | draw i outcome = key} =
          1 / (Fintype.card RC4Core.Key : ℝ)) :
    μ.real {outcome |
      (∀ position value,
        RC4BinConcentration.byteCountRange
          (fun i => RC4Core.keyByte (draw i outcome)
            (outputPosition position))
          RC4ReferenceCounts.sampleCount value = referenceCount position value) ∧
      ¬ referenceSeparated uniformKeyPopulation} ≤
      (2 : ℝ) ^ (-130 : ℤ) := by
  exact uniform_key_reference_match_false_separation_130 μ
    (fun _ i => draw i) (fun _ => independent)
    (fun _ i hi => measurable i hi) (fun _ i hi key => uniform i hi key)

end Cryptopals.RC4ReferenceCalibration
