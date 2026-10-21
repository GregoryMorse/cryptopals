import RC4Correlation

/-! Deterministic finite-calibration bridge for the exact RC4 correlation score.
    Probabilistic bin concentration and an actual-key RC4 gap remain separate. -/
namespace Cryptopals.RC4CorrelationSampling

open Cryptopals.RC4Correlation

abbrev Byte := Fin 256

abbrev Histogram := Byte → Nat

noncomputable def frequency (counts : Histogram) (sampleCount : Nat) : Byte → ℝ :=
  fun value => (counts value : ℝ) / sampleCount

def dot (left right : Byte → ℝ) : ℝ :=
  ∑ value : Byte, left value * right value

def observedScore (ciphertext calibration : Byte → ℝ) (delta : Byte) : ℝ :=
  dot (fun value => ciphertext (value ^^^ delta)) calibration

/-- Normalizing both integer histograms preserves the exact candidate ranking. -/
theorem observed_score_counts (counts calibration : Histogram)
    (n m : Nat) (delta : Byte) :
    observedScore (frequency counts n) (frequency calibration m) delta =
      (RC4Correlation.score counts calibration delta : ℝ) / (n * m) := by
  simp only [observedScore, dot, frequency, RC4Correlation.score,
    Nat.cast_sum, Nat.cast_mul]
  rw [Finset.sum_div]
  apply Finset.sum_congr rfl
  intro value _
  ring

theorem frequency_normalized (counts : Histogram) (n : Nat)
    (sum_counts : (∑ value : Byte, counts value) = n) (positive : 0 < n) :
    (∑ value : Byte, frequency counts n value) = 1 := by
  simp only [frequency, ← Finset.sum_div, ← Nat.cast_sum, sum_counts]
  exact div_self (by exact_mod_cast (Nat.ne_of_gt positive))

theorem winner_correct_of_normalized_gap (counts calibration : Histogram)
    (n m : Nat) (n_positive : 0 < n) (m_positive : 0 < m)
    (plaintext : Byte)
    (separated : ∀ candidate ≠ plaintext,
      observedScore (frequency counts n) (frequency calibration m) candidate <
        observedScore (frequency counts n) (frequency calibration m) plaintext) :
    RC4Correlation.winner counts calibration = plaintext := by
  apply RC4Correlation.winner_correct_of_strict_separation
  intro candidate different
  have h := separated candidate different
  rw [observed_score_counts, observed_score_counts] at h
  have denominator_positive : 0 < (n : ℝ) * m :=
    mul_pos (Nat.cast_pos.mpr n_positive) (Nat.cast_pos.mpr m_positive)
  exact_mod_cast (div_lt_div_iff_of_pos_right denominator_positive).mp h

private theorem dot_le_of_coordinate_le (left right weights : Byte → ℝ)
    (epsilon : ℝ) (nonnegative : ∀ value, 0 ≤ weights value)
    (normalized : (∑ value : Byte, weights value) = 1)
    (close : ∀ value, left value ≤ right value + epsilon) :
    dot left weights ≤ dot right weights + epsilon := by
  calc
    dot left weights ≤ dot (fun value => right value + epsilon) weights := by
      unfold dot
      apply Finset.sum_le_sum
      intro value _
      exact mul_le_mul_of_nonneg_right (close value) (nonnegative value)
    _ = dot right weights + epsilon := by
      simp only [dot, add_mul, Finset.sum_add_distrib,
        ← Finset.mul_sum, normalized, mul_one]

private theorem dot_comm (left right : Byte → ℝ) :
    dot left right = dot right left := by
  unfold dot
  apply Finset.sum_congr rfl
  intro value _
  ring

/-- Every empirical bin within epsilon of its population bin implies a
    two-epsilon bound on the normalized two-sample cross-correlation. -/
theorem observed_score_deviation
    (p ciphertext calibration : Byte → ℝ) (delta : Byte) (epsilon : ℝ)
    (p_nonnegative : ∀ value, 0 ≤ p value)
    (p_normalized : (∑ value : Byte, p value) = 1)
    (calibration_nonnegative : ∀ value, 0 ≤ calibration value)
    (calibration_normalized : (∑ value : Byte, calibration value) = 1)
    (ciphertext_close : ∀ value, |ciphertext value - p value| ≤ epsilon)
    (calibration_close : ∀ value, |calibration value - p value| ≤ epsilon) :
    |observedScore ciphertext calibration delta -
      RC4Correlation.populationScore p delta| ≤ 2 * epsilon := by
  have first_upper := dot_le_of_coordinate_le
    (fun value => ciphertext (value ^^^ delta))
    (fun value => p (value ^^^ delta)) calibration epsilon
    calibration_nonnegative calibration_normalized (by
      intro value
      have h := abs_le.mp (ciphertext_close (value ^^^ delta))
      linarith)
  have first_lower := dot_le_of_coordinate_le
    (fun value => p (value ^^^ delta))
    (fun value => ciphertext (value ^^^ delta)) calibration epsilon
    calibration_nonnegative calibration_normalized (by
      intro value
      have h := abs_le.mp (ciphertext_close (value ^^^ delta))
      linarith)
  have shifted_normalized :
      (∑ value : Byte, p (value ^^^ delta)) = 1 := by
    rw [RC4Affinity.sum_shift, p_normalized]
  have second_upper := dot_le_of_coordinate_le calibration p
    (fun value => p (value ^^^ delta)) epsilon
    (fun value => p_nonnegative _) shifted_normalized (by
      intro value
      have h := abs_le.mp (calibration_close value)
      linarith)
  have second_lower := dot_le_of_coordinate_le p calibration
    (fun value => p (value ^^^ delta)) epsilon
    (fun value => p_nonnegative _) shifted_normalized (by
      intro value
      have h := abs_le.mp (calibration_close value)
      linarith)
  rw [dot_comm calibration (fun value => p (value ^^^ delta))] at second_upper
  rw [dot_comm p (fun value => p (value ^^^ delta))] at second_upper
  rw [dot_comm p (fun value => p (value ^^^ delta))] at second_lower
  rw [dot_comm calibration (fun value => p (value ^^^ delta))] at second_lower
  change |dot (fun value => ciphertext (value ^^^ delta)) calibration -
    dot (fun value => p (value ^^^ delta)) p| ≤ 2 * epsilon
  apply abs_le.mpr
  constructor <;> linarith

/-- If all empirical scores are accurate to two epsilon, a population gap
    greater than four epsilon prevents any displaced candidate from winning. -/
theorem observed_correct_of_gap
    (p ciphertext calibration : Byte → ℝ) (delta : Byte) (epsilon gap : ℝ)
    (p_nonnegative : ∀ value, 0 ≤ p value)
    (p_normalized : (∑ value : Byte, p value) = 1)
    (calibration_nonnegative : ∀ value, 0 ≤ calibration value)
    (calibration_normalized : (∑ value : Byte, calibration value) = 1)
    (ciphertext_close : ∀ value, |ciphertext value - p value| ≤ epsilon)
    (calibration_close : ∀ value, |calibration value - p value| ≤ epsilon)
    (population_gap : gap ≤ RC4Correlation.populationScore p 0 -
      RC4Correlation.populationScore p delta)
    (large_gap : 4 * epsilon < gap) :
    observedScore ciphertext calibration delta <
      observedScore ciphertext calibration 0 := by
  have correct := abs_le.mp (observed_score_deviation p ciphertext calibration 0
    epsilon p_nonnegative p_normalized calibration_nonnegative calibration_normalized
    ciphertext_close calibration_close)
  have wrong := abs_le.mp (observed_score_deviation p ciphertext calibration delta
    epsilon p_nonnegative p_normalized calibration_nonnegative calibration_normalized
    ciphertext_close calibration_close)
  linarith

/-- A stronger population gap leaves a strictly positive certificate margin
    after both observed scores incur their two-epsilon errors. -/
theorem observed_certificate_margin_of_gap
    (p ciphertext calibration : Byte → ℝ) (delta : Byte)
    (epsilon gap : ℝ)
    (p_nonnegative : ∀ value, 0 ≤ p value)
    (p_normalized : (∑ value : Byte, p value) = 1)
    (calibration_nonnegative : ∀ value, 0 ≤ calibration value)
    (calibration_normalized : (∑ value : Byte, calibration value) = 1)
    (ciphertext_close : ∀ value, |ciphertext value - p value| ≤ epsilon)
    (calibration_close : ∀ value, |calibration value - p value| ≤ epsilon)
    (population_gap : gap ≤ RC4Correlation.populationScore p 0 -
      RC4Correlation.populationScore p delta)
    (large_gap : 8 * epsilon < gap) :
    observedScore ciphertext calibration delta + 4 * epsilon <
      observedScore ciphertext calibration 0 := by
  have correct := abs_le.mp (observed_score_deviation p ciphertext calibration 0
    epsilon p_nonnegative p_normalized calibration_nonnegative calibration_normalized
    ciphertext_close calibration_close)
  have wrong := abs_le.mp (observed_score_deviation p ciphertext calibration delta
    epsilon p_nonnegative p_normalized calibration_nonnegative calibration_normalized
    ciphertext_close calibration_close)
  linarith

/-- An observed score advantage greater than four bin-error radii cannot
    belong to a wrong XOR displacement. This gives a data-dependent
    certificate without assuming a quantitative RC4 population gap. -/
theorem wrong_displacement_margin_le_four_epsilon
    (p ciphertext calibration : Byte → ℝ) (delta : Byte) (epsilon : ℝ)
    (p_nonnegative : ∀ value, 0 ≤ p value)
    (p_normalized : (∑ value : Byte, p value) = 1)
    (calibration_nonnegative : ∀ value, 0 ≤ calibration value)
    (calibration_normalized : (∑ value : Byte, calibration value) = 1)
    (ciphertext_close : ∀ value, |ciphertext value - p value| ≤ epsilon)
    (calibration_close : ∀ value, |calibration value - p value| ≤ epsilon) :
    observedScore ciphertext calibration delta -
      observedScore ciphertext calibration 0 ≤ 4 * epsilon := by
  have hdelta := abs_le.mp (observed_score_deviation p ciphertext calibration
    delta epsilon p_nonnegative p_normalized calibration_nonnegative
    calibration_normalized ciphertext_close calibration_close)
  have hzero := abs_le.mp (observed_score_deviation p ciphertext calibration
    0 epsilon p_nonnegative p_normalized calibration_nonnegative
    calibration_normalized ciphertext_close calibration_close)
  have hpopulation := RC4Correlation.population_gap_eq_half_squared_distance p delta
  have hnonnegative : 0 ≤ RC4Correlation.populationScore p 0 -
      RC4Correlation.populationScore p delta := by
    rw [hpopulation]
    apply div_nonneg
    · apply Finset.sum_nonneg
      intro value _
      exact sq_nonneg _
    · norm_num
  linarith

/-- The data-chosen byte may be certified by its observed advantage over
    every rival. No positive population gap is required for soundness. -/
theorem certified_byte_correct_of_bin_accuracy
    (p ciphertext calibration : Byte → ℝ) (plaintext selected : Byte)
    (epsilon : ℝ)
    (p_nonnegative : ∀ value, 0 ≤ p value)
    (p_normalized : (∑ value : Byte, p value) = 1)
    (calibration_nonnegative : ∀ value, 0 ≤ calibration value)
    (calibration_normalized : (∑ value : Byte, calibration value) = 1)
    (ciphertext_close : ∀ value, |ciphertext value - p value| ≤ epsilon)
    (calibration_close : ∀ value, |calibration value - p value| ≤ epsilon)
    (certified : ∀ candidate ≠ selected,
      observedScore ciphertext calibration (candidate ^^^ plaintext) +
        4 * epsilon <
      observedScore ciphertext calibration (selected ^^^ plaintext)) :
    selected = plaintext := by
  by_contra wrong
  have h := certified plaintext (Ne.symm wrong)
  simp only [Fin.xor_self] at h
  have bound := wrong_displacement_margin_le_four_epsilon p ciphertext
    calibration (selected ^^^ plaintext) epsilon p_nonnegative p_normalized
    calibration_nonnegative calibration_normalized ciphertext_close
    calibration_close
  linarith

/-- The observable ciphertext score is exactly the keystream score at the
    candidate displaced by the unknown plaintext byte. -/
theorem observed_score_ciphertext_shift
    (counts calibration : Histogram) (n : Nat) (plaintext candidate : Byte) :
    observedScore
      (frequency (fun value => counts (value ^^^ plaintext)) n)
      (frequency calibration n) candidate =
    observedScore (frequency counts n) (frequency calibration n)
      (candidate ^^^ plaintext) := by
  simp only [observedScore, dot, frequency]
  apply Finset.sum_congr rfl
  intro value _
  simp only [Fin.xor_assoc (by decide : 256 = 2 ^ 8)]

theorem certified_shifted_byte_correct_of_bin_accuracy
    (p : Byte → ℝ) (counts calibration : Histogram) (n : Nat)
    (plaintext selected : Byte) (epsilon : ℝ)
    (n_positive : 0 < n)
    (calibration_sum : (∑ value : Byte, calibration value) = n)
    (p_nonnegative : ∀ value, 0 ≤ p value)
    (p_normalized : (∑ value : Byte, p value) = 1)
    (counts_close : ∀ value, |frequency counts n value - p value| ≤ epsilon)
    (calibration_close : ∀ value,
      |frequency calibration n value - p value| ≤ epsilon)
    (certified : ∀ candidate ≠ selected,
      observedScore
        (frequency (fun value => counts (value ^^^ plaintext)) n)
        (frequency calibration n) candidate + 4 * epsilon <
      observedScore
        (frequency (fun value => counts (value ^^^ plaintext)) n)
        (frequency calibration n) selected) :
    selected = plaintext := by
  apply certified_byte_correct_of_bin_accuracy p (frequency counts n)
    (frequency calibration n) plaintext selected epsilon p_nonnegative
    p_normalized
  · intro value
    unfold frequency
    exact div_nonneg (Nat.cast_nonneg _) (Nat.cast_nonneg _)
  · exact frequency_normalized calibration n calibration_sum n_positive
  · exact counts_close
  · exact calibration_close
  · intro candidate different
    simpa only [observed_score_ciphertext_shift] using
      certified candidate different

/-- The host's arbitrary-precision integer margin guard is exactly the
    strict normalized score margin used by the certificate theorem. -/
theorem integer_margin_implies_observed_margin
    (counts calibration : Histogram) (n numerator denominator : Nat)
    (selected rival : Byte) (n_positive : 0 < n)
    (denominator_positive : 0 < denominator)
    (guard : (RC4Correlation.score counts calibration rival : ℝ) * denominator +
      4 * numerator * n ^ 2 <
      (RC4Correlation.score counts calibration selected : ℝ) * denominator) :
    observedScore (frequency counts n) (frequency calibration n) rival +
      4 * ((numerator : ℝ) / denominator) <
    observedScore (frequency counts n) (frequency calibration n) selected := by
  rw [observed_score_counts, observed_score_counts]
  have hn : 0 < (n : ℝ) := Nat.cast_pos.mpr n_positive
  have hd : 0 < (denominator : ℝ) := Nat.cast_pos.mpr denominator_positive
  field_simp
  nlinarith [guard]

theorem observed_margin_implies_integer_margin
    (counts calibration : Histogram) (n numerator denominator : Nat)
    (selected rival : Byte) (n_positive : 0 < n)
    (denominator_positive : 0 < denominator)
    (margin :
      observedScore (frequency counts n) (frequency calibration n) rival +
        4 * ((numerator : ℝ) / denominator) <
      observedScore (frequency counts n) (frequency calibration n) selected) :
    (RC4Correlation.score counts calibration rival : ℝ) * denominator +
      4 * numerator * n ^ 2 <
      (RC4Correlation.score counts calibration selected : ℝ) * denominator := by
  rw [observed_score_counts, observed_score_counts] at margin
  have hn : 0 < (n : ℝ) := Nat.cast_pos.mpr n_positive
  have hd : 0 < (denominator : ℝ) := Nat.cast_pos.mpr denominator_positive
  field_simp at margin
  nlinarith [margin]

theorem integer_certificate_correct_of_bin_accuracy
    (p : Byte → ℝ) (counts calibration : Histogram) (n numerator denominator : Nat)
    (plaintext selected : Byte) (n_positive : 0 < n)
    (denominator_positive : 0 < denominator)
    (calibration_sum : (∑ value : Byte, calibration value) = n)
    (p_nonnegative : ∀ value, 0 ≤ p value)
    (p_normalized : (∑ value : Byte, p value) = 1)
    (counts_close : ∀ value,
      |frequency counts n value - p value| ≤
        (numerator : ℝ) / denominator)
    (calibration_close : ∀ value,
      |frequency calibration n value - p value| ≤
        (numerator : ℝ) / denominator)
    (integer_margin : ∀ candidate ≠ selected,
      (RC4Correlation.score
        (fun value => counts (value ^^^ plaintext)) calibration candidate : ℝ) *
          denominator + 4 * numerator * n ^ 2 <
      (RC4Correlation.score
        (fun value => counts (value ^^^ plaintext)) calibration selected : ℝ) *
          denominator) :
    selected = plaintext := by
  apply certified_shifted_byte_correct_of_bin_accuracy p counts calibration n
    plaintext selected ((numerator : ℝ) / denominator) n_positive
    calibration_sum p_nonnegative p_normalized counts_close calibration_close
  intro candidate different
  exact integer_margin_implies_observed_margin
    (fun value => counts (value ^^^ plaintext)) calibration n numerator denominator
    selected candidate n_positive denominator_positive
    (integer_margin candidate different)

/-- Conditional end-to-end result for one byte of the integer histogram
    selector, including the unknown plaintext XOR shift. -/
theorem shifted_winner_correct_of_bin_accuracy
    (p : Byte → ℝ) (counts calibration : Histogram)
    (n m : Nat) (plaintext : Byte) (epsilon gap : ℝ)
    (n_positive : 0 < n) (m_positive : 0 < m)
    (calibration_sum : (∑ value : Byte, calibration value) = m)
    (p_nonnegative : ∀ value, 0 ≤ p value)
    (p_normalized : (∑ value : Byte, p value) = 1)
    (ciphertext_close : ∀ value, |frequency counts n value - p value| ≤ epsilon)
    (calibration_close : ∀ value, |frequency calibration m value - p value| ≤ epsilon)
    (population_gap : ∀ delta ≠ 0, gap ≤
      RC4Correlation.populationScore p 0 - RC4Correlation.populationScore p delta)
    (large_gap : 4 * epsilon < gap) :
    RC4Correlation.winner
      (fun ciphertext => counts (ciphertext ^^^ plaintext)) calibration = plaintext := by
  apply RC4Correlation.winner_shifted_of_zero_peak
  intro delta nonzero
  have calibration_nonnegative : ∀ value, 0 ≤ frequency calibration m value := by
    intro value
    unfold frequency
    exact div_nonneg (Nat.cast_nonneg _) (Nat.cast_nonneg _)
  have calibration_normalized := frequency_normalized calibration m
    calibration_sum m_positive
  have h := observed_correct_of_gap p (frequency counts n)
    (frequency calibration m) delta epsilon gap p_nonnegative p_normalized
    calibration_nonnegative calibration_normalized ciphertext_close calibration_close
    (population_gap delta nonzero) large_gap
  rw [observed_score_counts, observed_score_counts] at h
  have denominator_positive : 0 < (n : ℝ) * m :=
    mul_pos (Nat.cast_pos.mpr n_positive) (Nat.cast_pos.mpr m_positive)
  exact_mod_cast (div_lt_div_iff_of_pos_right denominator_positive).mp h

/-- A quantitative population gap makes the exact integer certificate pass
    on the same all-accurate-bins event. This closes finite-run exhaustion
    conditionally on the actual keystream law having that gap. -/
theorem integer_winner_certified_of_bin_accuracy
    (p : Byte → ℝ) (counts calibration : Histogram)
    (n numerator denominator : Nat) (plaintext : Byte)
    (n_positive : 0 < n) (denominator_positive : 0 < denominator)
    (calibration_sum : (∑ value : Byte, calibration value) = n)
    (p_nonnegative : ∀ value, 0 ≤ p value)
    (p_normalized : (∑ value : Byte, p value) = 1)
    (counts_close : ∀ value,
      |frequency counts n value - p value| ≤
        (numerator : ℝ) / denominator)
    (calibration_close : ∀ value,
      |frequency calibration n value - p value| ≤
        (numerator : ℝ) / denominator)
    (gap : ℝ)
    (population_gap : ∀ delta ≠ 0, gap ≤
      RC4Correlation.populationScore p 0 - RC4Correlation.populationScore p delta)
    (large_gap : 8 * ((numerator : ℝ) / denominator) < gap) :
    ∀ candidate ≠ RC4Correlation.winner
        (fun value => counts (value ^^^ plaintext)) calibration,
      (RC4Correlation.score
        (fun value => counts (value ^^^ plaintext)) calibration candidate : ℝ) *
          denominator + 4 * numerator * n ^ 2 <
      (RC4Correlation.score
        (fun value => counts (value ^^^ plaintext)) calibration
        (RC4Correlation.winner
          (fun value => counts (value ^^^ plaintext)) calibration) : ℝ) *
          denominator := by
  have cal_nonnegative : ∀ value, 0 ≤ frequency calibration n value := by
    intro value
    unfold frequency
    exact div_nonneg (Nat.cast_nonneg _) (Nat.cast_nonneg _)
  have cal_normalized := frequency_normalized calibration n calibration_sum n_positive
  have epsilon_nonnegative :
      0 ≤ (numerator : ℝ) / denominator :=
    div_nonneg (Nat.cast_nonneg _) (Nat.cast_nonneg _)
  have winner_eq := shifted_winner_correct_of_bin_accuracy p counts calibration
    n n plaintext ((numerator : ℝ) / denominator) gap n_positive n_positive
    calibration_sum p_nonnegative p_normalized counts_close calibration_close
    population_gap (by linarith)
  intro candidate different
  rw [winner_eq] at different ⊢
  have nonzero : candidate ^^^ plaintext ≠ 0 := by
    intro equal_zero
    have h := congrArg (fun value : Byte => value ^^^ plaintext) equal_zero
    apply different
    simpa [Fin.xor_assoc (by decide : 256 = 2 ^ 8), Fin.xor_self,
      Fin.xor_comm 0 plaintext] using h
  have observed := observed_certificate_margin_of_gap p
    (frequency counts n) (frequency calibration n)
    (candidate ^^^ plaintext) ((numerator : ℝ) / denominator) gap
    p_nonnegative p_normalized cal_nonnegative cal_normalized
    counts_close calibration_close (population_gap _ nonzero) large_gap
  have raw_margin :
      observedScore
        (frequency (fun value => counts (value ^^^ plaintext)) n)
        (frequency calibration n) candidate +
          4 * ((numerator : ℝ) / denominator) <
      observedScore
        (frequency (fun value => counts (value ^^^ plaintext)) n)
        (frequency calibration n) plaintext := by
    simpa only [observed_score_ciphertext_shift, Fin.xor_self] using observed
  exact observed_margin_implies_integer_margin
    (fun value => counts (value ^^^ plaintext)) calibration n numerator denominator
    plaintext candidate n_positive denominator_positive raw_margin

end Cryptopals.RC4CorrelationSampling
