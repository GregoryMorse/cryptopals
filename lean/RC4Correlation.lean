import RC4Affinity

/-! Exact all-bin correlation for independently calibrated RC4 histograms.
    Its population gap is half the squared XOR-shift distance. -/
namespace Cryptopals.RC4Correlation

abbrev Byte := Fin 256
abbrev Histogram := Byte → Nat

def score (ciphertextCounts calibrationCounts : Histogram)
    (candidate : Byte) : Nat :=
  ∑ value : Byte,
    ciphertextCounts (value ^^^ candidate) * calibrationCounts value

def choose (counts calibration : Histogram) (current next : Byte) : Byte :=
  if score counts calibration current < score counts calibration next then next else current

def winner (counts calibration : Histogram) : Byte :=
  (List.finRange 256).foldl (choose counts calibration) 0

private theorem fold_current_le (counts calibration : Histogram)
    (values : List Byte) (current : Byte) :
    score counts calibration current ≤
      score counts calibration (values.foldl (choose counts calibration) current) := by
  induction values generalizing current with
  | nil => simp
  | cons next rest ih =>
      have step : score counts calibration current ≤
          score counts calibration (choose counts calibration current next) := by
        simp only [choose]
        split_ifs with h
        · exact le_of_lt h
        · exact le_refl _
      simpa only [List.foldl_cons] using
        step.trans (ih (choose counts calibration current next))

private theorem fold_member_le (counts calibration : Histogram)
    (values : List Byte) (current value : Byte) (member : value ∈ values) :
    score counts calibration value ≤
      score counts calibration (values.foldl (choose counts calibration) current) := by
  induction values generalizing current with
  | nil => simp at member
  | cons next rest ih =>
      simp only [List.mem_cons] at member
      rcases member with rfl | hrest
      · have step : score counts calibration value ≤
            score counts calibration (choose counts calibration current value) := by
          simp only [choose]
          split_ifs with h
          · exact le_refl _
          · exact le_of_not_gt h
        exact step.trans (by
          simpa only [List.foldl_cons] using
            fold_current_le counts calibration rest
              (choose counts calibration current value))
      · simpa only [List.foldl_cons] using
          ih (choose counts calibration current next) hrest

theorem winner_max (counts calibration : Histogram) (candidate : Byte) :
    score counts calibration candidate ≤
      score counts calibration (winner counts calibration) := by
  exact fold_member_le counts calibration (List.finRange 256) 0 candidate (by simp)

theorem winner_correct_of_strict_separation (counts calibration : Histogram)
    (plaintext : Byte)
    (separated : ∀ candidate ≠ plaintext,
      score counts calibration candidate < score counts calibration plaintext) :
    winner counts calibration = plaintext := by
  by_contra wrong
  exact (not_lt_of_ge (winner_max counts calibration plaintext))
    (separated (winner counts calibration) wrong)

theorem correct_candidate_score (counts calibration : Histogram)
    (plaintext : Byte) :
    score (fun ciphertext => counts (ciphertext ^^^ plaintext))
      calibration plaintext =
      ∑ value : Byte, counts value * calibration value := by
  simp [score, Fin.xor_assoc (by decide : 256 = 2 ^ 8), Fin.xor_self]

theorem displaced_candidate_score (counts calibration : Histogram)
    (plaintext candidate : Byte) :
    score (fun ciphertext => counts (ciphertext ^^^ plaintext))
      calibration candidate =
      ∑ value : Byte,
        counts (value ^^^ (candidate ^^^ plaintext)) * calibration value := by
  simp only [score, Fin.xor_assoc (by decide : 256 = 2 ^ 8)]

/-- A strict peak at zero on the decoded keystream histogram recovers the
    plaintext after the same XOR shift performed by the cookie oracle. -/
theorem winner_shifted_of_zero_peak (counts calibration : Histogram)
    (plaintext : Byte)
    (separated : ∀ delta ≠ 0,
      score counts calibration delta < score counts calibration 0) :
    winner (fun ciphertext => counts (ciphertext ^^^ plaintext)) calibration =
      plaintext := by
  apply winner_correct_of_strict_separation
  intro candidate wrong
  have nonzero : candidate ^^^ plaintext ≠ 0 := by
    intro equal_zero
    have h := congrArg (fun value : Byte => value ^^^ plaintext) equal_zero
    apply wrong
    simpa [Fin.xor_assoc (by decide : 256 = 2 ^ 8), Fin.xor_self,
      Fin.xor_comm 0 plaintext] using h
  have h := separated (candidate ^^^ plaintext) nonzero
  rw [displaced_candidate_score, correct_candidate_score]
  simpa [score] using h

def populationScore (p : Byte → ℝ) (delta : Byte) : ℝ :=
  ∑ value : Byte, p (value ^^^ delta) * p value

theorem population_correct_score (p : Byte → ℝ) :
    populationScore p 0 = ∑ value : Byte, (p value) ^ 2 := by
  simp [populationScore, sq]

/-- The exact, positive separation quantity for the correlation estimator. -/
theorem population_gap_eq_half_squared_distance
    (p : Byte → ℝ) (delta : Byte) :
    populationScore p 0 - populationScore p delta =
      (∑ value : Byte, (p value - p (value ^^^ delta)) ^ 2) / 2 := by
  have shift_square :
      (∑ value : Byte, (p (value ^^^ delta)) ^ 2) =
        ∑ value : Byte, (p value) ^ 2 :=
    RC4Affinity.sum_shift (fun value => (p value) ^ 2) delta
  have expanded :
      (∑ value : Byte, (p value - p (value ^^^ delta)) ^ 2) =
        2 * ((∑ value : Byte, (p value) ^ 2) -
          ∑ value : Byte, p (value ^^^ delta) * p value) := by
    calc
      _ = ∑ value : Byte,
          ((p value) ^ 2 + (p (value ^^^ delta)) ^ 2 -
            2 * p (value ^^^ delta) * p value) := by
        apply Finset.sum_congr rfl
        intro value _
        ring
      _ = _ := by
        have cross :
            (∑ value : Byte, 2 * p (value ^^^ delta) * p value) =
              2 * (∑ value : Byte, p (value ^^^ delta) * p value) := by
          rw [Finset.mul_sum]
          apply Finset.sum_congr rfl
          intro value _
          ring
        rw [Finset.sum_sub_distrib, Finset.sum_add_distrib,
          cross, shift_square]
        ring
  rw [population_correct_score]
  unfold populationScore
  rw [expanded]
  ring

theorem population_correct_strictly_better_of_asymmetry
    (p : Byte → ℝ) (delta value : Byte)
    (different : p value ≠ p (value ^^^ delta)) :
    populationScore p delta < populationScore p 0 := by
  have positive :
      0 < ∑ index : Byte, (p index - p (index ^^^ delta)) ^ 2 := by
    apply Finset.sum_pos'
    · intro index _
      exact sq_nonneg _
    · exact ⟨value, Finset.mem_univ _,
        sq_pos_of_ne_zero (sub_ne_zero.mpr different)⟩
  have gap := population_gap_eq_half_squared_distance p delta
  linarith

end Cryptopals.RC4Correlation
