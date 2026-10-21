import RC4Estimator

/-! The all-bin likelihood score used by the alternate Challenge 56 estimator.
    The unknown RC4 distribution and its separation remain explicit premises. -/
namespace Cryptopals.RC4Likelihood

abbrev Byte := Fin 256
abbrev Histogram := Byte → Nat

def shifted (counts : Histogram) (plaintext : Byte) : Histogram :=
  fun ciphertext => counts (ciphertext ^^^ plaintext)

def score (ciphertextCounts : Histogram) (logWeights : Byte → ℝ)
    (candidate : Byte) : ℝ :=
  ∑ value : Byte, (ciphertextCounts (value ^^^ candidate) : ℝ) * logWeights value

theorem shifted_lookup (counts : Histogram) (plaintext ciphertext : Byte) :
    shifted counts plaintext ciphertext = counts (ciphertext ^^^ plaintext) := rfl

theorem correct_candidate_score (counts : Histogram) (logWeights : Byte → ℝ)
    (plaintext : Byte) :
    score (shifted counts plaintext) logWeights plaintext =
      ∑ value : Byte, (counts value : ℝ) * logWeights value := by
  simp [score, shifted, Fin.xor_assoc (by decide : 256 = 2 ^ 8), Fin.xor_self]

theorem displaced_candidate_score (counts : Histogram) (logWeights : Byte → ℝ)
    (plaintext candidate : Byte) :
    score (shifted counts plaintext) logWeights candidate =
      ∑ value : Byte,
        (counts (value ^^^ (candidate ^^^ plaintext)) : ℝ) * logWeights value := by
  simp only [score, shifted, Fin.xor_assoc (by decide : 256 = 2 ^ 8)]

/-- A shift-invariant keystream distribution makes two plaintext bytes
    statistically identical at this position, regardless of sample count. -/
theorem indistinguishable_of_shift_invariant
    (counts : Histogram) (plaintext delta : Byte)
    (invariant : ∀ value, counts (value ^^^ delta) = counts value) :
    shifted counts plaintext = shifted counts (plaintext ^^^ delta) := by
  funext ciphertext
  simp only [shifted]
  rw [← Fin.xor_assoc (by decide : 256 = 2 ^ 8) ciphertext plaintext delta]
  exact (invariant (ciphertext ^^^ plaintext)).symm

noncomputable def choose (ciphertextCounts : Histogram) (logWeights : Byte → ℝ)
    (current next : Byte) : Byte :=
  if score ciphertextCounts logWeights current <
      score ciphertextCounts logWeights next then next else current

noncomputable def winner (ciphertextCounts : Histogram) (logWeights : Byte → ℝ) : Byte :=
  (List.finRange 256).foldl (choose ciphertextCounts logWeights) 0

private theorem fold_current_le (counts : Histogram) (weights : Byte → ℝ)
    (values : List Byte) (current : Byte) :
    score counts weights current ≤
      score counts weights (values.foldl (choose counts weights) current) := by
  induction values generalizing current with
  | nil => simp
  | cons next rest ih =>
      have step : score counts weights current ≤
          score counts weights (choose counts weights current next) := by
        simp only [choose]
        split_ifs with h
        · exact le_of_lt h
        · exact le_refl _
      exact step.trans (ih (choose counts weights current next))

private theorem fold_member_le (counts : Histogram) (weights : Byte → ℝ)
    (values : List Byte) (current value : Byte) (member : value ∈ values) :
    score counts weights value ≤
      score counts weights (values.foldl (choose counts weights) current) := by
  induction values generalizing current with
  | nil => simp at member
  | cons next rest ih =>
      simp only [List.mem_cons] at member
      rcases member with rfl | hrest
      · have step : score counts weights value ≤
            score counts weights (choose counts weights current value) := by
          simp only [choose]
          split_ifs with h
          · exact le_refl _
          · exact le_of_not_gt h
        exact step.trans (by
          simpa only [List.foldl_cons] using
            fold_current_le counts weights rest (choose counts weights current value))
      · simpa only [List.foldl_cons] using
          ih (choose counts weights current next) hrest

theorem winner_max (counts : Histogram) (weights : Byte → ℝ)
    (candidate : Byte) :
    score counts weights candidate ≤ score counts weights (winner counts weights) := by
  exact fold_member_le counts weights (List.finRange 256) 0 candidate (by simp)

theorem winner_correct_of_strict_separation
    (counts : Histogram) (weights : Byte → ℝ) (plaintext : Byte)
    (separated : ∀ candidate ≠ plaintext,
      score counts weights candidate < score counts weights plaintext) :
    winner counts weights = plaintext := by
  by_contra wrong
  exact (not_lt_of_ge (winner_max counts weights plaintext))
    (separated (winner counts weights) wrong)

end Cryptopals.RC4Likelihood
