import RC4Likelihood

/-! Exact integer reference score for Challenge 56's calibrated 256-bin
    likelihood. The host's fast log score is an approximation to this ranking. -/
namespace Cryptopals.RC4LikelihoodExact

abbrev Byte := Fin 256
abbrev Histogram := Byte → Nat

def score (ciphertextCounts keystreamCounts : Histogram)
    (candidate : Byte) : Nat :=
  ∏ value : Byte,
    (keystreamCounts value + 1) ^ ciphertextCounts (value ^^^ candidate)

def winner (ciphertextCounts keystreamCounts : Histogram) : Byte :=
  Cryptopals.RC4Estimator.winner (score ciphertextCounts keystreamCounts)

theorem correct_candidate_score (counts calibration : Histogram)
    (plaintext : Byte) :
    score (Cryptopals.RC4Likelihood.shifted counts plaintext) calibration plaintext =
      ∏ value : Byte, (calibration value + 1) ^ counts value := by
  simp [score, Cryptopals.RC4Likelihood.shifted,
    Fin.xor_assoc (by decide : 256 = 2 ^ 8), Fin.xor_self]

theorem displaced_candidate_score (counts calibration : Histogram)
    (plaintext candidate : Byte) :
    score (Cryptopals.RC4Likelihood.shifted counts plaintext) calibration candidate =
      ∏ value : Byte,
        (calibration value + 1) ^
          counts (value ^^^ (candidate ^^^ plaintext)) := by
  simp only [score, Cryptopals.RC4Likelihood.shifted,
    Fin.xor_assoc (by decide : 256 = 2 ^ 8)]

/-- Exact integer products and ideal real log scores rank the same
    candidates; floating-point evaluation of those logs is a separate host
    refinement question. -/
theorem log_score_eq_sum (ciphertextCounts keystreamCounts : Histogram)
    (candidate : Byte) :
    Real.log (score ciphertextCounts keystreamCounts candidate : ℝ) =
      Cryptopals.RC4Likelihood.score ciphertextCounts
        (fun value => Real.log ((keystreamCounts value + 1 : Nat) : ℝ))
        candidate := by
  simp only [score, Cryptopals.RC4Likelihood.score, Nat.cast_prod, Nat.cast_pow]
  rw [Real.log_prod]
  · simp only [Real.log_pow, Nat.cast_add, Nat.cast_one]
  · intro value _
    positivity

theorem winner_max (ciphertextCounts keystreamCounts : Histogram)
    (candidate : Byte) :
    score ciphertextCounts keystreamCounts candidate ≤
      score ciphertextCounts keystreamCounts
        (winner ciphertextCounts keystreamCounts) := by
  exact Cryptopals.RC4Estimator.winner_max
    (score ciphertextCounts keystreamCounts) candidate

theorem winner_correct_of_strict_separation
    (ciphertextCounts keystreamCounts : Histogram) (plaintext : Byte)
    (separated : ∀ candidate ≠ plaintext,
      score ciphertextCounts keystreamCounts candidate <
        score ciphertextCounts keystreamCounts plaintext) :
    winner ciphertextCounts keystreamCounts = plaintext := by
  by_contra wrong
  exact (not_lt_of_ge (winner_max ciphertextCounts keystreamCounts plaintext))
    (separated (winner ciphertextCounts keystreamCounts) wrong)

end Cryptopals.RC4LikelihoodExact
