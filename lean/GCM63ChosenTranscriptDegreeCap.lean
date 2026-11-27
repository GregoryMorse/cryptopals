import Std.Tactic

set_option autoImplicit false

/-! The equal-format chosen transcripts have matching AAD and length blocks.
Their coefficient differences therefore end in zero. This elementary list
bound is independent of the expensive finite-field factorization imports. -/
namespace Cryptopals.GCM63ChosenTranscriptDegreeCap

def normalize (coefficients : List Nat) : List Nat :=
  (coefficients.reverse.dropWhile (· == 0)).reverse

theorem normalize_append_zero (coefficients : List Nat) :
    normalize (coefficients ++ [0]) = normalize coefficients := by
  simp [normalize]

theorem normalize_length_le (coefficients : List Nat) :
    (normalize coefficients).length ≤ coefficients.length := by
  have drop_length_le (items : List Nat) :
      (items.dropWhile (· == 0)).length ≤ items.length := by
    induction items with
    | nil => simp
    | cons first rest ih =>
        simp only [List.dropWhile_cons]
        split
        · exact Nat.le_trans ih (Nat.le_succ _)
        · simp
  simp only [normalize, List.length_reverse]
  simpa only [List.length_reverse] using drop_length_le coefficients.reverse

/-- Coefficients are low degree first: tag delta, zero length delta, reversed
    ciphertext deltas, then zero AAD delta. -/
def equalFrameCoefficients (tagDelta : Nat) (ciphertextDeltas : List Nat) : List Nat :=
  tagDelta :: 0 :: ciphertextDeltas.reverse ++ [0]

theorem equal_frame_degree_cap (tagDelta : Nat) (ciphertextDeltas : List Nat) :
    (normalize (equalFrameCoefficients tagDelta ciphertextDeltas)).length - 1 ≤
      ciphertextDeltas.length + 1 := by
  unfold equalFrameCoefficients
  rw [normalize_append_zero]
  have bound := normalize_length_le (tagDelta :: 0 :: ciphertextDeltas.reverse)
  simp only [List.length_cons, List.length_reverse] at bound
  omega

theorem three_ciphertext_blocks_degree_le_four
    (tagDelta first second third : Nat) :
    (normalize (equalFrameCoefficients tagDelta [first, second, third])).length - 1 ≤ 4 := by
  simpa using equal_frame_degree_cap tagDelta [first, second, third]

end Cryptopals.GCM63ChosenTranscriptDegreeCap
