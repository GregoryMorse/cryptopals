import RC4ReferenceFixedWeight
import RC4ReferenceScoreError

/-! Margin certificates for exact integer-derived reference weights.
    These compare to ideal centered real log scores, before the separate
    product-likelihood and host-code refinement. -/
namespace Cryptopals.RC4ReferenceScoreCertified

open Cryptopals.RC4ReferenceFixedWeight

abbrev Byte := Fin 256

noncomputable def ideal16 (value : Byte) : ℝ :=
  Real.log ((RC4ReferenceCounts.z16Count value : ℝ) / 137438953472)

noncomputable def ideal32 (value : Byte) : ℝ :=
  Real.log ((RC4ReferenceCounts.z32Count value : ℝ) / 137438953472)

noncomputable def approximate16 (value : Byte) : ℝ :=
  (weight (RC4ReferenceCounts.z16Count value) : ℝ) / (2 : ℝ) ^ 96

noncomputable def approximate32 (value : Byte) : ℝ :=
  (weight (RC4ReferenceCounts.z32Count value) : ℝ) / (2 : ℝ) ^ 96

noncomputable def epsilon : ℝ :=
  (1 / 2 : ℝ) ^ 83 + (1 / 2 : ℝ) ^ 96

theorem z16_ideal_winner_of_checked_margin
    (counts : Byte → Nat) (n : Nat) (selected : Byte)
    (total : (∑ value : Byte, counts value) = n)
    (margin : ∀ candidate ≠ selected,
      RC4Likelihood.score counts approximate16 candidate +
          2 * n * epsilon <
        RC4Likelihood.score counts approximate16 selected) :
    RC4Likelihood.winner counts ideal16 = selected := by
  exact RC4ReferenceScoreError.winner_of_checked_margin
    counts ideal16 approximate16 n epsilon selected total
    (fun value => RC4ReferenceFixedWeight.z16_weight_error value)
    margin

theorem z32_ideal_winner_of_checked_margin
    (counts : Byte → Nat) (n : Nat) (selected : Byte)
    (total : (∑ value : Byte, counts value) = n)
    (margin : ∀ candidate ≠ selected,
      RC4Likelihood.score counts approximate32 candidate +
          2 * n * epsilon <
        RC4Likelihood.score counts approximate32 selected) :
    RC4Likelihood.winner counts ideal32 = selected := by
  exact RC4ReferenceScoreError.winner_of_checked_margin
    counts ideal32 approximate32 n epsilon selected total
    (fun value => RC4ReferenceFixedWeight.z32_weight_error value)
    margin

end Cryptopals.RC4ReferenceScoreCertified
