import RC4ReferenceLogError
import RC4Likelihood
import RC4Affinity

/-! Transport a per-bin numerical error to an all-bin score margin.
    The theorem is independent of how approximate weights are computed. -/
namespace Cryptopals.RC4ReferenceScoreError

abbrev Byte := Fin 256

theorem score_error
    (counts : Byte → Nat) (ideal approximate : Byte → ℝ)
    (n : Nat) (epsilon : ℝ) (candidate : Byte)
    (total : (∑ value : Byte, counts value) = n)
    (weight_error : ∀ value,
      |ideal value - approximate value| ≤ epsilon) :
    |RC4Likelihood.score counts ideal candidate -
      RC4Likelihood.score counts approximate candidate| ≤
        (n : ℝ) * epsilon := by
  have identity :
      RC4Likelihood.score counts ideal candidate -
        RC4Likelihood.score counts approximate candidate =
        ∑ value : Byte,
          (counts (value ^^^ candidate) : ℝ) *
            (ideal value - approximate value) := by
    simp [RC4Likelihood.score, Finset.sum_sub_distrib, mul_sub]
  have shifted_total :
      (∑ value : Byte, (counts (value ^^^ candidate) : ℝ)) = n := by
    have h := RC4Affinity.sum_shift
      (fun value : Byte => (counts value : ℝ)) candidate
    exact h.trans (by exact_mod_cast total)
  rw [identity]
  calc
    |∑ value : Byte,
        (counts (value ^^^ candidate) : ℝ) *
          (ideal value - approximate value)| ≤
      ∑ value : Byte,
        |(counts (value ^^^ candidate) : ℝ) *
          (ideal value - approximate value)| :=
      Finset.abs_sum_le_sum_abs _ _
    _ ≤ ∑ value : Byte,
          (counts (value ^^^ candidate) : ℝ) * epsilon := by
      apply Finset.sum_le_sum
      intro value _
      rw [abs_mul, abs_of_nonneg (Nat.cast_nonneg _)]
      exact mul_le_mul_of_nonneg_left (weight_error value)
        (Nat.cast_nonneg _)
    _ = (n : ℝ) * epsilon := by
      rw [← Finset.sum_mul, shifted_total]

theorem winner_of_checked_margin
    (counts : Byte → Nat) (ideal approximate : Byte → ℝ)
    (n : Nat) (epsilon : ℝ) (selected : Byte)
    (total : (∑ value : Byte, counts value) = n)
    (weight_error : ∀ value,
      |ideal value - approximate value| ≤ epsilon)
    (margin : ∀ candidate ≠ selected,
      RC4Likelihood.score counts approximate candidate +
          2 * n * epsilon <
        RC4Likelihood.score counts approximate selected) :
    RC4Likelihood.winner counts ideal = selected := by
  apply RC4Likelihood.winner_correct_of_strict_separation
  intro candidate different
  have hc := score_error counts ideal approximate n epsilon candidate
    total weight_error
  have hs := score_error counts ideal approximate n epsilon selected
    total weight_error
  have hcu := (abs_le.mp hc).2
  have hsl := (abs_le.mp hs).1
  linarith [margin candidate different]

/-- If the approximate winner lacks a strict margin, the ideal score of
    that winner is within four per-sample error allowances of a rival. -/
theorem small_margin_implies_ideal_near
    (counts : Byte → Nat) (ideal approximate : Byte → ℝ)
    (n : Nat) (epsilon : ℝ) (selected rival : Byte)
    (total : (∑ value : Byte, counts value) = n)
    (weight_error : ∀ value,
      |ideal value - approximate value| ≤ epsilon)
    (small : RC4Likelihood.score counts approximate selected ≤
      RC4Likelihood.score counts approximate rival + 2 * n * epsilon) :
    RC4Likelihood.score counts ideal selected ≤
      RC4Likelihood.score counts ideal rival + 4 * n * epsilon := by
  have hs := score_error counts ideal approximate n epsilon selected
    total weight_error
  have hr := score_error counts ideal approximate n epsilon rival
    total weight_error
  have selected_upper := (abs_le.mp hs).2
  have rival_lower := (abs_le.mp hr).1
  linarith

end Cryptopals.RC4ReferenceScoreError
