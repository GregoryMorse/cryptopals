import RC4ReferenceSampleScore
import RC4ReferenceNearLogBridge
import RC4ReferenceScoreError

/-! A small margin at the true byte forces the near-winner event whose
    probability is bounded by the fixed-reference moment calculation. -/
namespace Cryptopals.RC4ReferenceNearMarginBridge

abbrev Byte := Fin 256

theorem small_true_margin_implies_near_ratio
    (q approximate : Byte → ℝ) (epsilon : ℝ)
    {n : Nat} (sample : Fin n → Byte) (delta : Byte)
    (positive : ∀ value, 0 < q value)
    (weight_error : ∀ value,
      |Real.log (q value) - approximate value| ≤ epsilon)
    (small : RC4Likelihood.score (RC4SampleHist.histogram sample)
        approximate 0 ≤
      RC4Likelihood.score (RC4SampleHist.histogram sample)
        approximate delta + 2 * n * epsilon) :
    Real.exp (-(2 * n * epsilon)) ≤
      RC4FixedReferenceTail.referenceRatio q delta sample := by
  have hnear := RC4ReferenceScoreError.small_margin_implies_ideal_near
    (RC4SampleHist.histogram sample)
    (fun value => Real.log (q value)) approximate n epsilon 0 delta
    (RC4SampleHist.histogram_sum sample) weight_error small
  rw [RC4ReferenceSampleScore.likelihood_score_eq_log_reference_score
        sample q positive 0,
      RC4ReferenceSampleScore.likelihood_score_eq_log_reference_score
        sample q positive delta] at hnear
  have hlog :
      Real.log (RC4FixedReferenceTail.referenceScore q sample 0) ≤
        Real.log (RC4FixedReferenceTail.referenceScore q sample delta) +
          2 * (2 * n * epsilon) := by
    convert hnear using 1; ring
  exact RC4ReferenceNearLogBridge.log_near_implies_ratio
    q delta (2 * n * epsilon) sample positive hlog

theorem missing_true_margin_implies_near_event
    (q approximate : Byte → ℝ) (epsilon : ℝ)
    {n : Nat} (sample : Fin n → Byte)
    (positive : ∀ value, 0 < q value)
    (weight_error : ∀ value,
      |Real.log (q value) - approximate value| ≤ epsilon)
    (missing : ∃ delta : Byte, delta ≠ 0 ∧
      RC4Likelihood.score (RC4SampleHist.histogram sample)
          approximate 0 ≤
        RC4Likelihood.score (RC4SampleHist.histogram sample)
          approximate delta + 2 * n * epsilon) :
    ∃ rival : Fin 255,
      Real.exp (-(2 * n * epsilon)) ≤
        RC4FixedReferenceTail.referenceRatio q (Fin.succ rival) sample := by
  obtain ⟨delta, nonzero, small⟩ := missing
  obtain ⟨rival, equal⟩ := Fin.exists_succ_eq_of_ne_zero nonzero
  refine ⟨rival, ?_⟩
  simpa only [equal] using
    small_true_margin_implies_near_ratio q approximate epsilon sample delta
      positive weight_error small

end Cryptopals.RC4ReferenceNearMarginBridge
