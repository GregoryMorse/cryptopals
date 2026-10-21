import RC4SampleHist
import RC4FixedReferenceTail
import RC4Likelihood

/-! Histogram and product-score identities for one fixed RC4 position. -/
namespace Cryptopals.RC4ReferenceSampleScore

abbrev Byte := Fin 256

theorem histogram_weight_sum {n : Nat} (sample : Fin n → Byte)
    (weight : Byte → ℝ) :
    (∑ value : Byte,
      (RC4SampleHist.histogram sample value : ℝ) * weight value) =
      ∑ i : Fin n, weight (sample i) := by
  classical
  calc
    _ = ∑ value : Byte, ∑ i : Fin n,
          if sample i = value then weight value else 0 := by
      apply Finset.sum_congr rfl
      intro value _
      simp [RC4SampleHist.histogram, Finset.sum_ite]
    _ = ∑ i : Fin n, ∑ value : Byte,
          if sample i = value then weight value else 0 := Finset.sum_comm
    _ = ∑ i : Fin n, weight (sample i) := by simp

theorem likelihood_score_shift (counts : Byte → Nat)
    (weight : Byte → ℝ) (candidate : Byte) :
    RC4Likelihood.score counts weight candidate =
      ∑ value : Byte, (counts value : ℝ) *
        weight (value ^^^ candidate) := by
  let f : Byte → ℝ := fun value =>
    (counts (value ^^^ candidate) : ℝ) * weight value
  have h := RC4Affinity.sum_shift f candidate
  simpa only [f, RC4Likelihood.score,
    Fin.xor_assoc (by decide : 256 = 2 ^ 8), Fin.xor_self,
    Fin.xor_zero] using h.symm

theorem reference_log_score_eq_histogram
    {n : Nat} (sample : Fin n → Byte) (q : Byte → ℝ)
    (positive : ∀ value, 0 < q value) (delta : Byte) :
    Real.log (RC4FixedReferenceTail.referenceScore q sample delta) =
      ∑ value : Byte,
        (RC4SampleHist.histogram sample value : ℝ) *
          Real.log (q (value ^^^ delta)) := by
  unfold RC4FixedReferenceTail.referenceScore
  rw [Real.log_prod]
  · exact (histogram_weight_sum sample
      (fun value => Real.log (q (value ^^^ delta)))).symm
  · intro i _
    exact ne_of_gt (positive (sample i ^^^ delta))

theorem likelihood_score_eq_log_reference_score
    {n : Nat} (sample : Fin n → Byte) (q : Byte → ℝ)
    (positive : ∀ value, 0 < q value) (candidate : Byte) :
    RC4Likelihood.score (RC4SampleHist.histogram sample)
      (fun value => Real.log (q value)) candidate =
        Real.log (RC4FixedReferenceTail.referenceScore q sample candidate) := by
  rw [likelihood_score_shift]
  exact (reference_log_score_eq_histogram sample q positive candidate).symm

end Cryptopals.RC4ReferenceSampleScore
