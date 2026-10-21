import RC4ReferenceIntegerModel
import RC4ReferenceNormalizedWeight
import RC4ReferenceScoreError

/-! Centered host integer scores and normalized reference log scores
    differ by the same per-sample constant for every candidate. -/
namespace Cryptopals.RC4ReferenceHostMarginBridge

abbrev Byte := Fin 256

noncomputable def normalizedApproximate
    (referenceCount : Byte → Nat) (value : Byte) : ℝ :=
  (RC4ReferenceFixedWeight.weight (referenceCount value) : ℝ) /
    (2 : ℝ) ^ 96 - Real.log 256

theorem normalized_score_eq_host
    (counts referenceCount : Byte → Nat) (n : Nat)
    (candidate : Byte)
    (total : (∑ value : Byte, counts value) = n) :
    RC4Likelihood.score counts (normalizedApproximate referenceCount) candidate =
      (RC4ReferenceIntegerModel.hostScore counts referenceCount candidate : ℝ) /
        (2 : ℝ) ^ 96 - (n : ℝ) * Real.log 256 := by
  have shifted_total :
      (∑ value : Byte, (counts (value ^^^ candidate) : ℝ)) = n := by
    have h := RC4Affinity.sum_shift
      (fun value : Byte => (counts value : ℝ)) candidate
    exact h.trans (by exact_mod_cast total)
  have hscore := RC4ReferenceIntegerModel.host_score_scaled
    counts referenceCount candidate
  unfold normalizedApproximate RC4Likelihood.score
  simp only [mul_sub, Finset.sum_sub_distrib, ← Finset.sum_mul,
    shifted_total]
  rw [hscore]
  rfl

theorem small_host_margin_implies_normalized_margin
    (counts referenceCount : Byte → Nat) (n : Nat)
    (delta : Byte)
    (total : (∑ value : Byte, counts value) = n)
    (small : RC4ReferenceIntegerModel.hostScore counts referenceCount 0 ≤
      RC4ReferenceIntegerModel.hostScore counts referenceCount delta +
        2 * (n : Int) * 8193) :
    RC4Likelihood.score counts (normalizedApproximate referenceCount) 0 ≤
      RC4Likelihood.score counts (normalizedApproximate referenceCount) delta +
        2 * (n : ℝ) *
          ((1 / 2 : ℝ) ^ 83 + (1 / 2 : ℝ) ^ 96) := by
  rw [normalized_score_eq_host counts referenceCount n 0 total,
      normalized_score_eq_host counts referenceCount n delta total]
  have hs : 0 < (2 : ℝ) ^ 96 := by positivity
  have he : (2 : ℝ) ^ 96 *
      ((1 / 2 : ℝ) ^ 83 + (1 / 2 : ℝ) ^ 96) = 8193 := by norm_num
  have hcast :
      (RC4ReferenceIntegerModel.hostScore counts referenceCount 0 : ℝ) ≤
        (RC4ReferenceIntegerModel.hostScore counts referenceCount delta : ℝ) +
          2 * (n : ℝ) * 8193 := by
    exact_mod_cast small
  have step :
      (RC4ReferenceIntegerModel.hostScore counts referenceCount 0 : ℝ) /
          (2 : ℝ) ^ 96 ≤
        (RC4ReferenceIntegerModel.hostScore counts referenceCount delta : ℝ) /
          (2 : ℝ) ^ 96 +
            2 * (n : ℝ) *
              ((1 / 2 : ℝ) ^ 83 + (1 / 2 : ℝ) ^ 96) := by
    calc
      _ ≤ ((RC4ReferenceIntegerModel.hostScore counts referenceCount delta : ℝ) +
          2 * (n : ℝ) * 8193) / (2 : ℝ) ^ 96 :=
        div_le_div_of_nonneg_right hcast hs.le
      _ = _ := by rw [← he]; field_simp
  linarith

/-- The source-shaped integer margin guard transports to an ideal log-score
    near event for any reference table whose bins pass the checked interval.
    No published-table constants occur in the proof. -/
theorem bounded_host_margin_implies_ideal_near
    (counts referenceCount : Byte → Nat) (n : Nat) (delta : Byte)
    (total : (∑ value : Byte, counts value) = n)
    (bin_lower : ∀ value, (137000000000 : ℝ) ≤ referenceCount value)
    (bin_upper : ∀ value, (referenceCount value : ℝ) ≤ 143000000000)
    (small : RC4ReferenceIntegerModel.hostScore counts referenceCount 0 ≤
      RC4ReferenceIntegerModel.hostScore counts referenceCount delta +
        2 * (n : Int) * 8193) :
    RC4Likelihood.score counts
        (fun value => Real.log ((referenceCount value : ℝ) /
          RC4ReferenceCounts.sampleCount)) 0 ≤
      RC4Likelihood.score counts
        (fun value => Real.log ((referenceCount value : ℝ) /
          RC4ReferenceCounts.sampleCount)) delta +
        4 * (n : ℝ) *
          ((1 / 2 : ℝ) ^ 83 + (1 / 2 : ℝ) ^ 96) := by
  let ideal : Byte → ℝ := fun value =>
    Real.log ((referenceCount value : ℝ) /
      RC4ReferenceCounts.sampleCount)
  have weight_error (value : Byte) :
      |ideal value - normalizedApproximate referenceCount value| ≤
        (1 / 2 : ℝ) ^ 83 + (1 / 2 : ℝ) ^ 96 :=
    RC4ReferenceNormalizedWeight.bounded_normalized_weight_error
      (referenceCount value) (bin_lower value) (bin_upper value)
  have approximate_near := small_host_margin_implies_normalized_margin
    counts referenceCount n delta total small
  exact RC4ReferenceScoreError.small_margin_implies_ideal_near
    counts ideal (normalizedApproximate referenceCount) n
    ((1 / 2 : ℝ) ^ 83 + (1 / 2 : ℝ) ^ 96) 0 delta total
    weight_error approximate_near

end Cryptopals.RC4ReferenceHostMarginBridge
