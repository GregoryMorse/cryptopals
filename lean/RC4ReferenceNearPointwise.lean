import RC4ReferenceNearTail

/-! The z32 robust gap bounds either aligned reference position. -/
namespace Cryptopals.RC4ReferenceNearPointwise

open Cryptopals.RC4ReferenceRobustMoment
open Cryptopals.RC4ReferenceRobustMomentComplete

abbrev Byte := Fin 256

theorem selected_near_tail_bound
    (useZ16 : Fin 30 → Bool)
    (close16 : ∀ value : Byte,
      |RC4ReferenceCalibration.uniformKeyPopulation 0 value - q16 value| ≤
        (RC4ReferenceCounts.radiusCount : ℝ) /
          RC4ReferenceCounts.sampleCount)
    (close32 : ∀ value : Byte,
      |RC4ReferenceCalibration.uniformKeyPopulation 1 value - q32 value| ≤
        (RC4ReferenceCounts.radiusCount : ℝ) /
          RC4ReferenceCounts.sampleCount)
    (position : Fin 30) (delta : Byte) (nonzero : delta ≠ 0)
    (n : Nat) (threshold : ℝ) :
    RC4FixedReferenceTail.referenceNearBadMass
      (selectedLaw useZ16 position)
      (selectedReference useZ16 position)
      delta n threshold ≤
        Real.exp threshold *
          (1 - (z32ModeLoss - z32Error)) ^ n := by
  have hbase16 : 0 ≤ 1 - (z16ModeLoss - z16Error) := by
    norm_num [z16ModeLoss, z16Error,
      RC4ReferenceCounts.sampleCount,
      RC4ReferenceCounts.radiusCount,
      RC4ReferenceCountCaps.z16_mode_count]
  have hbase : 1 - (z16ModeLoss - z16Error) ≤
      1 - (z32ModeLoss - z32Error) := by
    linarith [z32_bottleneck]
  cases h : useZ16 position with
  | false =>
      simpa only [selectedLaw, selectedReference, h,
        Bool.false_eq_true, ↓reduceIte] using
        (RC4ReferenceNearTail.uniform_z32_fixed_reference_near_tail
          close32 delta nonzero n threshold)
  | true =>
      have tail := RC4ReferenceNearTail.uniform_z16_fixed_reference_near_tail
        close16 delta nonzero n threshold
      have cap := mul_le_mul_of_nonneg_left
        (pow_le_pow_left₀ hbase16 hbase n)
        (Real.exp_pos threshold).le
      simpa only [selectedLaw, selectedReference, h, ↓reduceIte] using
        tail.trans cap

end Cryptopals.RC4ReferenceNearPointwise
