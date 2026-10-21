import RC4ReferenceRobustMomentComplete

/-! The near-winner tail at each RC4 byte position. The true uniform-key
    law's closeness to the published reference remains an explicit premise. -/
namespace Cryptopals.RC4ReferenceNearTail

open Cryptopals.RC4ReferenceRobustMoment
open Cryptopals.RC4ReferenceRobustMomentComplete

abbrev Byte := Fin 256

private theorem near_tail_of_moment
    (p q : Byte → ℝ) (delta : Byte) (n : Nat)
    (threshold h : ℝ)
    (nonnegative : ∀ value, 0 ≤ p value)
    (moment : RC4FixedReference.scoreMoment p q delta ≤ 1 - h) :
    RC4FixedReferenceTail.referenceNearBadMass p q delta n threshold ≤
      Real.exp threshold * (1 - h) ^ n := by
  have hscore : 0 ≤ RC4FixedReference.scoreMoment p q delta := by
    unfold RC4FixedReference.scoreMoment
    exact Finset.sum_nonneg (fun value _ =>
      mul_nonneg (nonnegative value) (Real.sqrt_nonneg _))
  exact (RC4FixedReferenceTail.reference_near_bad_mass_le_moment_pow
    p q delta n threshold nonnegative).trans
    (mul_le_mul_of_nonneg_left
      (pow_le_pow_left₀ hscore moment n) (Real.exp_pos threshold).le)

theorem uniform_z16_fixed_reference_near_tail
    (close : ∀ value : Byte,
      |RC4ReferenceCalibration.uniformKeyPopulation 0 value - q16 value| ≤
        (RC4ReferenceCounts.radiusCount : ℝ) /
          RC4ReferenceCounts.sampleCount)
    (delta : Byte) (nonzero : delta ≠ 0) (n : Nat) (threshold : ℝ) :
    RC4FixedReferenceTail.referenceNearBadMass
      (RC4ReferenceCalibration.uniformKeyPopulation 0) q16 delta n threshold ≤
        Real.exp threshold * (1 - (z16ModeLoss - z16Error)) ^ n := by
  exact near_tail_of_moment _ _ delta n threshold
    (z16ModeLoss - z16Error)
    (RC4UniformBias.byte_probability_nonnegative
      (RC4ReferenceCalibration.outputPosition 0))
    (uniform_z16_fixed_reference_moment close delta nonzero)

theorem uniform_z32_fixed_reference_near_tail
    (close : ∀ value : Byte,
      |RC4ReferenceCalibration.uniformKeyPopulation 1 value - q32 value| ≤
        (RC4ReferenceCounts.radiusCount : ℝ) /
          RC4ReferenceCounts.sampleCount)
    (delta : Byte) (nonzero : delta ≠ 0) (n : Nat) (threshold : ℝ) :
    RC4FixedReferenceTail.referenceNearBadMass
      (RC4ReferenceCalibration.uniformKeyPopulation 1) q32 delta n threshold ≤
        Real.exp threshold * (1 - (z32ModeLoss - z32Error)) ^ n := by
  exact near_tail_of_moment _ _ delta n threshold
    (z32ModeLoss - z32Error)
    (RC4UniformBias.byte_probability_nonnegative
      (RC4ReferenceCalibration.outputPosition 1))
    (uniform_z32_fixed_reference_moment close delta nonzero)

end Cryptopals.RC4ReferenceNearTail
