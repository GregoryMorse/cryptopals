import RC4ReferenceRobustMoment
import RC4ReferenceL1
import RC4FixedReferenceTail

/-! Discharge the fixed-reference score's finite XOR-distance premises
    from kernel-checked maxima over all 256 byte shifts. The remaining
    `close` premise is about the actual RC4 key distribution. -/
namespace Cryptopals.RC4ReferenceRobustMomentComplete

open Cryptopals.RC4ReferenceRobustMoment

abbrev Byte := Fin 256

theorem z16_distance (delta : Byte) :
    (∑ value : Byte, |q16 (value ^^^ delta) - q16 value|) ≤
      (52922596252 : ℝ) / RC4ReferenceCounts.sampleCount := by
  have h := RC4ReferenceL1Real.normalized_xor_l1_le
    RC4ReferenceCounts.z16Count RC4ReferenceCounts.sampleCount
    52922596252 (by decide) delta
    (RC4ReferenceL1.z16_l1_bound delta)
  have hsum :
      (∑ value : Byte, |q16 (value ^^^ delta) - q16 value|) =
        (∑ value : Byte, |q16 value - q16 (value ^^^ delta)|) := by
    apply Finset.sum_congr rfl
    intro value _
    exact abs_sub_comm _ _
  rw [hsum]
  exact h

theorem z32_distance (delta : Byte) :
    (∑ value : Byte, |q32 (value ^^^ delta) - q32 value|) ≤
      (44877119684 : ℝ) / RC4ReferenceCounts.sampleCount := by
  have h := RC4ReferenceL1Real.normalized_xor_l1_le
    RC4ReferenceCounts.z32Count RC4ReferenceCounts.sampleCount
    44877119684 (by decide) delta
    (RC4ReferenceL1.z32_l1_bound delta)
  have hsum :
      (∑ value : Byte, |q32 (value ^^^ delta) - q32 value|) =
        (∑ value : Byte, |q32 value - q32 (value ^^^ delta)|) := by
    apply Finset.sum_congr rfl
    intro value _
    exact abs_sub_comm _ _
  rw [hsum]
  exact h

theorem uniform_z16_fixed_reference_moment
    (close : ∀ value : Byte,
      |RC4ReferenceCalibration.uniformKeyPopulation 0 value - q16 value| ≤
        (RC4ReferenceCounts.radiusCount : ℝ) /
          RC4ReferenceCounts.sampleCount)
    (delta : Byte) (nonzero : delta ≠ 0) :
    RC4FixedReference.scoreMoment
      (RC4ReferenceCalibration.uniformKeyPopulation 0) q16 delta ≤
        1 - (z16ModeLoss - z16Error) :=
  RC4ReferenceRobustMoment.uniform_z16_fixed_reference_moment
    close delta nonzero (z16_distance delta)

theorem uniform_z32_fixed_reference_moment
    (close : ∀ value : Byte,
      |RC4ReferenceCalibration.uniformKeyPopulation 1 value - q32 value| ≤
        (RC4ReferenceCounts.radiusCount : ℝ) /
          RC4ReferenceCounts.sampleCount)
    (delta : Byte) (nonzero : delta ≠ 0) :
    RC4FixedReference.scoreMoment
      (RC4ReferenceCalibration.uniformKeyPopulation 1) q32 delta ≤
        1 - (z32ModeLoss - z32Error) :=
  RC4ReferenceRobustMoment.uniform_z32_fixed_reference_moment
    close delta nonzero (z32_distance delta)

theorem uniform_z16_fixed_reference_tail
    (close : ∀ value : Byte,
      |RC4ReferenceCalibration.uniformKeyPopulation 0 value - q16 value| ≤
        (RC4ReferenceCounts.radiusCount : ℝ) /
          RC4ReferenceCounts.sampleCount)
    (delta : Byte) (nonzero : delta ≠ 0) (n : Nat) :
    RC4FixedReferenceTail.referenceBadMass
      (RC4ReferenceCalibration.uniformKeyPopulation 0) q16 delta n ≤
        (1 - (z16ModeLoss - z16Error)) ^ n := by
  calc
    _ ≤ (RC4FixedReference.scoreMoment
        (RC4ReferenceCalibration.uniformKeyPopulation 0) q16 delta) ^ n :=
      RC4FixedReferenceTail.reference_bad_mass_le_moment_pow
        _ _ delta n
        (RC4UniformBias.byte_probability_nonnegative
          (RC4ReferenceCalibration.outputPosition 0))
    _ ≤ (1 - (z16ModeLoss - z16Error)) ^ n := by
      have hscore : 0 ≤ RC4FixedReference.scoreMoment
          (RC4ReferenceCalibration.uniformKeyPopulation 0) q16 delta := by
        unfold RC4FixedReference.scoreMoment
        exact Finset.sum_nonneg (fun value _ =>
          mul_nonneg
            (RC4UniformBias.byte_probability_nonnegative
              (RC4ReferenceCalibration.outputPosition 0) value)
            (Real.sqrt_nonneg _))
      exact pow_le_pow_left₀ hscore
        (uniform_z16_fixed_reference_moment close delta nonzero) n

theorem uniform_z32_fixed_reference_tail
    (close : ∀ value : Byte,
      |RC4ReferenceCalibration.uniformKeyPopulation 1 value - q32 value| ≤
        (RC4ReferenceCounts.radiusCount : ℝ) /
          RC4ReferenceCounts.sampleCount)
    (delta : Byte) (nonzero : delta ≠ 0) (n : Nat) :
    RC4FixedReferenceTail.referenceBadMass
      (RC4ReferenceCalibration.uniformKeyPopulation 1) q32 delta n ≤
        (1 - (z32ModeLoss - z32Error)) ^ n := by
  calc
    _ ≤ (RC4FixedReference.scoreMoment
        (RC4ReferenceCalibration.uniformKeyPopulation 1) q32 delta) ^ n :=
      RC4FixedReferenceTail.reference_bad_mass_le_moment_pow
        _ _ delta n
        (RC4UniformBias.byte_probability_nonnegative
          (RC4ReferenceCalibration.outputPosition 1))
    _ ≤ (1 - (z32ModeLoss - z32Error)) ^ n := by
      have hscore : 0 ≤ RC4FixedReference.scoreMoment
          (RC4ReferenceCalibration.uniformKeyPopulation 1) q32 delta := by
        unfold RC4FixedReference.scoreMoment
        exact Finset.sum_nonneg (fun value _ =>
          mul_nonneg
            (RC4UniformBias.byte_probability_nonnegative
              (RC4ReferenceCalibration.outputPosition 1) value)
            (Real.sqrt_nonneg _))
      exact pow_le_pow_left₀ hscore
        (uniform_z32_fixed_reference_moment close delta nonzero) n

/-- This is a conditional reference-score budget, with the z32 gap as
    bottleneck. It does not discharge the true-RC4/table accuracy event. -/
theorem fixed_reference_budget_129 :
    7650 * (1 - (z32ModeLoss - z32Error)) ^
      (1016985400 : Nat) ≤ (1 / 2 : ℝ) ^ 129 := by
  apply RC4FixedReferenceTail.aggregate_budget_of_exponent
    129 (z32ModeLoss - z32Error) 1016985400
  · norm_num [z32ModeLoss, z32Error,
      RC4ReferenceCounts.sampleCount,
      RC4ReferenceCounts.radiusCount,
      RC4ReferenceCountCaps.z32_mode_count]
  · norm_num [z32ModeLoss, z32Error,
      RC4ReferenceCounts.sampleCount,
      RC4ReferenceCounts.radiusCount,
      RC4ReferenceCountCaps.z32_mode_count]

/-- The same sample count absorbs the centered-log approximation's
    near-winner allowance, because its exponent has positive slack. -/
theorem fixed_reference_near_budget_129 :
    7650 * Real.exp
      (2 * (1016985400 : ℝ) *
        ((1 / 2 : ℝ) ^ 83 + (1 / 2 : ℝ) ^ 96)) *
      (1 - (z32ModeLoss - z32Error)) ^ (1016985400 : Nat) ≤
        (1 / 2 : ℝ) ^ 129 := by
  apply RC4FixedReferenceTail.aggregate_near_budget_of_exponent
    129 (z32ModeLoss - z32Error)
    (2 * (1016985400 : ℝ) *
      ((1 / 2 : ℝ) ^ 83 + (1 / 2 : ℝ) ^ 96)) 1016985400
  · norm_num [z32ModeLoss, z32Error,
      RC4ReferenceCounts.sampleCount,
      RC4ReferenceCounts.radiusCount,
      RC4ReferenceCountCaps.z32_mode_count]
  · norm_num [z32ModeLoss, z32Error,
      RC4ReferenceCounts.sampleCount,
      RC4ReferenceCounts.radiusCount,
      RC4ReferenceCountCaps.z32_mode_count]

theorem z32_bottleneck :
    z32ModeLoss - z32Error ≤ z16ModeLoss - z16Error := by
  norm_num [z16ModeLoss, z16Error, z32ModeLoss, z32Error,
    RC4ReferenceCounts.sampleCount,
    RC4ReferenceCounts.radiusCount,
    RC4ReferenceCountCaps.z16_mode_count,
    RC4ReferenceCountCaps.z32_mode_count]

noncomputable def selectedLaw (useZ16 : Fin 30 → Bool)
    (position : Fin 30) : Byte → ℝ :=
  if useZ16 position then
    RC4ReferenceCalibration.uniformKeyPopulation 0
  else RC4ReferenceCalibration.uniformKeyPopulation 1

noncomputable def selectedReference (useZ16 : Fin 30 → Bool)
    (position : Fin 30) : Byte → ℝ :=
  if useZ16 position then q16 else q32

theorem uniform_fixed_reference_aggregate_129
    (useZ16 : Fin 30 → Bool)
    (close16 : ∀ value : Byte,
      |RC4ReferenceCalibration.uniformKeyPopulation 0 value - q16 value| ≤
        (RC4ReferenceCounts.radiusCount : ℝ) /
          RC4ReferenceCounts.sampleCount)
    (close32 : ∀ value : Byte,
      |RC4ReferenceCalibration.uniformKeyPopulation 1 value - q32 value| ≤
        (RC4ReferenceCounts.radiusCount : ℝ) /
          RC4ReferenceCounts.sampleCount)
    (delta : Fin 255 → Byte) (nonzero : ∀ rival, delta rival ≠ 0) :
    (∑ position : Fin 30, ∑ rival : Fin 255,
      RC4FixedReferenceTail.referenceBadMass
        (selectedLaw useZ16 position)
        (selectedReference useZ16 position)
        (delta rival) 1016985400) ≤ (1 / 2 : ℝ) ^ 129 := by
  let common : ℝ := 1 - (z32ModeLoss - z32Error)
  have hbase16 : 0 ≤ 1 - (z16ModeLoss - z16Error) := by
    norm_num [z16ModeLoss, z16Error,
      RC4ReferenceCounts.sampleCount,
      RC4ReferenceCounts.radiusCount,
      RC4ReferenceCountCaps.z16_mode_count]
  have hbase : 1 - (z16ModeLoss - z16Error) ≤ common := by
    dsimp [common]
    linarith [z32_bottleneck]
  have upper (position : Fin 30) (rival : Fin 255) :
      RC4FixedReferenceTail.referenceBadMass
        (selectedLaw useZ16 position)
        (selectedReference useZ16 position)
        (delta rival) 1016985400 ≤ common ^ (1016985400 : Nat) := by
    cases h : useZ16 position with
    | false =>
        simpa [selectedLaw, selectedReference, h, common] using
          (uniform_z32_fixed_reference_tail
            close32 (delta rival) (nonzero rival) 1016985400)
    | true =>
        have tail := uniform_z16_fixed_reference_tail
          close16 (delta rival) (nonzero rival) 1016985400
        have cap := pow_le_pow_left₀ hbase16 hbase 1016985400
        simpa [selectedLaw, selectedReference, h] using tail.trans cap
  exact (RC4FixedReferenceTail.aggregate_reference_bad_mass_bound
    (selectedLaw useZ16) (selectedReference useZ16) delta
    1016985400 (common ^ (1016985400 : Nat)) upper).trans
    (by simpa [common] using fixed_reference_budget_129)

end Cryptopals.RC4ReferenceRobustMomentComplete
