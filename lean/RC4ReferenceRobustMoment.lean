import RC4FixedReference
import RC4ReferenceCountCaps
import RC4ReferenceL1Real

/-! Exact laws induced by the published count table, kept separate from
    the actual uniform-key RC4 distribution. -/
namespace Cryptopals.RC4ReferenceRobustMoment

open Cryptopals.RC4FixedReference

abbrev Byte := Fin 256

noncomputable def q16 (value : Byte) : ℝ :=
  (RC4ReferenceCounts.z16Count value : ℝ) /
    RC4ReferenceCounts.sampleCount

noncomputable def q32 (value : Byte) : ℝ :=
  (RC4ReferenceCounts.z32Count value : ℝ) /
    RC4ReferenceCounts.sampleCount

theorem q16_normalized : (∑ value : Byte, q16 value) = 1 := by
  simp only [q16, ← Finset.sum_div, ← Nat.cast_sum,
    RC4ReferenceCounts.z16Count_total]
  norm_num [RC4ReferenceCounts.sampleCount]

theorem q32_normalized : (∑ value : Byte, q32 value) = 1 := by
  simp only [q32, ← Finset.sum_div, ← Nat.cast_sum,
    RC4ReferenceCounts.z32Count_total]
  norm_num [RC4ReferenceCounts.sampleCount]

theorem q16_min (value : Byte) :
    (137266888856 : ℝ) / RC4ReferenceCounts.sampleCount ≤
      q16 value := by
  unfold q16
  have h : (137266888856 : ℝ) ≤
      RC4ReferenceCounts.z16Count value := by
    exact_mod_cast RC4ReferenceCountCaps.z16_min_count value
  exact div_le_div_of_nonneg_right h (by positivity)

theorem q32_min (value : Byte) :
    (137301272674 : ℝ) / RC4ReferenceCounts.sampleCount ≤
      q32 value := by
  unfold q32
  have h : (137301272674 : ℝ) ≤
      RC4ReferenceCounts.z32Count value := by
    exact_mod_cast RC4ReferenceCountCaps.z32_min_count value
  exact div_le_div_of_nonneg_right h (by positivity)

theorem q32_affinity_gap (delta : Byte) (nonzero : delta ≠ 0) :
    ((2707603553 : ℝ) / RC4ReferenceCounts.sampleCount) ^ 2 /
        (4 * (((RC4ReferenceCounts.z32Count 224 + 0 : Nat) : ℝ) /
          RC4ReferenceCounts.sampleCount)) ≤
      1 - RC4Affinity.affinity q32 delta := by
  exact RC4ReferenceAffinity.affinity_gap_of_accurate_mode
    RC4ReferenceCounts.z32Count q32
    RC4ReferenceCounts.sampleCount 2707603553 0 2707603553 224
    (by decide) (by decide)
    RC4ReferenceCounts.z32Count_mode_margin
    (by intro value; simp [q32])
    (by decide)
    (fun value => le_trans (by norm_num [RC4ReferenceCounts.sampleCount] :
      (0 : ℝ) ≤ (137301272674 : ℝ) /
        RC4ReferenceCounts.sampleCount) (q32_min value))
    q32_normalized delta nonzero

theorem q16_affinity_gap (delta : Byte) (nonzero : delta ≠ 0) :
    ((4238462747 : ℝ) / RC4ReferenceCounts.sampleCount) ^ 2 /
        (4 * (((RC4ReferenceCounts.z16Count 240 + 0 : Nat) : ℝ) /
          RC4ReferenceCounts.sampleCount)) ≤
      1 - RC4Affinity.affinity q16 delta := by
  exact RC4ReferenceAffinity.affinity_gap_of_accurate_mode
    RC4ReferenceCounts.z16Count q16
    RC4ReferenceCounts.sampleCount 4238462747 0 4238462747 240
    (by decide) (by decide)
    RC4ReferenceCounts.z16Count_mode_margin
    (by intro value; simp [q16])
    (by decide)
    (fun value => le_trans (by norm_num [RC4ReferenceCounts.sampleCount] :
      (0 : ℝ) ≤ (137266888856 : ℝ) /
        RC4ReferenceCounts.sampleCount) (q16_min value))
    q16_normalized delta nonzero

noncomputable def z32ModeLoss : ℝ :=
  ((2707603553 : ℝ) / RC4ReferenceCounts.sampleCount) ^ 2 /
    (4 * (((RC4ReferenceCounts.z32Count 224 + 0 : Nat) : ℝ) /
      RC4ReferenceCounts.sampleCount))

noncomputable def z32Error : ℝ :=
  ((RC4ReferenceCounts.radiusCount : ℝ) /
      RC4ReferenceCounts.sampleCount) /
    (2 * ((137301272674 : ℝ) /
      RC4ReferenceCounts.sampleCount)) *
    ((44877119684 : ℝ) / RC4ReferenceCounts.sampleCount)

theorem z32_robust_gap_positive : 0 < z32ModeLoss - z32Error := by
  norm_num [z32ModeLoss, z32Error,
    RC4ReferenceCounts.sampleCount,
    RC4ReferenceCounts.radiusCount,
    RC4ReferenceCountCaps.z32_mode_count]

theorem uniform_z32_fixed_reference_moment
    (close : ∀ value : Byte,
      |RC4ReferenceCalibration.uniformKeyPopulation 1 value - q32 value| ≤
        (RC4ReferenceCounts.radiusCount : ℝ) /
          RC4ReferenceCounts.sampleCount)
    (delta : Byte) (nonzero : delta ≠ 0)
    (distance : (∑ value : Byte,
      |q32 (value ^^^ delta) - q32 value|) ≤
        (44877119684 : ℝ) / RC4ReferenceCounts.sampleCount) :
    scoreMoment (RC4ReferenceCalibration.uniformKeyPopulation 1) q32 delta ≤
      1 - (z32ModeLoss - z32Error) := by
  let m : ℝ := (137301272674 : ℝ) /
    RC4ReferenceCounts.sampleCount
  let epsilon : ℝ := (RC4ReferenceCounts.radiusCount : ℝ) /
    RC4ReferenceCounts.sampleCount
  have hm : 0 < m := by
    dsimp [m]
    norm_num [RC4ReferenceCounts.sampleCount]
  have he : 0 ≤ epsilon := by
    dsimp [epsilon]
    norm_num [RC4ReferenceCounts.sampleCount,
      RC4ReferenceCounts.radiusCount]
  have moment := fixed_reference_moment_bound
    (RC4ReferenceCalibration.uniformKeyPopulation 1) q32 delta
    m epsilon hm he q32_min
    (RC4UniformBias.byte_probability_normalized
      (RC4ReferenceCalibration.outputPosition 1))
    q32_normalized close
  have affinity_gap := q32_affinity_gap delta nonzero
  have coefficient : 0 ≤ epsilon / (2 * m) := by positivity
  have error_bound := mul_le_mul_of_nonneg_left distance coefficient
  calc
    scoreMoment (RC4ReferenceCalibration.uniformKeyPopulation 1) q32 delta ≤
        RC4Affinity.affinity q32 delta +
          epsilon / (2 * m) *
            (∑ value : Byte,
              |q32 (value ^^^ delta) - q32 value|) := moment
    _ ≤ (1 - z32ModeLoss) +
          epsilon / (2 * m) *
            ((44877119684 : ℝ) / RC4ReferenceCounts.sampleCount) := by
        simp only [Nat.add_zero] at affinity_gap
        dsimp [z32ModeLoss]
        linarith
    _ = 1 - (z32ModeLoss - z32Error) := by
      dsimp [z32Error, epsilon, m]
      ring

noncomputable def z16ModeLoss : ℝ :=
  ((4238462747 : ℝ) / RC4ReferenceCounts.sampleCount) ^ 2 /
    (4 * (((RC4ReferenceCounts.z16Count 240 + 0 : Nat) : ℝ) /
      RC4ReferenceCounts.sampleCount))

noncomputable def z16Error : ℝ :=
  ((RC4ReferenceCounts.radiusCount : ℝ) /
      RC4ReferenceCounts.sampleCount) /
    (2 * ((137266888856 : ℝ) /
      RC4ReferenceCounts.sampleCount)) *
    ((52922596252 : ℝ) / RC4ReferenceCounts.sampleCount)

theorem z16_robust_gap_positive : 0 < z16ModeLoss - z16Error := by
  norm_num [z16ModeLoss, z16Error,
    RC4ReferenceCounts.sampleCount,
    RC4ReferenceCounts.radiusCount,
    RC4ReferenceCountCaps.z16_mode_count]

theorem uniform_z16_fixed_reference_moment
    (close : ∀ value : Byte,
      |RC4ReferenceCalibration.uniformKeyPopulation 0 value - q16 value| ≤
        (RC4ReferenceCounts.radiusCount : ℝ) /
          RC4ReferenceCounts.sampleCount)
    (delta : Byte) (nonzero : delta ≠ 0)
    (distance : (∑ value : Byte,
      |q16 (value ^^^ delta) - q16 value|) ≤
        (52922596252 : ℝ) / RC4ReferenceCounts.sampleCount) :
    scoreMoment (RC4ReferenceCalibration.uniformKeyPopulation 0) q16 delta ≤
      1 - (z16ModeLoss - z16Error) := by
  let m : ℝ := (137266888856 : ℝ) /
    RC4ReferenceCounts.sampleCount
  let epsilon : ℝ := (RC4ReferenceCounts.radiusCount : ℝ) /
    RC4ReferenceCounts.sampleCount
  have hm : 0 < m := by
    dsimp [m]
    norm_num [RC4ReferenceCounts.sampleCount]
  have he : 0 ≤ epsilon := by
    dsimp [epsilon]
    norm_num [RC4ReferenceCounts.sampleCount,
      RC4ReferenceCounts.radiusCount]
  have moment := fixed_reference_moment_bound
    (RC4ReferenceCalibration.uniformKeyPopulation 0) q16 delta
    m epsilon hm he q16_min
    (RC4UniformBias.byte_probability_normalized
      (RC4ReferenceCalibration.outputPosition 0))
    q16_normalized close
  have affinity_gap := q16_affinity_gap delta nonzero
  have coefficient : 0 ≤ epsilon / (2 * m) := by positivity
  have error_bound := mul_le_mul_of_nonneg_left distance coefficient
  calc
    scoreMoment (RC4ReferenceCalibration.uniformKeyPopulation 0) q16 delta ≤
        RC4Affinity.affinity q16 delta +
          epsilon / (2 * m) *
            (∑ value : Byte,
              |q16 (value ^^^ delta) - q16 value|) := moment
    _ ≤ (1 - z16ModeLoss) +
          epsilon / (2 * m) *
            ((52922596252 : ℝ) / RC4ReferenceCounts.sampleCount) := by
        simp only [Nat.add_zero] at affinity_gap
        dsimp [z16ModeLoss]
        linarith
    _ = 1 - (z16ModeLoss - z16Error) := by
      dsimp [z16Error, epsilon, m]
      ring

end Cryptopals.RC4ReferenceRobustMoment
