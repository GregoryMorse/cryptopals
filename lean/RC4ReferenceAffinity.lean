import RC4AffinityGap
import RC4ReferenceCalibration
import RC4AffinityJoint

/-! A distributional interpretation of an accurate reference histogram.
    The published histogram's accuracy is a premise, not an unconditional
    theorem about the uniform 128-bit RC4 keyspace. -/
namespace Cryptopals.RC4ReferenceAffinity

open Cryptopals.RC4Affinity
open Cryptopals.RC4AffinityGap
open Cryptopals.RC4ReferenceCalibration

abbrev Byte := Fin 256

theorem affinity_gap_of_accurate_mode
    (counts : Byte → Nat) (p : Byte → ℝ)
    (n margin radius lower : Nat) (mode : Byte)
    (n_positive : 0 < n) (cap_positive : 0 < counts mode + radius)
    (count_margin : ∀ value ≠ mode,
      counts value + margin ≤ counts mode)
    (close : ∀ value,
      |p value - (counts value : ℝ) / n| ≤ (radius : ℝ) / n)
    (lower_margin : lower + 2 * radius ≤ margin)
    (nonnegative : ∀ value, 0 ≤ p value)
    (normalized : (∑ value : Byte, p value) = 1)
    (delta : Byte) (nonzero : delta ≠ 0) :
    ((lower : ℝ) / n) ^ 2 /
        (4 * (((counts mode + radius : Nat) : ℝ) / n)) ≤
      1 - affinity p delta := by
  have hn : (0 : ℝ) < n := Nat.cast_pos.mpr n_positive
  let M : ℝ := (counts mode + radius : Nat) / n
  have hM : 0 < M := by
    dsimp [M]
    exact div_pos (Nat.cast_pos.mpr cap_positive) hn
  have population_gap (value : Byte) (different : value ≠ mode) :
      (lower : ℝ) / n ≤ p mode - p value :=
    mode_gap_of_bin_accuracy counts p n margin radius lower mode
      n_positive count_margin close lower_margin value different
  have mode_upper : p mode ≤ M := by
    have h := (abs_le.mp (close mode)).2
    dsimp [M]
    rw [Nat.cast_add, add_div]
    linarith
  have bounded (value : Byte) : p value ≤ M := by
    by_cases equal : value = mode
    · simpa [equal] using mode_upper
    · have gap := population_gap value equal
      have lower_nonnegative : (0 : ℝ) ≤ (lower : ℝ) / n := by positivity
      linarith
  have distinct : mode ≠ mode ^^^ delta := by
    intro fixed
    have h := congrArg (fun value : Byte => mode ^^^ value) fixed
    have twice : mode ^^^ (mode ^^^ delta) = delta :=
      RC4Core.xor_left_twice mode delta
    rw [twice, Fin.xor_self] at h
    exact nonzero h.symm
  have gap := population_gap (mode ^^^ delta) distinct.symm
  have pair := affinity_gap_of_pair p nonnegative normalized delta mode
    distinct M hM bounded
  have nonnegative_lower : (0 : ℝ) ≤ (lower : ℝ) / n := by positivity
  have squared : ((lower : ℝ) / n) ^ 2 ≤
      (p mode - p (mode ^^^ delta)) ^ 2 := by
    nlinarith
  have quotient : ((lower : ℝ) / n) ^ 2 / (4 * M) ≤
      1 - affinity p delta := by
    apply (div_le_iff₀ (by positivity : 0 < 4 * M)).mpr
    nlinarith
  exact quotient

theorem z16_affinity_gap_of_reference_accuracy
    (p : Byte → ℝ)
    (nonnegative : ∀ value, 0 ≤ p value)
    (normalized : (∑ value : Byte, p value) = 1)
    (close : ∀ value : Byte,
      |p value - (RC4ReferenceCounts.z16Count value : ℝ) /
        RC4ReferenceCounts.sampleCount| ≤
        (RC4ReferenceCounts.radiusCount : ℝ) /
          RC4ReferenceCounts.sampleCount)
    (delta : Byte) (nonzero : delta ≠ 0) :
    ((4139207397 : ℝ) / RC4ReferenceCounts.sampleCount) ^ 2 /
        (4 * (((RC4ReferenceCounts.z16Count 240 +
          RC4ReferenceCounts.radiusCount : Nat) : ℝ) /
          RC4ReferenceCounts.sampleCount)) ≤
      1 - affinity p delta := by
  exact affinity_gap_of_accurate_mode
    RC4ReferenceCounts.z16Count p
    RC4ReferenceCounts.sampleCount 4238462747
    RC4ReferenceCounts.radiusCount 4139207397 240
    (by decide) (by decide)
    RC4ReferenceCounts.z16Count_mode_margin close (by decide)
    nonnegative normalized delta nonzero

theorem z32_affinity_gap_of_reference_accuracy
    (p : Byte → ℝ)
    (nonnegative : ∀ value, 0 ≤ p value)
    (normalized : (∑ value : Byte, p value) = 1)
    (close : ∀ value : Byte,
      |p value - (RC4ReferenceCounts.z32Count value : ℝ) /
        RC4ReferenceCounts.sampleCount| ≤
        (RC4ReferenceCounts.radiusCount : ℝ) /
          RC4ReferenceCounts.sampleCount)
    (delta : Byte) (nonzero : delta ≠ 0) :
    ((2608348203 : ℝ) / RC4ReferenceCounts.sampleCount) ^ 2 /
        (4 * (((RC4ReferenceCounts.z32Count 224 +
          RC4ReferenceCounts.radiusCount : Nat) : ℝ) /
          RC4ReferenceCounts.sampleCount)) ≤
      1 - affinity p delta := by
  exact affinity_gap_of_accurate_mode
    RC4ReferenceCounts.z32Count p
    RC4ReferenceCounts.sampleCount 2707603553
    RC4ReferenceCounts.radiusCount 2608348203 224
    (by decide) (by decide)
    RC4ReferenceCounts.z32Count_mode_margin close (by decide)
    nonnegative normalized delta nonzero

theorem z16_exact_affinity_gap :
    ((4139207397 : ℝ) / RC4ReferenceCounts.sampleCount) ^ 2 /
        (4 * (((RC4ReferenceCounts.z16Count 240 +
          RC4ReferenceCounts.radiusCount : Nat) : ℝ) /
          RC4ReferenceCounts.sampleCount)) =
      (17133037875379515609 : ℝ) /
        20038730899653146011762688 := by
  norm_num [RC4ReferenceCounts.sampleCount,
    RC4ReferenceCounts.radiusCount, RC4ReferenceCounts.z16Count,
    RC4ReferenceCounts.z16CountChunks]

theorem z32_exact_affinity_gap :
    ((2608348203 : ℝ) / RC4ReferenceCounts.sampleCount) ^ 2 /
        (4 * (((RC4ReferenceCounts.z32Count 224 +
          RC4ReferenceCounts.radiusCount : Nat) : ℝ) /
          RC4ReferenceCounts.sampleCount)) =
      (755942260899258801 : ℝ) /
        2201474706833303511498752 := by
  norm_num [RC4ReferenceCounts.sampleCount,
    RC4ReferenceCounts.radiusCount, RC4ReferenceCounts.z32Count,
    RC4ReferenceCounts.z32CountChunks]

theorem uniform_z16_affinity_gap_of_reference_accuracy
    (close : ∀ position value,
      |uniformKeyPopulation position value -
        (referenceCount position value : ℝ) /
          RC4ReferenceCounts.sampleCount| ≤
        (RC4ReferenceCounts.radiusCount : ℝ) /
          RC4ReferenceCounts.sampleCount)
    (delta : Byte) (nonzero : delta ≠ 0) :
    (17133037875379515609 : ℝ) /
        20038730899653146011762688 ≤
      1 - affinity (uniformKeyPopulation 0) delta := by
  have hclose (value : Byte) :
      |uniformKeyPopulation 0 value -
        (RC4ReferenceCounts.z16Count value : ℝ) /
          RC4ReferenceCounts.sampleCount| ≤
        (RC4ReferenceCounts.radiusCount : ℝ) /
          RC4ReferenceCounts.sampleCount := by
    simpa [referenceCount] using close 0 value
  have h := z16_affinity_gap_of_reference_accuracy
    (uniformKeyPopulation 0)
    (RC4UniformBias.byte_probability_nonnegative (outputPosition 0))
    (RC4UniformBias.byte_probability_normalized (outputPosition 0))
    hclose delta nonzero
  rw [z16_exact_affinity_gap] at h
  exact h

theorem uniform_z32_affinity_gap_of_reference_accuracy
    (close : ∀ position value,
      |uniformKeyPopulation position value -
        (referenceCount position value : ℝ) /
          RC4ReferenceCounts.sampleCount| ≤
        (RC4ReferenceCounts.radiusCount : ℝ) /
          RC4ReferenceCounts.sampleCount)
    (delta : Byte) (nonzero : delta ≠ 0) :
    (755942260899258801 : ℝ) /
        2201474706833303511498752 ≤
      1 - affinity (uniformKeyPopulation 1) delta := by
  have hclose (value : Byte) :
      |uniformKeyPopulation 1 value -
        (RC4ReferenceCounts.z32Count value : ℝ) /
          RC4ReferenceCounts.sampleCount| ≤
        (RC4ReferenceCounts.radiusCount : ℝ) /
          RC4ReferenceCounts.sampleCount := by
    simpa [referenceCount] using close 1 value
  have h := z32_affinity_gap_of_reference_accuracy
    (uniformKeyPopulation 1)
    (RC4UniformBias.byte_probability_nonnegative (outputPosition 1))
    (RC4UniformBias.byte_probability_normalized (outputPosition 1))
    hclose delta nonzero
  rw [z32_exact_affinity_gap] at h
  exact h

private theorem ideal_budget_of_exponent (bits : Nat) (h : ℝ) (n : Nat)
    (h_nonnegative : 0 ≤ 1 - h)
    (exponent : ((bits + 13 : Nat) : ℝ) ≤ n * h) :
    7650 * (1 - h) ^ n ≤ (1 / 2 : ℝ) ^ bits := by
  have base_le : 1 - h ≤ Real.exp (-h) := by
    have e := Real.add_one_le_exp (-h)
    linarith
  have power_le : (1 - h) ^ n ≤ Real.exp (-h) ^ n :=
    pow_le_pow_left₀ h_nonnegative base_le _
  have exp_power : Real.exp (-h) ^ n =
      Real.exp (-(n * h)) := by
    rw [← Real.exp_nat_mul]
    congr 1
    ring
  have exp_bound : Real.exp (-(n * h)) ≤
      Real.exp (-((bits + 13 : Nat) : ℝ)) :=
    Real.exp_le_exp.mpr (by linarith)
  have exp_half : Real.exp (-((bits + 13 : Nat) : ℝ)) ≤
      (1 / 2 : ℝ) ^ (bits + 13) := by
    have hbase : Real.exp (-1) ≤ (1 / 2 : ℝ) :=
      le_of_lt Real.exp_neg_one_lt_half
    have hpow := pow_le_pow_left₀ (le_of_lt (Real.exp_pos _)) hbase (bits + 13)
    have heq : Real.exp (-((bits + 13 : Nat) : ℝ)) =
        Real.exp (-1) ^ (bits + 13) := by
      simpa using (Real.exp_nat_mul (-1) (bits + 13))
    rw [heq]
    exact hpow
  calc
    7650 * (1 - h) ^ n ≤ 7650 * Real.exp (-h) ^ n :=
      mul_le_mul_of_nonneg_left power_le (by norm_num)
    _ = 7650 * Real.exp (-(n * h)) := by rw [exp_power]
    _ ≤ 7650 * Real.exp (-((bits + 13 : Nat) : ℝ)) :=
      mul_le_mul_of_nonneg_left exp_bound (by norm_num)
    _ ≤ 7650 * (1 / 2 : ℝ) ^ (bits + 13) :=
      mul_le_mul_of_nonneg_left exp_half (by norm_num)
    _ ≤ (1 / 2 : ℝ) ^ bits := by
      rw [pow_add]
      have factor : (7650 : ℝ) * (1 / 2 : ℝ) ^ 13 ≤ 1 := by norm_num
      nlinarith [mul_nonneg (sub_nonneg.mpr factor)
        (pow_nonneg (by norm_num : (0 : ℝ) ≤ 1 / 2) bits)]

/-- A conservative dyadic count for an ideal selector that knows the
    true distribution. This is not the host's finite-calibration budget. -/
theorem ideal_known_law_budget_128 :
    let h : ℝ := (755942260899258801 : ℝ) /
      2201474706833303511498752
    7650 * (1 - h) ^ (410623867 : Nat) ≤ (1 / 2 : ℝ) ^ 128 := by
  intro h
  apply ideal_budget_of_exponent 128 h 410623867
  · dsimp [h]
    norm_num
  · dsimp [h]
    norm_num

/-- Reserve one bit for a joint predeclared reference experiment. -/
theorem ideal_known_law_budget_129 :
    let h : ℝ := (755942260899258801 : ℝ) /
      2201474706833303511498752
    7650 * (1 - h) ^ (413536093 : Nat) ≤ (1 / 2 : ℝ) ^ 129 := by
  intro h
  apply ideal_budget_of_exponent 129 h 413536093
  · dsimp [h]
    norm_num
  · dsimp [h]
    norm_num

theorem uniform_affinity_cap_of_reference_accuracy
    (close : ∀ position value,
      |uniformKeyPopulation position value -
        (referenceCount position value : ℝ) /
          RC4ReferenceCounts.sampleCount| ≤
        (RC4ReferenceCounts.radiusCount : ℝ) /
          RC4ReferenceCounts.sampleCount)
    (position : Fin 2) (delta : Byte) (nonzero : delta ≠ 0) :
    affinity (uniformKeyPopulation position) delta ≤
      1 - (755942260899258801 : ℝ) /
        2201474706833303511498752 := by
  fin_cases position
  · have h := uniform_z16_affinity_gap_of_reference_accuracy
      close delta nonzero
    have comparison :
        (755942260899258801 : ℝ) /
          2201474706833303511498752 ≤
        (17133037875379515609 : ℝ) /
          20038730899653146011762688 := by norm_num
    change affinity (uniformKeyPopulation 0) delta ≤
      1 - (755942260899258801 : ℝ) /
        2201474706833303511498752
    linarith
  · have h := uniform_z32_affinity_gap_of_reference_accuracy
      close delta nonzero
    change affinity (uniformKeyPopulation 1) delta ≤
      1 - (755942260899258801 : ℝ) /
        2201474706833303511498752
    linarith

/-- The exact 30-byte ideal likelihood experiment has a 128-bit
    wrong-answer bound, conditional on the published 512-bin accuracy event.
    The finite-calibration host still needs its own separate analysis. -/
theorem ideal_uniform_cookie_aggregate_128
    (close : ∀ position value,
      |uniformKeyPopulation position value -
        (referenceCount position value : ℝ) /
          RC4ReferenceCounts.sampleCount| ≤
        (RC4ReferenceCounts.radiusCount : ℝ) /
          RC4ReferenceCounts.sampleCount) :
    (∑ position : Fin 30, ∑ rival : Fin 255,
      badMass
        (uniformKeyPopulation (RC4SampleHist.alignment position))
        (Fin.succ rival) 410623867) ≤
      (1 / 2 : ℝ) ^ 128 := by
  apply RC4Affinity.aggregate_rival_mass_128
    (fun position => uniformKeyPopulation
      (RC4SampleHist.alignment position))
    Fin.succ 410623867
    (1 - (755942260899258801 : ℝ) /
      2201474706833303511498752)
  · intro position value
    exact RC4UniformBias.byte_probability_nonnegative _ _
  · intro position rival
    exact uniform_affinity_cap_of_reference_accuracy close
      (RC4SampleHist.alignment position) (Fin.succ rival)
      (Fin.succ_ne_zero rival)
  · simpa using ideal_known_law_budget_128

theorem ideal_uniform_cookie_wrong_mass_128
    {Ω : Type*} [Fintype Ω]
    (mass : Ω → ℝ) (mass_nonnegative : ∀ outcome, 0 ≤ mass outcome)
    (sample : Ω → Fin 30 → Fin 410623867 → Byte)
    (plaintext : Fin 30 → Byte) (selected : Ω → Fin 30 → Byte)
    (maximal : ∀ outcome position candidate,
      RC4AffinityJoint.idealScore
        (uniformKeyPopulation (RC4SampleHist.alignment position))
        (fun i => sample outcome position i ^^^ plaintext position) candidate ≤
      RC4AffinityJoint.idealScore
        (uniformKeyPopulation (RC4SampleHist.alignment position))
        (fun i => sample outcome position i ^^^ plaintext position)
        (selected outcome position))
    (marginal : ∀ position samples,
      RC4AffinityJoint.eventMass mass
        (fun outcome => sample outcome position = samples) =
      sampleWeight
        (uniformKeyPopulation (RC4SampleHist.alignment position)) samples)
    (close : ∀ position value,
      |uniformKeyPopulation position value -
        (referenceCount position value : ℝ) /
          RC4ReferenceCounts.sampleCount| ≤
        (RC4ReferenceCounts.radiusCount : ℝ) /
          RC4ReferenceCounts.sampleCount) :
    RC4AffinityJoint.eventMass mass
      (fun outcome => ∃ position : Fin 30,
        selected outcome position ≠ plaintext position) ≤
      (1 / 2 : ℝ) ^ 128 := by
  apply RC4AffinityJoint.ideal_cookie_wrong_mass_128
    mass mass_nonnegative sample
    (fun position => uniformKeyPopulation
      (RC4SampleHist.alignment position))
    plaintext selected maximal marginal
    (fun position value => RC4UniformBias.byte_probability_nonnegative _ _)
    (1 - (755942260899258801 : ℝ) /
      2201474706833303511498752)
  · intro position rival
    exact uniform_affinity_cap_of_reference_accuracy close
      (RC4SampleHist.alignment position) (Fin.succ rival)
      (Fin.succ_ne_zero rival)
  · simpa using ideal_known_law_budget_128

end Cryptopals.RC4ReferenceAffinity
