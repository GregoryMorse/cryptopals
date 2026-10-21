import RC4ReferenceGenericRecovery
import RC4ReferenceCountCaps

/-! The numerical guard for a fresh RC4 reference table must leave room
    around the published empirical extrema. This module proves the widened
    interval is stable under two per-bin calibration errors, each at most
    the existing 49,627,675-count radius. It does not prove the published
    table is close to the exact RC4 law. -/
namespace Cryptopals.RC4ReferenceFreshGuard

open Cryptopals.RC4ReferenceCounts

abbrev Byte := Fin 256

theorem mode_gap_stable
    (published fresh : Byte → ℝ) (mode : Byte)
    (radius gap : ℝ)
    (close : ∀ value, |fresh value - published value| ≤ radius)
    (published_gap : ∀ value, value ≠ mode →
      gap + 2 * radius ≤ published mode - published value) :
    ∀ value, value ≠ mode → gap ≤ fresh mode - fresh value := by
  intro value different
  have mode_error := (abs_le.mp (close mode)).1
  have value_error := (abs_le.mp (close value)).2
  linarith [published_gap value different]

theorem xor_distance_stable
    (published fresh : Byte → ℝ) (shift : Byte)
    (radius distance : ℝ)
    (close : ∀ value, |fresh value - published value| ≤ radius)
    (published_distance :
      (∑ value : Byte,
        |published (value ^^^ shift) - published value|) +
          512 * radius ≤ distance) :
    (∑ value : Byte,
      |fresh (value ^^^ shift) - fresh value|) ≤ distance := by
  have pointwise (value : Byte) :
      |fresh (value ^^^ shift) - fresh value| ≤
        |published (value ^^^ shift) - published value| + 2 * radius := by
    have identity : fresh (value ^^^ shift) - fresh value =
        (fresh (value ^^^ shift) - published (value ^^^ shift)) +
        (published (value ^^^ shift) - published value) +
        (published value - fresh value) := by ring
    rw [identity]
    have first := abs_add_le
      (fresh (value ^^^ shift) - published (value ^^^ shift))
      (published (value ^^^ shift) - published value)
    have second := abs_add_le
      ((fresh (value ^^^ shift) - published (value ^^^ shift)) +
        (published (value ^^^ shift) - published value))
      (published value - fresh value)
    have reverse : |published value - fresh value| ≤ radius := by
      simpa only [abs_sub_comm] using close value
    linarith [close (value ^^^ shift)]
  calc
    (∑ value : Byte,
      |fresh (value ^^^ shift) - fresh value|) ≤
        ∑ value : Byte,
          (|published (value ^^^ shift) - published value| +
            2 * radius) := by
              apply Finset.sum_le_sum
              intro value _
              exact pointwise value
    _ = (∑ value : Byte,
          |published (value ^^^ shift) - published value|) +
            512 * radius := by
              simp [Finset.sum_add_distrib, nsmul_eq_mul]
              ring
    _ ≤ distance := published_distance

theorem two_stage_count_interval
    (published fresh : Nat) (population : ℝ)
    (published_lower : 137266888856 ≤ published)
    (published_upper : published ≤ 142334119071)
    (published_close :
      |population - (published : ℝ) / sampleCount| ≤
        (radiusCount : ℝ) / sampleCount)
    (fresh_close :
      |(fresh : ℝ) / sampleCount - population| ≤
        (radiusCount : ℝ) / sampleCount) :
    (137000000000 : ℝ) ≤ fresh ∧ (fresh : ℝ) ≤ 143000000000 := by
  have denominator : (0 : ℝ) < sampleCount := by
    norm_num [sampleCount]
  have hp := (abs_le.mp published_close)
  have hf := (abs_le.mp fresh_close)
  have lower :
      ((published : ℝ) - 2 * radiusCount) / sampleCount ≤
        (fresh : ℝ) / sampleCount := by
    have := hp.1
    have := hf.1
    dsimp [sampleCount, radiusCount] at *
    linarith
  have upper :
      (fresh : ℝ) / sampleCount ≤
        ((published : ℝ) + 2 * radiusCount) / sampleCount := by
    have := hp.2
    have := hf.2
    dsimp [sampleCount, radiusCount] at *
    linarith
  have pl : (137266888856 : ℝ) ≤ published := by exact_mod_cast published_lower
  have pu : (published : ℝ) ≤ 142334119071 := by exact_mod_cast published_upper
  constructor
  · have scaled := (div_le_div_iff₀ denominator denominator).mp lower
    dsimp [sampleCount, radiusCount] at scaled
    linarith
  · have scaled := (div_le_div_iff₀ denominator denominator).mp upper
    dsimp [sampleCount, radiusCount] at scaled
    linarith

theorem published_count_bounds (useZ16 : Bool) (value : Byte) :
    137266888856 ≤
      (if useZ16 then RC4ReferenceCounts.z16Count value
       else RC4ReferenceCounts.z32Count value) ∧
    (if useZ16 then RC4ReferenceCounts.z16Count value
     else RC4ReferenceCounts.z32Count value) ≤ 142334119071 := by
  cases useZ16 with
  | false =>
      simp only [Bool.false_eq_true, ↓reduceIte]
      exact ⟨le_trans (by decide : 137266888856 ≤ 137301272674)
        (RC4ReferenceCountCaps.z32_min_count value),
        le_trans (RC4ReferenceCountCaps.z32_max_count value)
          (by decide : 140732139806 ≤ 142334119071)⟩
  | true =>
      simp only [↓reduceIte]
      exact ⟨RC4ReferenceCountCaps.z16_min_count value,
        RC4ReferenceCountCaps.z16_max_count value⟩

/-- The published-row accuracy premise implies the small population cap
    needed by the variance-aware fresh-calibration theorem. -/
theorem population_cap_of_published_accuracy
    (published : Nat) (population : ℝ)
    (published_upper : published ≤ 142334119071)
    (close :
      |population - (published : ℝ) / sampleCount| ≤
        (radiusCount : ℝ) / sampleCount) :
    population ≤ (143000000000 : ℝ) / sampleCount := by
  have upper := (abs_le.mp close).2
  have count_upper : (published : ℝ) ≤ 142334119071 := by
    exact_mod_cast published_upper
  dsimp [sampleCount, radiusCount] at *
  linarith

theorem published_population_cap
    (population : Fin 30 → Byte → ℝ)
    (useZ16 : Fin 30 → Bool)
    (published_close : ∀ position value,
      |population position value -
        ((if useZ16 position then RC4ReferenceCounts.z16Count value
          else RC4ReferenceCounts.z32Count value : Nat) : ℝ) / sampleCount| ≤
          (radiusCount : ℝ) / sampleCount) :
    ∀ position value,
      population position value ≤ (143000000000 : ℝ) / sampleCount := by
  intro position value
  exact population_cap_of_published_accuracy
    (if useZ16 position then RC4ReferenceCounts.z16Count value
     else RC4ReferenceCounts.z32Count value)
    (population position value)
    (published_count_bounds (useZ16 position) value).2
    (published_close position value)

theorem fresh_table_bin_guard
    (referenceCount : Fin 30 → Byte → Nat)
    (population : Fin 30 → Byte → ℝ)
    (useZ16 : Fin 30 → Bool)
    (published_close : ∀ position value,
      |population position value -
        ((if useZ16 position then RC4ReferenceCounts.z16Count value
          else RC4ReferenceCounts.z32Count value : Nat) : ℝ) / sampleCount| ≤
          (radiusCount : ℝ) / sampleCount)
    (fresh_close : ∀ position value,
      |(referenceCount position value : ℝ) / sampleCount -
          population position value| ≤
        (radiusCount : ℝ) / sampleCount) :
    (∀ position value,
      (137000000000 : ℝ) ≤ referenceCount position value) ∧
    (∀ position value,
      (referenceCount position value : ℝ) ≤ 143000000000) := by
  constructor
  · intro position value
    exact (two_stage_count_interval
      (if useZ16 position then RC4ReferenceCounts.z16Count value
       else RC4ReferenceCounts.z32Count value)
      (referenceCount position value) (population position value)
      (published_count_bounds (useZ16 position) value).1
      (published_count_bounds (useZ16 position) value).2
      (published_close position value) (fresh_close position value)).1
  · intro position value
    exact (two_stage_count_interval
      (if useZ16 position then RC4ReferenceCounts.z16Count value
       else RC4ReferenceCounts.z32Count value)
      (referenceCount position value) (population position value)
      (published_count_bounds (useZ16 position) value).1
      (published_count_bounds (useZ16 position) value).2
      (published_close position value) (fresh_close position value)).2

/-- The direct common-guard calculation is too weak: combine the smallest
    z32 mode gap after two radius errors with the largest z16 XOR-distance
    bound after the coordinatewise triangle inequality. The resulting
    sufficient moment loss is nonpositive. This is a limitation of that
    bound, not a statement that the RC4 attack fails. -/
theorem naive_common_loss_nonpositive :
    ((2509092853 : ℝ) / sampleCount) ^ 2 /
        (4 * ((142433374421 : ℝ) / sampleCount)) -
      ((radiusCount : ℝ) / sampleCount) *
        ((103741335452 : ℝ) / sampleCount) /
          (2 * ((137167633506 : ℝ) / sampleCount)) ≤ 0 := by
  norm_num [sampleCount, radiusCount]

/-- Candidate common moment loss using a fresh 5,500,000-count accuracy
    radius instead of the much looser Hoeffding radius. Its concentration
    theorem and the associated fresh-table guard transfer are not yet
    established. -/
noncomputable def sharpCandidateLoss : ℝ :=
  ((2597348203 : ℝ) / sampleCount) ^ 2 /
      (4 * ((142389246746 : ℝ) / sampleCount)) -
    ((5500000 : ℝ) / sampleCount) *
      ((81147965852 : ℝ) / sampleCount) /
        (2 * ((137211761181 : ℝ) / sampleCount))

/-- If the sharper calibration/guard premises can be proved, the current
    1,016,985,400 attack samples per alignment have ample numerical budget. -/
theorem sharp_candidate_budget_129 :
    7650 * Real.exp
      (2 * (1016985400 : ℝ) *
        ((1 / 2 : ℝ) ^ 83 + (1 / 2 : ℝ) ^ 96)) *
      (1 - sharpCandidateLoss) ^ (1016985400 : Nat) ≤
        (1 / 2 : ℝ) ^ 129 := by
  apply RC4FixedReferenceTail.aggregate_near_budget_of_exponent
    129 sharpCandidateLoss
    (2 * (1016985400 : ℝ) *
      ((1 / 2 : ℝ) ^ 83 + (1 / 2 : ℝ) ^ 96)) 1016985400
  · norm_num [sharpCandidateLoss, sampleCount]
  · norm_num [sharpCandidateLoss, sampleCount]

end Cryptopals.RC4ReferenceFreshGuard
