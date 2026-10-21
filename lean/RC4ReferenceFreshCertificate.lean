import RC4ReferenceFreshGuard
import RC4ReferenceRobustMomentComplete
import RC4BernoulliTailBudget

/-! Deterministic transfer of the published RC4 table's mode and XOR
    distance certificates to a freshly calibrated table. The published
    table's accuracy against the exact RC4 key law remains a premise. -/
namespace Cryptopals.RC4ReferenceFreshCertificate

open Cryptopals.RC4ReferenceCounts
open Cryptopals.RC4ReferenceFreshGuard

abbrev Byte := Fin 256

def publishedCount (useZ16 : Bool) (value : Byte) : Nat :=
  if useZ16 then z16Count value else z32Count value

def publishedMode (useZ16 : Bool) : Byte :=
  if useZ16 then 240 else 224

noncomputable def publishedTable (useZ16 : Bool) (value : Byte) : ℝ :=
  (publishedCount useZ16 value : ℝ) / sampleCount

theorem fresh_published_close
    (p fresh : Byte → ℝ) (useZ16 : Bool)
    (published_accuracy : ∀ value,
      |p value - publishedTable useZ16 value| ≤
        (radiusCount : ℝ) / sampleCount)
    (fresh_accuracy : ∀ value,
      |fresh value - p value| ≤ (8000000 : ℝ) / sampleCount) :
    ∀ value, |fresh value - publishedTable useZ16 value| ≤
      (57627675 : ℝ) / sampleCount := by
  intro value
  have triangle := abs_add_le (fresh value - p value)
    (p value - publishedTable useZ16 value)
  have sum_identity : fresh value - publishedTable useZ16 value =
      (fresh value - p value) +
        (p value - publishedTable useZ16 value) := by ring
  rw [sum_identity]
  have r := fresh_accuracy value
  have s := published_accuracy value
  dsimp [radiusCount, sampleCount] at *
  linarith

theorem published_mode_gap (useZ16 : Bool) (value : Byte)
    (different : value ≠ publishedMode useZ16) :
    (2707603553 : ℝ) / sampleCount ≤
      publishedTable useZ16 (publishedMode useZ16) -
        publishedTable useZ16 value := by
  cases useZ16 with
  | false =>
      simp only [publishedMode, publishedTable, publishedCount,
        Bool.false_eq_true, ↓reduceIte] at *
      have h := z32Count_mode_margin value different
      have h' : (z32Count value : ℝ) + 2707603553 ≤ z32Count 224 := by
        exact_mod_cast h
      dsimp [sampleCount]
      linear_combination h' / 35184372088832
  | true =>
      simp only [publishedMode, publishedTable, publishedCount,
        ↓reduceIte] at *
      have h := z16Count_mode_margin value different
      have h' : (z16Count value : ℝ) + 4238462747 ≤ z16Count 240 := by
        exact_mod_cast h
      dsimp [sampleCount]
      linear_combination h' / 35184372088832 +
        (by norm_num : (0 : ℝ) ≤ 4238462747 - 2707603553) /
          35184372088832

theorem fresh_mode_gap
    (p fresh : Byte → ℝ) (useZ16 : Bool)
    (published_accuracy : ∀ value,
      |p value - publishedTable useZ16 value| ≤
        (radiusCount : ℝ) / sampleCount)
    (fresh_accuracy : ∀ value,
      |fresh value - p value| ≤ (8000000 : ℝ) / sampleCount) :
    ∀ value, value ≠ publishedMode useZ16 →
      (2592348203 : ℝ) / sampleCount ≤
        fresh (publishedMode useZ16) - fresh value := by
  apply mode_gap_stable (publishedTable useZ16) fresh
    (publishedMode useZ16) ((57627675 : ℝ) / sampleCount)
    ((2592348203 : ℝ) / sampleCount)
    (fresh_published_close p fresh useZ16 published_accuracy fresh_accuracy)
  intro value different
  have h := published_mode_gap useZ16 value different
  dsimp [sampleCount] at *
  linarith

theorem published_xor_distance (useZ16 : Bool) (shift : Byte) :
    (∑ value : Byte,
      |publishedTable useZ16 (value ^^^ shift) -
        publishedTable useZ16 value|) ≤
      (52922596252 : ℝ) / sampleCount := by
  cases useZ16 with
  | false =>
      simpa only [publishedTable, publishedCount,
        Bool.false_eq_true, ↓reduceIte,
        RC4ReferenceRobustMoment.q32] using
        (RC4ReferenceRobustMomentComplete.z32_distance shift).trans
          (by norm_num [sampleCount])
  | true =>
      simpa only [publishedTable, publishedCount, ↓reduceIte,
        RC4ReferenceRobustMoment.q16] using
        RC4ReferenceRobustMomentComplete.z16_distance shift

theorem fresh_xor_distance
    (p fresh : Byte → ℝ) (useZ16 : Bool)
    (published_accuracy : ∀ value,
      |p value - publishedTable useZ16 value| ≤
        (radiusCount : ℝ) / sampleCount)
    (fresh_accuracy : ∀ value,
      |fresh value - p value| ≤ (8000000 : ℝ) / sampleCount)
    (shift : Byte) :
    (∑ value : Byte,
      |fresh (value ^^^ shift) - fresh value|) ≤
        (82427965852 : ℝ) / sampleCount := by
  apply xor_distance_stable (publishedTable useZ16) fresh shift
    ((57627675 : ℝ) / sampleCount)
    ((82427965852 : ℝ) / sampleCount)
    (fresh_published_close p fresh useZ16 published_accuracy fresh_accuracy)
  have h := published_xor_distance useZ16 shift
  dsimp [sampleCount] at *
  linarith

theorem fresh_count_bounds
    (p : Byte → ℝ) (freshCount : Byte → Nat) (useZ16 : Bool)
    (published_accuracy : ∀ value,
      |p value - publishedTable useZ16 value| ≤
        (radiusCount : ℝ) / sampleCount)
    (fresh_accuracy : ∀ value,
      |(freshCount value : ℝ) / sampleCount - p value| ≤
        (8000000 : ℝ) / sampleCount)
    (value : Byte) :
    (137209261181 : ℝ) ≤ freshCount value ∧
      (freshCount value : ℝ) ≤ 142391746746 := by
  have close := fresh_published_close p
    (fun value => (freshCount value : ℝ) / sampleCount)
    useZ16 published_accuracy fresh_accuracy value
  have bounds := published_count_bounds useZ16 value
  have lower : (137266888856 : ℝ) ≤ publishedCount useZ16 value := by
    exact_mod_cast bounds.1
  have upper : (publishedCount useZ16 value : ℝ) ≤ 142334119071 := by
    exact_mod_cast bounds.2
  dsimp [publishedTable, publishedCount, sampleCount] at close
  dsimp [publishedCount] at lower upper
  constructor <;> have h := abs_le.mp close <;> dsimp [sampleCount] at * <;>
    linarith

theorem fresh_row_normalized
    (freshCount : Byte → Nat)
    (row_total : (∑ value : Byte, freshCount value) = sampleCount) :
    (∑ value : Byte, (freshCount value : ℝ) / sampleCount) = 1 := by
  simp only [← Finset.sum_div, ← Nat.cast_sum, row_total]
  norm_num [sampleCount]

/-- A freshly calibrated table meeting the eight-million-count event
    gives the complete thirty-byte margin certificate at `2^-129`.
    Published-table accuracy is an explicit, separate premise. -/
theorem fresh_table_wrong_or_no_certificate_129
    {Ω : Type*} [Fintype Ω]
    (mass : Ω → ℝ) (nonnegative : ∀ outcome, 0 ≤ mass outcome)
    (sample : Ω → Fin 30 → Fin 1016985400 → Byte)
    (cookie : Fin 30 → Byte)
    (freshCount : Fin 30 → Byte → Nat)
    (p : Fin 30 → Byte → ℝ)
    (useZ16 : Fin 30 → Bool)
    (p_nonnegative : ∀ position value, 0 ≤ p position value)
    (p_normalized : ∀ position,
      (∑ value : Byte, p position value) = 1)
    (published_accuracy : ∀ position value,
      |p position value - publishedTable (useZ16 position) value| ≤
        (radiusCount : ℝ) / sampleCount)
    (fresh_accuracy : ∀ position value,
      |(freshCount position value : ℝ) / sampleCount -
        p position value| ≤ (8000000 : ℝ) / sampleCount)
    (row_total : ∀ position,
      (∑ value : Byte, freshCount position value) = sampleCount)
    (marginal : ∀ position samples,
      RC4AffinityJoint.eventMass mass
        (fun outcome => sample outcome position = samples) =
          RC4Affinity.sampleWeight (p position) samples) :
    RC4AffinityJoint.eventMass mass (fun outcome =>
      ∃ position : Fin 30,
        RC4ReferenceGenericRecovery.selected
            (sample outcome) cookie freshCount position ≠
          cookie position ∨
        ¬ RC4ReferenceHostDecision.certificate
            (RC4ReferenceGenericRecovery.ciphertextCounts
              (sample outcome) cookie position)
            (freshCount position) 1016985400
            (RC4ReferenceGenericRecovery.selected
              (sample outcome) cookie freshCount position)) ≤
      (1 / 2 : ℝ) ^ 129 := by
  let q := RC4ReferenceGenericHost.normalizedTable freshCount
  have bounds (position : Fin 30) (value : Byte) :=
    fresh_count_bounds (p position) (freshCount position)
      (useZ16 position) (published_accuracy position)
      (fresh_accuracy position) value
  have q_lower (position : Fin 30) (value : Byte) :
      (137209261181 : ℝ) / sampleCount ≤ q position value := by
    dsimp [q, RC4ReferenceGenericHost.normalizedTable]
    exact div_le_div_of_nonneg_right (bounds position value).1
      (by norm_num [sampleCount])
  have q_upper (position : Fin 30) (value : Byte) :
      q position value ≤ (142391746746 : ℝ) / sampleCount := by
    dsimp [q, RC4ReferenceGenericHost.normalizedTable]
    exact div_le_div_of_nonneg_right (bounds position value).2
      (by norm_num [sampleCount])
  have bin_lower (position : Fin 30) (value : Byte) :
      (137000000000 : ℝ) ≤ freshCount position value := by
    linarith [(bounds position value).1]
  have bin_upper (position : Fin 30) (value : Byte) :
      (freshCount position value : ℝ) ≤ 143000000000 := by
    linarith [(bounds position value).2]
  have q_normalized (position : Fin 30) :
      (∑ value : Byte, q position value) = 1 := by
    exact fresh_row_normalized (freshCount position)
      (row_total position)
  have close (position : Fin 30) (value : Byte) :
      |p position value - q position value| ≤
        (8000000 : ℝ) / sampleCount := by
    simpa only [q, RC4ReferenceGenericHost.normalizedTable,
      abs_sub_comm] using fresh_accuracy position value
  have mode_gap (position : Fin 30) (value : Byte)
      (different : value ≠ publishedMode (useZ16 position)) :
      (2592348203 : ℝ) / sampleCount ≤
        q position (publishedMode (useZ16 position)) -
          q position value := by
    exact fresh_mode_gap (p position)
      (fun value => q position value) (useZ16 position)
      (published_accuracy position)
      (by intro value; exact fresh_accuracy position value)
      value different
  have xor_distance (position : Fin 30) (shift : Byte) :
      (∑ value : Byte,
        |q position (value ^^^ shift) - q position value|) ≤
          (82427965852 : ℝ) / sampleCount := by
    exact fresh_xor_distance (p position)
      (fun value => q position value) (useZ16 position)
      (published_accuracy position)
      (by intro value; exact fresh_accuracy position value) shift
  apply RC4ReferenceGenericRecovery.guarded_wrong_or_no_certificate_129
    mass nonnegative sample cookie freshCount p
    (fun position => publishedMode (useZ16 position))
    ((137209261181 : ℝ) / sampleCount)
    ((142391746746 : ℝ) / sampleCount)
    ((8000000 : ℝ) / sampleCount)
    ((2592348203 : ℝ) / sampleCount)
    ((82427965852 : ℝ) / sampleCount)
  · norm_num [sampleCount]
  · norm_num [sampleCount]
  · norm_num [sampleCount]
  · norm_num [sampleCount]
  · exact p_nonnegative
  · exact q_lower
  · exact q_upper
  · exact bin_lower
  · exact bin_upper
  · exact q_normalized
  · exact p_normalized
  · exact close
  · exact mode_gap
  · exact xor_distance
  · exact marginal
  · simpa only [RC4BernoulliTailBudget.eightMillionLoss,
      mul_assoc, Nat.cast_ofNat] using
      RC4BernoulliTailBudget.eight_million_attack_budget_129

end Cryptopals.RC4ReferenceFreshCertificate
