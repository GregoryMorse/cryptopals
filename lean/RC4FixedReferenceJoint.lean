import RC4ReferenceRobustMomentComplete
import RC4AffinityJoint

/-! A 30-position joint experiment for fixed-reference scoring. Only the
    per-position sample sequences need the stated independent-product
    marginals; positions themselves may be correlated. -/
namespace Cryptopals.RC4FixedReferenceJoint

open Cryptopals.RC4AffinityJoint
open Cryptopals.RC4FixedReferenceTail
open Cryptopals.RC4ReferenceRobustMomentComplete

abbrev Byte := Fin 256

theorem wrong_reference_winner_covered
    (q : Byte → ℝ) (positive : ∀ value, 0 < q value)
    (sample : Fin n → Byte) (plaintext selected : Byte)
    (maximal : ∀ candidate,
      referenceScore q (fun i => sample i ^^^ plaintext) candidate ≤
        referenceScore q (fun i => sample i ^^^ plaintext) selected)
    (wrong : selected ≠ plaintext) :
    ∃ rival : Fin 255,
      1 ≤ referenceRatio q (Fin.succ rival) sample := by
  have delta_ne_zero : plaintext ^^^ selected ≠ 0 := by
    intro zero
    have same := congrArg (fun value : Byte => value ^^^ selected) zero
    have equal : plaintext = selected := by
      simpa [Fin.xor_assoc (by decide : 256 = 2 ^ 8),
        Fin.xor_self, Fin.xor_comm] using same
    exact wrong equal.symm
  obtain ⟨rival, equal⟩ := Fin.exists_succ_eq_of_ne_zero delta_ne_zero
  refine ⟨rival, reference_score_beats_true_implies_ratio
    q (Fin.succ rival) sample positive ?_⟩
  have bound := maximal plaintext
  simpa [referenceScore, ← equal,
    Fin.xor_assoc (by decide : 256 = 2 ^ 8),
    Fin.xor_self] using bound

theorem single_event_mass_eq_referenceBadMass
    {Ω : Type*} [Fintype Ω]
    (mass : Ω → ℝ) (sample : Ω → Fin 30 → Fin n → Byte)
    (p q : Fin 30 → Byte → ℝ) (position : Fin 30) (delta : Byte)
    (marginal : ∀ samples : Fin n → Byte,
      eventMass mass (fun outcome => sample outcome position = samples) =
        RC4Affinity.sampleWeight (p position) samples) :
    eventMass mass (fun outcome =>
      1 ≤ referenceRatio (q position) delta (sample outcome position)) =
        referenceBadMass (p position) (q position) delta n := by
  classical
  unfold eventMass referenceBadMass
  calc
    (∑ outcome : Ω,
      if 1 ≤ referenceRatio (q position) delta
          (sample outcome position) then mass outcome else 0) =
        ∑ outcome : Ω, ∑ samples : Fin n → Byte,
          if sample outcome position = samples then
            (if 1 ≤ referenceRatio (q position) delta samples then
              mass outcome else 0) else 0 := by simp
    _ = ∑ samples : Fin n → Byte, ∑ outcome : Ω,
          if sample outcome position = samples then
            (if 1 ≤ referenceRatio (q position) delta samples then
              mass outcome else 0) else 0 := Finset.sum_comm
    _ = ∑ samples : Fin n → Byte,
          if 1 ≤ referenceRatio (q position) delta samples then
            RC4Affinity.sampleWeight (p position) samples else 0 := by
      apply Finset.sum_congr rfl
      intro samples _
      split_ifs with bad
      · rw [← marginal samples]
        unfold eventMass
        apply Finset.sum_congr rfl
        intro outcome _
        by_cases equal : sample outcome position = samples
        · simp [equal]
        · simp [equal]
      · simp

theorem whole_reference_event_mass_le_aggregate
    {Ω : Type*} [Fintype Ω]
    (mass : Ω → ℝ) (nonnegative : ∀ outcome, 0 ≤ mass outcome)
    (sample : Ω → Fin 30 → Fin n → Byte)
    (p q : Fin 30 → Byte → ℝ) (delta : Fin 255 → Byte)
    (marginal : ∀ position samples,
      eventMass mass (fun outcome => sample outcome position = samples) =
        RC4Affinity.sampleWeight (p position) samples) :
    eventMass mass (fun outcome => ∃ position : Fin 30,
      ∃ rival : Fin 255,
        1 ≤ referenceRatio (q position) (delta rival)
          (sample outcome position)) ≤
      ∑ position : Fin 30, ∑ rival : Fin 255,
        referenceBadMass (p position) (q position) (delta rival) n := by
  let events : (Fin 30 × Fin 255) → Ω → Prop := fun pair outcome =>
    1 ≤ referenceRatio (q pair.1) (delta pair.2)
      (sample outcome pair.1)
  calc
    eventMass mass (fun outcome => ∃ position : Fin 30,
      ∃ rival : Fin 255,
        1 ≤ referenceRatio (q position) (delta rival)
          (sample outcome position)) =
        eventMass mass (fun outcome => ∃ pair, events pair outcome) := by
      congr 1
      funext outcome
      simp [events]
    _ ≤ ∑ pair, eventMass mass (events pair) :=
      event_mass_le_union mass nonnegative events
    _ = ∑ position : Fin 30, ∑ rival : Fin 255,
          referenceBadMass (p position) (q position) (delta rival) n := by
      rw [Fintype.sum_prod_type]
      apply Finset.sum_congr rfl
      intro position _
      apply Finset.sum_congr rfl
      intro rival _
      exact single_event_mass_eq_referenceBadMass
        mass sample p q position (delta rival) (marginal position)

theorem uniform_reference_event_mass_129
    {Ω : Type*} [Fintype Ω]
    (mass : Ω → ℝ) (nonnegative : ∀ outcome, 0 ≤ mass outcome)
    (sample : Ω → Fin 30 → Fin 1016985400 → Byte)
    (useZ16 : Fin 30 → Bool)
    (close16 : ∀ value : Byte,
      |RC4ReferenceCalibration.uniformKeyPopulation 0 value -
        RC4ReferenceRobustMoment.q16 value| ≤
        (RC4ReferenceCounts.radiusCount : ℝ) /
          RC4ReferenceCounts.sampleCount)
    (close32 : ∀ value : Byte,
      |RC4ReferenceCalibration.uniformKeyPopulation 1 value -
        RC4ReferenceRobustMoment.q32 value| ≤
        (RC4ReferenceCounts.radiusCount : ℝ) /
          RC4ReferenceCounts.sampleCount)
    (marginal : ∀ position samples,
      eventMass mass (fun outcome => sample outcome position = samples) =
        RC4Affinity.sampleWeight (selectedLaw useZ16 position) samples) :
    eventMass mass (fun outcome => ∃ position : Fin 30,
      ∃ rival : Fin 255,
        1 ≤ referenceRatio (selectedReference useZ16 position)
          (Fin.succ rival) (sample outcome position)) ≤
      (1 / 2 : ℝ) ^ 129 := by
  exact (whole_reference_event_mass_le_aggregate
    mass nonnegative sample
    (selectedLaw useZ16) (selectedReference useZ16)
    Fin.succ marginal).trans
    (uniform_fixed_reference_aggregate_129
      useZ16 close16 close32 Fin.succ
      (fun rival => Fin.succ_ne_zero rival))

private theorem selected_reference_positive
    (useZ16 : Fin 30 → Bool) (position : Fin 30) (value : Byte) :
    0 < selectedReference useZ16 position value := by
  cases h : useZ16 position with
  | false =>
      simp only [selectedReference, h, Bool.false_eq_true, ↓reduceIte]
      exact lt_of_lt_of_le
        (by norm_num [RC4ReferenceCounts.sampleCount] :
          0 < (137301272674 : ℝ) / RC4ReferenceCounts.sampleCount)
        (RC4ReferenceRobustMoment.q32_min value)
  | true =>
      simp only [selectedReference, h, ↓reduceIte]
      exact lt_of_lt_of_le
        (by norm_num [RC4ReferenceCounts.sampleCount] :
          0 < (137266888856 : ℝ) / RC4ReferenceCounts.sampleCount)
        (RC4ReferenceRobustMoment.q16_min value)

theorem uniform_fixed_reference_selector_wrong_129
    {Ω : Type*} [Fintype Ω]
    (mass : Ω → ℝ) (nonnegative : ∀ outcome, 0 ≤ mass outcome)
    (sample : Ω → Fin 30 → Fin 1016985400 → Byte)
    (useZ16 : Fin 30 → Bool) (plaintext : Fin 30 → Byte)
    (selected : Ω → Fin 30 → Byte)
    (maximal : ∀ outcome position candidate,
      referenceScore (selectedReference useZ16 position)
        (fun i => sample outcome position i ^^^ plaintext position)
        candidate ≤
      referenceScore (selectedReference useZ16 position)
        (fun i => sample outcome position i ^^^ plaintext position)
        (selected outcome position))
    (close16 : ∀ value : Byte,
      |RC4ReferenceCalibration.uniformKeyPopulation 0 value -
        RC4ReferenceRobustMoment.q16 value| ≤
        (RC4ReferenceCounts.radiusCount : ℝ) /
          RC4ReferenceCounts.sampleCount)
    (close32 : ∀ value : Byte,
      |RC4ReferenceCalibration.uniformKeyPopulation 1 value -
        RC4ReferenceRobustMoment.q32 value| ≤
        (RC4ReferenceCounts.radiusCount : ℝ) /
          RC4ReferenceCounts.sampleCount)
    (marginal : ∀ position samples,
      eventMass mass (fun outcome => sample outcome position = samples) =
        RC4Affinity.sampleWeight (selectedLaw useZ16 position) samples) :
    eventMass mass (fun outcome => ∃ position : Fin 30,
      selected outcome position ≠ plaintext position) ≤
      (1 / 2 : ℝ) ^ 129 := by
  have covered (outcome : Ω)
      (wrong : ∃ position : Fin 30,
        selected outcome position ≠ plaintext position) :
      ∃ position : Fin 30, ∃ rival : Fin 255,
        1 ≤ referenceRatio (selectedReference useZ16 position)
          (Fin.succ rival) (sample outcome position) := by
    obtain ⟨position, unequal⟩ := wrong
    obtain ⟨rival, beats⟩ := wrong_reference_winner_covered
      (selectedReference useZ16 position)
      (selected_reference_positive useZ16 position)
      (sample outcome position) (plaintext position)
      (selected outcome position)
      (maximal outcome position) unequal
    exact ⟨position, rival, beats⟩
  exact (event_mass_mono mass nonnegative _ _ covered).trans
    (uniform_reference_event_mass_129 mass nonnegative sample
      useZ16 close16 close32 marginal)

end Cryptopals.RC4FixedReferenceJoint
