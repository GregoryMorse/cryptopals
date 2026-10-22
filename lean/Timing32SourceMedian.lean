import Timing32SourceWideBudget
import Timing32MedianBridge

/-! Relate the source's indexed 1,025 paired differences to the finite
majority event used by the probability theorem and to the host median. -/
namespace Cryptopals.NoisyTimingBudget

open Cryptopals.FixedXor Cryptopals.SingleByteXor Cryptopals.HMACTiming
  Cryptopals.NoisyTiming

set_option maxRecDepth 2048

private theorem countP_ofFn_eq_ncard {n : ℕ} (f : Fin n → ℤ)
    (p : ℤ → Prop) [DecidablePred p] :
    (List.ofFn f).countP (fun value => decide (p value)) =
      Set.ncard {index : Fin n | p (f index)} := by
  classical
  rw [List.ofFn_eq_map, List.countP_map]
  have h := (List.nodup_finRange n).card_eq_countP
    (P := fun index : Fin n => p (f index))
  simp only [Function.comp_def]
  rw [← h]
  rw [Set.ncard_eq_toFinset_card]
  congr 1
  ext index
  simp

def sourceNoiseSamples (table : SourceResidueTable)
    (position : Fin 20) (candidate : Byte) : List ℤ :=
  List.ofFn (fun round : Fin 1025 =>
    sourcePairNoise table position round
      (sourceTableCandidateSlots table position candidate round))

theorem source_noise_samples_length (table : SourceResidueTable)
    (position : Fin 20) (candidate : Byte) :
    (sourceNoiseSamples table position candidate).length = 1025 := by
  simp only [sourceNoiseSamples, List.length_ofFn]

theorem source_noise_samples_lower_count (table : SourceResidueTable)
    (position : Fin 20) (candidate : Byte) :
    (sourceNoiseSamples table position candidate).countP
      (fun noise => decide (noise ≤ -2500)) =
    sourceLowerCandidateBadCount table position candidate := by
  rw [sourceNoiseSamples, countP_ofFn_eq_ncard]
  unfold sourceLowerCandidateBadCount
  apply congrArg Set.ncard
  ext round
  simp only [Set.mem_ofPred_eq, lowerAtomBad]
  exact (source_pair_lower_atom_iff table position round
    (sourceTableCandidateSlots table position candidate round))

theorem source_noise_samples_upper_count (table : SourceResidueTable)
    (position : Fin 20) (candidate : Byte) :
    (sourceNoiseSamples table position candidate).countP
      (fun noise => decide (2500 ≤ noise)) =
    sourceUpperCandidateBadCount table position candidate := by
  rw [sourceNoiseSamples, countP_ofFn_eq_ncard]
  unfold sourceUpperCandidateBadCount
  apply congrArg Set.ncard
  ext round
  simp only [Set.mem_ofPred_eq, upperAtomBad]
  exact (source_pair_upper_atom_iff table position round
    (sourceTableCandidateSlots table position candidate round))

private theorem source_lower_bad_in_union (table : SourceResidueTable)
    (position : Fin 20) (candidate : Byte)
    (bad : sourceLowerCandidateBadCount table position candidate ∈
      majorityCountSet) : table ∈ sourceAnyBadCandidate := by
  apply Set.mem_iUnion.mpr
  refine ⟨⟨⟨position, (BitVec.equivFin (m := 8)) candidate⟩,
    ⟨0, by decide⟩⟩, ?_⟩
  change sourceLowerCandidateBadCount table position
    (sourceCandidateByte ((BitVec.equivFin (m := 8)) candidate)) ∈
      majorityCountSet
  simpa [sourceCandidateByte] using bad

private theorem source_upper_bad_in_union (table : SourceResidueTable)
    (position : Fin 20) (candidate : Byte)
    (bad : sourceUpperCandidateBadCount table position candidate ∈
      majorityCountSet) : table ∈ sourceAnyBadCandidate := by
  apply Set.mem_iUnion.mpr
  refine ⟨⟨⟨position, (BitVec.equivFin (m := 8)) candidate⟩,
    ⟨1, by decide⟩⟩, ?_⟩
  change sourceUpperCandidateBadCount table position
    (sourceCandidateByte ((BitVec.equivFin (m := 8)) candidate)) ∈
      majorityCountSet
  simpa [sourceCandidateByte] using bad

theorem source_good_candidate_counts (table : SourceResidueTable)
    (good : table ∉ sourceAnyBadCandidate)
    (position : Fin 20) (candidate : Byte) :
    (sourceNoiseSamples table position candidate).countP
        (fun noise => decide (noise ≤ -2500)) ≤ 512 ∧
      (sourceNoiseSamples table position candidate).countP
        (fun noise => decide (2500 ≤ noise)) ≤ 512 := by
  have length := source_noise_samples_length table position candidate
  constructor
  · have cap := List.countP_le_length
      (p := fun noise : ℤ => decide (noise ≤ -2500))
      (l := sourceNoiseSamples table position candidate)
    rw [length] at cap
    rw [source_noise_samples_lower_count] at cap
    have excluded : sourceLowerCandidateBadCount table position candidate ∉
        majorityCountSet := by
      intro bad
      exact good (source_lower_bad_in_union table position candidate bad)
    rw [source_noise_samples_lower_count]
    by_contra tooMany
    have eligible : sourceLowerCandidateBadCount table position candidate ∈
        majorityCountSet := (mem_majority_count_set _).2 (by omega)
    exact excluded eligible
  · have cap := List.countP_le_length
      (p := fun noise : ℤ => decide (2500 ≤ noise))
      (l := sourceNoiseSamples table position candidate)
    rw [length] at cap
    rw [source_noise_samples_upper_count] at cap
    have excluded : sourceUpperCandidateBadCount table position candidate ∉
        majorityCountSet := by
      intro bad
      exact good (source_upper_bad_in_union table position candidate bad)
    rw [source_noise_samples_upper_count]
    by_contra tooMany
    have eligible : sourceUpperCandidateBadCount table position candidate ∈
        majorityCountSet := (mem_majority_count_set _).2 (by omega)
    exact excluded eligible

theorem source_good_median_bounds (table : SourceResidueTable)
    (good : table ∉ sourceAnyBadCandidate)
    (position : Fin 20) (candidate : Byte) (ideal : ℤ) :
    ideal - 2499 ≤ median ((sourceNoiseSamples table position candidate).map
      (fun noise => ideal + noise)) ∧
      median ((sourceNoiseSamples table position candidate).map
        (fun noise => ideal + noise)) ≤ ideal + 2499 := by
  have counts := source_good_candidate_counts table good position candidate
  exact shifted_noise_median_bounds
    (sourceNoiseSamples table position candidate) ideal
    (source_noise_samples_length table position candidate) counts.1 counts.2

/-- Under the source good event, the scorer's first-maximum tie rule
selects the correct next byte whenever the virtual service supplies the
5,000-microsecond prefix signal. -/
theorem source_good_byte_recovers (table : SourceResidueTable)
    (good : table ∉ sourceAnyBadCandidate)
    (position : Fin 20) (ideal : Byte → ℤ) (correct : Byte)
    (baseline : ℤ)
    (correctIdeal : baseline + 5000 ≤ ideal correct)
    (wrongIdeal : ∀ candidate, candidate ≠ correct →
      ideal candidate ≤ baseline) :
    best (fun candidate => median ((sourceNoiseSamples table position candidate).map
      (fun noise => ideal candidate + noise))) 0 keys = correct := by
  apply shifted_noise_byte_recovers
    (sourceNoiseSamples table position) ideal correct baseline
    correctIdeal wrongIdeal
  · exact source_noise_samples_length table position
  · intro candidate
    exact (source_good_candidate_counts table good position candidate).1
  · intro candidate
    exact (source_good_candidate_counts table good position candidate).2

def sourcePrefixPosition (known : List Byte) : Fin 20 :=
  ⟨known.length % 20, Nat.mod_lt _ (by decide)⟩

theorem source_prefix_position_eq (known : List Byte)
    (prefixShort : known.length < 20) :
    (sourcePrefixPosition known).val = known.length := by
  simp [sourcePrefixPosition, Nat.mod_eq_of_lt prefixShort]

def sourceMedianScore (table : SourceResidueTable)
    (ideal : List Byte → Byte → ℤ) (known : List Byte)
    (candidate : Byte) : ℤ :=
  median ((sourceNoiseSamples table (sourcePrefixPosition known) candidate).map
    (fun noise => ideal known candidate + noise))

/-- The source good event yields a successful, exact one-pass decision for
any virtual service whose paired ideal differences have the required
5,000-microsecond prefix separation. -/
theorem source_good_tag_recovers (table : SourceResidueTable)
    (good : table ∉ sourceAnyBadCandidate)
    (expected : List Byte) (ideal : List Byte → Byte → ℤ)
    (baseline : ℤ)
    (correctIdeal : ∀ known correct suffix,
      expected = known ++ correct :: suffix →
        baseline + 5000 ≤ ideal known correct)
    (wrongIdeal : ∀ known correct suffix,
      expected = known ++ correct :: suffix →
        ∀ candidate, candidate ≠ correct →
          ideal known candidate ≤ baseline) :
    oneAttemptDecision expected (sourceMedianScore table ideal) =
        some expected ∧ cappedQueries 1025 1 20 = 10496001 := by
  exact shifted_noise_tag_recovers expected
    (fun known candidate =>
      sourceNoiseSamples table (sourcePrefixPosition known) candidate)
    ideal baseline correctIdeal wrongIdeal
    (by intro known candidate
        exact source_noise_samples_length table _ _)
    (by intro known candidate
        exact (source_good_candidate_counts table good _ _).1)
    (by intro known candidate
        exact (source_good_candidate_counts table good _ _).2)

end Cryptopals.NoisyTimingBudget
