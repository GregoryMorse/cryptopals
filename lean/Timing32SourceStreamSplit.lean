import Timing32SourceBadRounds
import Timing32SourceOrder

/-! Split the accepted source table into the independently distributed noise
and Fisher–Yates streams. Pair noise reads only the former, while the order
permutations and candidate visit slots read only the latter. -/
namespace Cryptopals.NoisyTimingBudget

open Cryptopals.FixedXor
open ProbabilityTheory
open scoped ProbabilityTheory

private theorem mem_pred_iff {α : Type*} (predicate : α → Prop)
    (item : α) : item ∈ {value | predicate value} ↔ predicate item :=
  Iff.rfl

def sourceJoinStreams (noise : SourceNoiseStream)
    (shuffle : SourceShuffleStream) : SourceResidueTable
  | .inl draw => noise draw
  | .inr draw => shuffle draw


def zeroNoiseStream : SourceNoiseStream :=
  fun draw => ⟨0, (source_wide_bound_range (.inl draw)).1⟩


def zeroShuffleStream : SourceShuffleStream :=
  fun draw => ⟨0, (source_wide_bound_range (.inr draw)).1⟩


theorem source_join_streams_roundtrip (table : SourceResidueTable) :
    sourceJoinStreams (sourceNoiseStream table)
      (sourceShuffleStream table) = table := by
  funext draw
  cases draw <;> rfl


theorem source_join_noise_stream (noise : SourceNoiseStream)
    (shuffle : SourceShuffleStream) :
    sourceNoiseStream (sourceJoinStreams noise shuffle) = noise := by
  rfl


theorem source_join_shuffle_stream (noise : SourceNoiseStream)
    (shuffle : SourceShuffleStream) :
    sourceShuffleStream (sourceJoinStreams noise shuffle) = shuffle := by
  rfl


def sourceNoisePairAtom (noise : SourceNoiseStream)
    (position : Fin 20) (round : Fin 1025) (slot : Fin 256) :
    TimingPairAtom :=
  sourcePairAtom (sourceJoinStreams noise zeroShuffleStream)
    position round slot


theorem source_pair_atom_uses_only_noise (noise : SourceNoiseStream)
    (shuffle : SourceShuffleStream) (position : Fin 20)
    (round : Fin 1025) (slot : Fin 256) :
    sourcePairAtom (sourceJoinStreams noise shuffle)
      position round slot =
        sourceNoisePairAtom noise position round slot := by
  rfl


theorem source_pair_atom_noise_projection (table : SourceResidueTable)
    (position : Fin 20) (round : Fin 1025) (slot : Fin 256) :
    sourcePairAtom table position round slot =
      sourceNoisePairAtom (sourceNoiseStream table) position round slot := by
  conv_lhs => rw [← source_join_streams_roundtrip table]
  exact source_pair_atom_uses_only_noise
    (sourceNoiseStream table) (sourceShuffleStream table)
    position round slot


def sourceShufflePositionOrders (shuffle : SourceShuffleStream)
    (position : Fin 20) : Fin 1025 → (Fin 256 ≃ Byte) :=
  sourcePositionOrders (sourceJoinStreams zeroNoiseStream shuffle) position


theorem source_position_orders_uses_only_shuffle
    (noise : SourceNoiseStream) (shuffle : SourceShuffleStream)
    (position : Fin 20) :
    sourcePositionOrders (sourceJoinStreams noise shuffle) position =
      sourceShufflePositionOrders shuffle position := by
  funext round
  rfl


theorem source_position_orders_shuffle_projection
    (table : SourceResidueTable) (position : Fin 20) :
    sourcePositionOrders table position =
      sourceShufflePositionOrders (sourceShuffleStream table) position := by
  conv_lhs => rw [← source_join_streams_roundtrip table]
  exact source_position_orders_uses_only_shuffle
    (sourceNoiseStream table) (sourceShuffleStream table) position


def sourceCandidateVisitSlots (shuffle : SourceShuffleStream)
    (position : Fin 20) (candidate : Byte) :
    Fin 1025 → Fin 256 :=
  fun round => (sourceShufflePositionOrders shuffle position round).symm
    candidate


theorem source_candidate_visit_slots_projection
    (table : SourceResidueTable) (position : Fin 20)
    (candidate : Byte) (round : Fin 1025) :
    (sourcePositionOrders table position round).symm candidate =
      sourceCandidateVisitSlots (sourceShuffleStream table)
        position candidate round := by
  rw [source_position_orders_shuffle_projection]
  rfl


noncomputable def sourceNoiseLowerBadCount (noise : SourceNoiseStream)
    (position : Fin 20) (slots : Fin 1025 → Fin 256) : ℕ :=
  Set.ncard {round : Fin 1025 | lowerAtomBad
    (sourceNoisePairAtom noise position round (slots round))}


noncomputable def sourceNoiseUpperBadCount (noise : SourceNoiseStream)
    (position : Fin 20) (slots : Fin 1025 → Fin 256) : ℕ :=
  Set.ncard {round : Fin 1025 | upperAtomBad
    (sourceNoisePairAtom noise position round (slots round))}


set_option maxRecDepth 4096 in
theorem source_lower_bad_count_noise_projection
    (table : SourceResidueTable) (position : Fin 20)
    (slots : Fin 1025 → Fin 256) :
    Set.ncard {round : Fin 1025 | lowerAtomBad
        (sourcePairAtom table position round (slots round))} =
      sourceNoiseLowerBadCount (sourceNoiseStream table)
        position slots := by
  apply congrArg Set.ncard
  ext round
  simp only [mem_pred_iff, source_pair_atom_noise_projection]


set_option maxRecDepth 4096 in
theorem source_upper_bad_count_noise_projection
    (table : SourceResidueTable) (position : Fin 20)
    (slots : Fin 1025 → Fin 256) :
    Set.ncard {round : Fin 1025 | upperAtomBad
        (sourcePairAtom table position round (slots round))} =
      sourceNoiseUpperBadCount (sourceNoiseStream table)
        position slots := by
  apply congrArg Set.ncard
  ext round
  simp only [mem_pred_iff, source_pair_atom_noise_projection]


theorem source_noise_lower_bad_count_law (position : Fin 20)
    (slots : Fin 1025 → Fin 256) :
    HasLaw (fun noise : SourceNoiseStream =>
      sourceNoiseLowerBadCount noise position slots)
      Bin(1025, lowerModelP)
      (uniformOn (Set.univ : Set SourceNoiseStream)) := by
  have sourceLaw := source_lower_bad_count_law position slots
  have same : (fun table : SourceResidueTable =>
      sourceNoiseLowerBadCount (sourceNoiseStream table)
        position slots) =
      (fun table => Set.ncard {round : Fin 1025 | lowerAtomBad
        (sourcePairAtom table position round (slots round))}) := by
    funext table
    exact (source_lower_bad_count_noise_projection table position slots).symm
  rw [← same] at sourceLaw
  have idLaw : HasLaw (id : SourceNoiseStream → SourceNoiseStream)
      (uniformOn (Set.univ : Set SourceNoiseStream))
      (uniformOn (Set.univ : Set SourceNoiseStream)) := HasLaw.id
  have transferred := HasLaw.comp_of_hasLaw_comp
    (f := fun noise : SourceNoiseStream =>
      sourceNoiseLowerBadCount noise position slots)
    (measurable_of_finite _).aemeasurable
    source_noise_stream_law
    idLaw
    sourceLaw
  simpa only [Function.id_def] using transferred


theorem source_noise_upper_bad_count_law (position : Fin 20)
    (slots : Fin 1025 → Fin 256) :
    HasLaw (fun noise : SourceNoiseStream =>
      sourceNoiseUpperBadCount noise position slots)
      Bin(1025, upperModelP)
      (uniformOn (Set.univ : Set SourceNoiseStream)) := by
  have sourceLaw := source_upper_bad_count_law position slots
  have same : (fun table : SourceResidueTable =>
      sourceNoiseUpperBadCount (sourceNoiseStream table)
        position slots) =
      (fun table => Set.ncard {round : Fin 1025 | upperAtomBad
        (sourcePairAtom table position round (slots round))}) := by
    funext table
    exact (source_upper_bad_count_noise_projection table position slots).symm
  rw [← same] at sourceLaw
  have idLaw : HasLaw (id : SourceNoiseStream → SourceNoiseStream)
      (uniformOn (Set.univ : Set SourceNoiseStream))
      (uniformOn (Set.univ : Set SourceNoiseStream)) := HasLaw.id
  have transferred := HasLaw.comp_of_hasLaw_comp
    (f := fun noise : SourceNoiseStream =>
      sourceNoiseUpperBadCount noise position slots)
    (measurable_of_finite _).aemeasurable
    source_noise_stream_law
    idLaw
    sourceLaw
  simpa only [Function.id_def] using transferred


theorem source_noise_lower_bad_majority_lt_2pow_143
    (position : Fin 20) (slots : Fin 1025 → Fin 256) :
    (uniformOn (Set.univ : Set SourceNoiseStream)).real
      {noise | sourceNoiseLowerBadCount noise position slots ∈
        majorityCountSet} < (1 / 2 : ℝ) ^ 143 :=
  lower_count_tail_of_binomial_law
    (uniformOn (Set.univ : Set SourceNoiseStream))
    (fun noise => sourceNoiseLowerBadCount noise position slots)
    (source_noise_lower_bad_count_law position slots)


theorem source_noise_upper_bad_majority_lt_2pow_143
    (position : Fin 20) (slots : Fin 1025 → Fin 256) :
    (uniformOn (Set.univ : Set SourceNoiseStream)).real
      {noise | sourceNoiseUpperBadCount noise position slots ∈
        majorityCountSet} < (1 / 2 : ℝ) ^ 143 :=
  upper_count_tail_of_binomial_law
    (uniformOn (Set.univ : Set SourceNoiseStream))
    (fun noise => sourceNoiseUpperBadCount noise position slots)
    (source_noise_upper_bad_count_law position slots)

end Cryptopals.NoisyTimingBudget
