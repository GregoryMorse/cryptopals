import Timing32SourceShuffleMix
import Mathlib.Data.BitVec

/-! Union the actual shuffled candidate timing tails over all 20 tag
positions, 256 byte candidates and both sides of the score gap. -/
namespace Cryptopals.NoisyTimingBudget

open ProbabilityTheory MeasureTheory Cryptopals.FixedXor

def sourceCandidateByte (candidate : Fin 256) : Byte :=
  (BitVec.equivFin (m := 8)).symm candidate


abbrev SourceBadCandidateIndex := (Fin 20 × Fin 256) × Fin 2


def sourceBadCandidateEvent (index : SourceBadCandidateIndex) :
    Set SourceResidueTable :=
  if index.2.val = 0 then
    {table | sourceLowerCandidateBadCount table index.1.1
      (sourceCandidateByte index.1.2) ∈ majorityCountSet}
  else
    {table | sourceUpperCandidateBadCount table index.1.1
      (sourceCandidateByte index.1.2) ∈ majorityCountSet}


theorem source_bad_candidate_event_le_2pow_143
    (index : SourceBadCandidateIndex) :
    (uniformOn (Set.univ : Set SourceResidueTable)).real
      (sourceBadCandidateEvent index) ≤ (1 / 2 : ℝ) ^ 143 := by
  rcases index with ⟨⟨position, candidate⟩, side⟩
  fin_cases side
  · exact source_lower_candidate_tail_le_2pow_143
      position (sourceCandidateByte candidate)
  · exact source_upper_candidate_tail_le_2pow_143
      position (sourceCandidateByte candidate)


theorem source_bad_candidate_index_card :
    Fintype.card SourceBadCandidateIndex = 10240 := by
  simp [SourceBadCandidateIndex]


theorem source_any_bad_candidate_lt_2pow_129 :
    (uniformOn (Set.univ : Set SourceResidueTable)).real
      (⋃ index : SourceBadCandidateIndex,
        sourceBadCandidateEvent index) < (1 / 2 : ℝ) ^ 129 := by
  calc
    _ ≤ ∑ index : SourceBadCandidateIndex,
        (uniformOn (Set.univ : Set SourceResidueTable)).real
          (sourceBadCandidateEvent index) :=
      measureReal_iUnion_fintype_le sourceBadCandidateEvent
    _ ≤ ∑ _index : SourceBadCandidateIndex,
        (1 / 2 : ℝ) ^ 143 := by
      apply Finset.sum_le_sum
      intro index _
      exact source_bad_candidate_event_le_2pow_143 index
    _ = 10240 * (1 / 2 : ℝ) ^ 143 := by
      simp
    _ < (1 / 2 : ℝ) ^ 129 := by norm_num

end Cryptopals.NoisyTimingBudget
