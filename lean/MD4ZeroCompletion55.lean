import MD4WangExecutableSuccess55

set_option autoImplicit false

namespace Cryptopals.MD4ZeroCompletion55

abbrev Block := Vector (BitVec 32) 16

def zeroInitial : Block :=
  ⟨#[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], by decide⟩

def prepared : Block :=
  ⟨#[0xfffa7ff8, 0x0fe40040, 0x8ffffffc, 0xff883fc0,
     0x001bfc10, 0xffffa9b8, 0xbf7ff506, 0xbb7fffff,
     0x00518400, 0x3ffbe760, 0x48abcf8c, 0xf3fff03b,
     0x0b5f9c7b, 0x5c84c43b, 0xfffb8880, 0xffffee3c], by decide⟩

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem zero_source_prepared :
    Cryptopals.MD4ExecutableSource55.sourceProgram zeroInitial =
      some prepared := by
  decide +kernel

def candidate : Block :=
  ⟨#[0xfffa7ff8, 0x0fe40040, 0x8ffffffc, 0xff883fc0,
     0x001bfc10, 0xffffa9b8, 0xbf7ff506, 0xbb7fffff,
     0x00518400, 0x3ffbe760, 0x48abcf8c, 0xf3fff02b,
     0x0b5f9c7b, 0x5c84c43b, 0xfffb8880, 0x007fee3c], by decide⟩

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem first_trial_is_candidate :
    Cryptopals.MD4NaitoSearch55.trial prepared 1 = candidate := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prepared_fails_early_tail :
    Cryptopals.MD4NaitoSearch55.tailAccepted prepared = false := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem candidate_passes_tail :
    Cryptopals.MD4NaitoSearch55.tailAccepted candidate = true := by
  decide +kernel

theorem first_index_passes :
    Cryptopals.MD4NaitoSearch55.firstPassing prepared [1] = some 1 := by
  simp [Cryptopals.MD4NaitoSearch55.firstPassing,
    first_trial_is_candidate, candidate_passes_tail]

theorem search_selects_first :
    Cryptopals.MD4NaitoSearch55.search prepared =
      some (1, candidate) := by
  have selected : Cryptopals.MD4NaitoSearch55.firstPassing prepared
      Cryptopals.MD4NaitoSearch55.searchIndices = some 1 := by
    rw [← List.take_append_drop 1 Cryptopals.MD4NaitoSearch55.searchIndices]
    have first : Cryptopals.MD4NaitoSearch55.searchIndices.take 1 = [1] := by
      simp only [Cryptopals.MD4NaitoSearch55.searchIndices,
        ← List.map_take, List.take_range]
      decide
    rw [first]
    exact Cryptopals.MD4NaitoSearch55.first_passing_append_of_some
      prepared [1] (Cryptopals.MD4NaitoSearch55.searchIndices.drop 1)
      1 first_index_passes
  simp [Cryptopals.MD4NaitoSearch55.search, selected,
    first_trial_is_candidate]

theorem zero_source_selects_collision :
    Cryptopals.MD4NaitoSearch55.selectCandidate prepared =
      some (1, candidate) ∧
    Cryptopals.MD4NaitoSearch55.acceptedPair candidate := by
  have selected : Cryptopals.MD4NaitoSearch55.selectCandidate prepared =
      some (1, candidate) := by
    simp [Cryptopals.MD4NaitoSearch55.selectCandidate,
      prepared_fails_early_tail, search_selects_first]
  exact ⟨selected,
    Cryptopals.MD4WangExecutableSuccess55.source_program_selected_is_collision
      zeroInitial prepared 1 candidate zero_source_prepared selected⟩

/-- A fixed all-zero input runs the same corrected algorithm and succeeds
    after one free-bit trial. This supplies a finite deterministic fallback
    without embedding a collision pair in the executable host algorithm. -/
theorem zero_source_checked_collision :
    Cryptopals.MD4NaitoSearch55.checkedSelection prepared =
      some (1, candidate) ∧
    Cryptopals.MD4NaitoSearch55.acceptedPair candidate := by
  obtain ⟨selected, valid⟩ := zero_source_selects_collision
  have same := Cryptopals.MD4WangExecutableSuccess55.source_program_checked_eq_selected
    zeroInitial prepared zero_source_prepared
  exact ⟨same.trans selected, valid⟩

end Cryptopals.MD4ZeroCompletion55
