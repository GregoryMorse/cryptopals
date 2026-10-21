import MD4NaitoTrialFullPath55

set_option autoImplicit false

namespace Cryptopals.MD4NaitoSourceSelectionPath55

abbrev Block := Vector (BitVec 32) 16

/-- The selector may fail to find a sign-passing trial, but every result it
    does return from the actual source satisfies the complete path. -/
theorem source_selected_candidate_has_full_path (initial : Block) :
    ∃ prepared : Block, ∀ index : Nat, ∀ candidate : Block,
      Cryptopals.MD4NaitoSearch55.selectCandidate prepared =
        some (index, candidate) →
      Cryptopals.MD4Path55.allConditions.all
        (Cryptopals.MD4Path55.holds candidate) = true := by
  obtain ⟨prepared, ready, shields⟩ :=
    Cryptopals.MD4NaitoSourceShield55.source_prepared_has_path_and_free_shields
      initial
  refine ⟨prepared, fun index candidate selected => ?_⟩
  obtain ⟨branch, tail⟩ :=
    Cryptopals.MD4NaitoSearch55.select_candidate_sound
      prepared index candidate selected
  have pathPrefix : (Cryptopals.MD4Path55.allConditions.take 124).all
      (Cryptopals.MD4Path55.holds candidate) = true := by
    rcases branch with ⟨_, rfl⟩ | ⟨_, _, rfl⟩
    · exact ready
    · exact Cryptopals.MD4NaitoTrialFullPath55.indexed_trial_preserves_first_124_conditions
        prepared index shields ready
  exact (Cryptopals.MD4NaitoSearch55.full_path_iff_prefix_and_tail
    candidate).2 ⟨pathPrefix, tail⟩

/-- On the source-produced block, path checking in the final verifier is
    discharged by selection; distinctness and MD4 digest equality remain
    the two substantive verifier conditions. -/
theorem source_checked_selection_iff_digest_check (initial : Block) :
    ∃ prepared : Block, ∀ index : Nat, ∀ candidate : Block,
      Cryptopals.MD4NaitoSearch55.checkedSelection prepared =
          some (index, candidate) ↔
        Cryptopals.MD4NaitoSearch55.selectCandidate prepared =
          some (index, candidate) ∧
        (let left := Cryptopals.MD4Collision.message candidate.toList
         let right := Cryptopals.MD4Collision.message
           (Cryptopals.MD4Collision.applyWangDifferential candidate.toList)
         left ≠ right ∧
           Cryptopals.MD4.digest left = Cryptopals.MD4.digest right) := by
  obtain ⟨prepared, fullPath⟩ :=
    source_selected_candidate_has_full_path initial
  refine ⟨prepared, fun index candidate => ?_⟩
  rw [Cryptopals.MD4NaitoSearch55.checked_selection_iff_selected_and_verified]
  constructor
  · rintro ⟨selected, accepted⟩
    exact ⟨selected, accepted.2⟩
  · rintro ⟨selected, distinct, digest⟩
    exact ⟨selected, fullPath index candidate selected, distinct, digest⟩

end Cryptopals.MD4NaitoSourceSelectionPath55
