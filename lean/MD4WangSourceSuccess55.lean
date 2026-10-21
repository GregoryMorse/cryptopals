import MD4WangCollision55
import MD4NaitoSourceSelectionPath55

set_option autoImplicit false

namespace Cryptopals.MD4WangSourceSuccess55

abbrev Block := Vector (BitVec 32) 16

/-- Every sign-passing candidate selected from the actual corrected
    source is a distinct MD4 collision. The selector may still exhaust. -/
theorem source_selected_candidate_is_collision (initial : Block) :
    ∃ prepared : Block, ∀ index : Nat, ∀ candidate : Block,
      Cryptopals.MD4NaitoSearch55.selectCandidate prepared =
        some (index, candidate) →
      Cryptopals.MD4NaitoSearch55.acceptedPair candidate := by
  obtain ⟨prepared, path⟩ :=
    Cryptopals.MD4NaitoSourceSelectionPath55.source_selected_candidate_has_full_path
      initial
  refine ⟨prepared, fun index candidate selected => ?_⟩
  have full := path index candidate selected
  exact ⟨full,
    Cryptopals.MD4WangCollision55.wang_messages_distinct candidate,
    Cryptopals.MD4WangCollision55.full_path_implies_digest_collision
      candidate full⟩

/-- On the proved source chain the final digest/path verifier cannot
    reject a selected candidate; failure is exactly selector exhaustion. -/
theorem source_checked_selection_eq_selector (initial : Block) :
    ∃ prepared : Block,
      Cryptopals.MD4NaitoSearch55.checkedSelection prepared =
        Cryptopals.MD4NaitoSearch55.selectCandidate prepared := by
  obtain ⟨prepared, accepted⟩ := source_selected_candidate_is_collision initial
  refine ⟨prepared, ?_⟩
  cases selected : Cryptopals.MD4NaitoSearch55.selectCandidate prepared with
  | none =>
      simp [Cryptopals.MD4NaitoSearch55.checked_selection_eq_filter, selected]
  | some result =>
      have valid := accepted result.1 result.2 selected
      rw [Cryptopals.MD4NaitoSearch55.checked_selection_eq_filter, selected]
      simpa [Cryptopals.MD4NaitoSearch55.verifiedPair] using valid

end Cryptopals.MD4WangSourceSuccess55
