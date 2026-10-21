import MD4ExecutableSource55
import MD4WangCollision55
import MD4NaitoTrialFullPath55

set_option autoImplicit false

namespace Cryptopals.MD4WangExecutableSuccess55

abbrev Block := Vector (BitVec 32) 16

/-- Any candidate selected from the executable corrected-source pipeline
    satisfies the entire path and yields a distinct MD4 collision. -/
theorem source_program_selected_is_collision
    (initial prepared : Block) (index : Nat) (candidate : Block)
    (run : Cryptopals.MD4ExecutableSource55.sourceProgram initial =
      some prepared)
    (selected : Cryptopals.MD4NaitoSearch55.selectCandidate prepared =
      some (index, candidate)) :
    Cryptopals.MD4NaitoSearch55.acceptedPair candidate := by
  obtain ⟨actual, actualRun, ready, shields⟩ :=
    Cryptopals.MD4ExecutableSource55.source_program_succeeds_with_path_and_shields
      initial
  have same : prepared = actual := Option.some.inj (run.symm.trans actualRun)
  subst actual
  obtain ⟨branch, tail⟩ :=
    Cryptopals.MD4NaitoSearch55.select_candidate_sound
      prepared index candidate selected
  have first124 : (Cryptopals.MD4Path55.allConditions.take 124).all
      (Cryptopals.MD4Path55.holds candidate) = true := by
    rcases branch with ⟨_, rfl⟩ | ⟨_, _, rfl⟩
    · exact ready
    · exact Cryptopals.MD4NaitoTrialFullPath55.indexed_trial_preserves_first_124_conditions
        prepared index shields ready
  have full := (Cryptopals.MD4NaitoSearch55.full_path_iff_prefix_and_tail
    candidate).2 ⟨first124, tail⟩
  exact ⟨full,
    Cryptopals.MD4WangCollision55.wang_messages_distinct candidate,
    Cryptopals.MD4WangCollision55.full_path_implies_digest_collision
      candidate full⟩

/-- The final verifier is redundant on every completed executable-source
    run; a failure means precisely that the bounded sign search exhausted. -/
theorem source_program_checked_eq_selected
    (initial prepared : Block)
    (run : Cryptopals.MD4ExecutableSource55.sourceProgram initial =
      some prepared) :
    Cryptopals.MD4NaitoSearch55.checkedSelection prepared =
      Cryptopals.MD4NaitoSearch55.selectCandidate prepared := by
  cases selected : Cryptopals.MD4NaitoSearch55.selectCandidate prepared with
  | none =>
      simp [Cryptopals.MD4NaitoSearch55.checked_selection_eq_filter, selected]
  | some result =>
      have valid := source_program_selected_is_collision initial prepared
        result.1 result.2 run selected
      rw [Cryptopals.MD4NaitoSearch55.checked_selection_eq_filter, selected]
      simpa [Cryptopals.MD4NaitoSearch55.verifiedPair] using valid

end Cryptopals.MD4WangExecutableSuccess55
