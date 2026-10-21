import MD4NaitoTrialLatePath55

set_option autoImplicit false

namespace Cryptopals.MD4NaitoTrialFullPath55

abbrev Block := Vector (BitVec 32) 16

theorem indexed_trial_preserves_first_124_conditions
    (block : Block) (index : Nat)
    (shields : Cryptopals.MD4NaitoSourceShield55.freeShields block)
    (ready : (Cryptopals.MD4Path55.allConditions.take 124).all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.allConditions.take 124).all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4NaitoSearch55.trial block index)) = true := by
  rw [Cryptopals.MD4PathBridge55.first_124_path_decompose,
    List.all_append] at ready ⊢
  simp only [Bool.and_eq_true_eq_eq_true_and_eq_true] at ready ⊢
  have first : (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds block) = true :=
    ready.1
  have late : Cryptopals.MD4PathBridge55.lateConditionsFromA5ThroughC6.all
      (Cryptopals.MD4Path55.holds block) = true :=
    ready.2
  exact ⟨
    Cryptopals.MD4NaitoTrialPath55.indexed_trial_preserves_first_97_conditions
      block index shields first,
    Cryptopals.MD4NaitoTrialLatePath55.indexed_trial_preserves_late_27_conditions
      block index shields late⟩

/-- The source produces one prepared block whose every indexed free-bit
    trial satisfies all 124 path conditions before the third-round signs. -/
theorem source_all_trials_satisfy_first_124 (initial : Block) :
    ∃ prepared : Block, ∀ index : Nat,
      (Cryptopals.MD4Path55.allConditions.take 124).all
        (Cryptopals.MD4Path55.holds
          (Cryptopals.MD4NaitoSearch55.trial prepared index)) = true := by
  obtain ⟨prepared, ready, shields⟩ :=
    Cryptopals.MD4NaitoSourceShield55.source_prepared_has_path_and_free_shields
      initial
  exact ⟨prepared, fun index =>
    indexed_trial_preserves_first_124_conditions prepared index shields ready⟩

/-- For every indexed trial of the actual source, the complete path test
    reduces exactly to Naito's two b9/a10 sign checks. -/
theorem source_all_trials_full_path_iff_tail (initial : Block) :
    ∃ prepared : Block, ∀ index : Nat,
      (Cryptopals.MD4Path55.allConditions.all
        (Cryptopals.MD4Path55.holds
          (Cryptopals.MD4NaitoSearch55.trial prepared index)) = true ↔
        Cryptopals.MD4NaitoSearch55.tailAccepted
          (Cryptopals.MD4NaitoSearch55.trial prepared index) = true) := by
  obtain ⟨prepared, ready⟩ := source_all_trials_satisfy_first_124 initial
  refine ⟨prepared, fun index => ?_⟩
  rw [Cryptopals.MD4NaitoSearch55.full_path_iff_prefix_and_tail]
  simp only [ready index, true_and]

end Cryptopals.MD4NaitoTrialFullPath55
