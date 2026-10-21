import MD4StateShift55

set_option autoImplicit false

namespace Cryptopals.MD4PrefixRepair55

open Cryptopals.MD4ModificationCore
abbrev Word := BitVec 32

/-- After modifying m0 to adjust a5, solve m1 through m4 backward to
    restore d1, c1, b1, and a2 in this order. -/
def repairAfterZero (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (targets : Fin 16 → Word) : Nat → Vector Word 16
  | 0 => block
  | count + 1 =>
      if within : 1 + count < 16 then
        forceFirstRoundStep state (repairAfterZero state block targets count)
          ⟨1 + count, within⟩ (targets ⟨1 + count, within⟩)
      else repairAfterZero state block targets count

theorem repair_succ (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (targets : Fin 16 → Word)
    (count : Nat) (within : count < 4) :
    repairAfterZero state block targets (count + 1) =
      forceFirstRoundStep state (repairAfterZero state block targets count)
        ⟨1 + count, by omega⟩ (targets ⟨1 + count, by omega⟩) := by
  simp [repairAfterZero, show 1 + count < 16 by omega]

theorem repair_preserves_first_step (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (targets : Fin 16 → Word)
    (count : Nat) (within : count ≤ 4) :
    firstRoundPrefix state (repairAfterZero state block targets count) 1 =
      firstRoundPrefix state block 1 := by
  induction count with
  | zero => rfl
  | succ count ih =>
      rw [repair_succ state block targets count (by omega)]
      rw [force_first_round_step_preserves_prefix state
        (repairAfterZero state block targets count)
        ⟨1 + count, by omega⟩ (targets ⟨1 + count, by omega⟩)
        1 (by simp)]
      exact ih (by omega)

theorem repair_forces_targets (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (targets : Fin 16 → Word)
    (count : Nat) (within : count ≤ 4) (step : Fin 16)
    (afterZero : 1 ≤ step.val) (already : step.val < 1 + count) :
    (firstRoundPrefix state (repairAfterZero state block targets count)
      (step.val + 1))[1] = targets step := by
  induction count with
  | zero => omega
  | succ count ih =>
      rw [repair_succ state block targets count (by omega)]
      by_cases current : step.val = 1 + count
      · have same : step = ⟨1 + count, by omega⟩ := Fin.ext current
        rw [same]
        exact force_first_round_step_forces_output state
          (repairAfterZero state block targets count)
          ⟨1 + count, by omega⟩ (targets ⟨1 + count, by omega⟩)
      · have earlier : step.val < 1 + count := by omega
        rw [force_first_round_step_preserves_prefix state
          (repairAfterZero state block targets count)
          ⟨1 + count, by omega⟩ (targets ⟨1 + count, by omega⟩)
          (step.val + 1) (by simpa using
            (show step.val + 1 ≤ 1 + count by omega))]
        exact ih (by omega) earlier

theorem repair_keeps_later_words (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (targets : Fin 16 → Word)
    (count : Nat) (within : count ≤ 4) (word : Fin 16)
    (later : 5 ≤ word.val) :
    (repairAfterZero state block targets count)[word.val] = block[word.val] := by
  induction count with
  | zero => rfl
  | succ count ih =>
      rw [repair_succ state block targets count (by omega)]
      unfold forceFirstRoundStep
      have different : Cryptopals.MD4.wordIndex 0 (1 + count) ≠ word.val := by
        simp [Cryptopals.MD4.wordIndex]
        omega
      rw [rewrite_preserves_other_word _ ⟨0, by decide⟩
        ⟨1 + count, by omega⟩ _ word different]
      exact ih (by omega)

def repairModifiedM0 (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (newM0 : Word) : Vector Word 16 :=
  let changed := rewriteWord block ⟨0, by decide⟩ ⟨0, by decide⟩ newM0
  repairAfterZero state changed
    (fun step => (firstRoundPrefix state block (step.val + 1))[1]) 4

theorem repair_m0_retains_new_first_step (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (newM0 : Word) :
    firstRoundPrefix state (repairModifiedM0 state block newM0) 1 =
      firstRoundPrefix state
        (rewriteWord block ⟨0, by decide⟩ ⟨0, by decide⟩ newM0) 1 := by
  exact repair_preserves_first_step state _ _ 4 (by decide)

theorem repair_m0_restores_next_four_outputs (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (newM0 : Word) (step : Fin 16)
    (inRange : 1 ≤ step.val ∧ step.val ≤ 4) :
    (firstRoundPrefix state (repairModifiedM0 state block newM0)
      (step.val + 1))[1] = (firstRoundPrefix state block (step.val + 1))[1] := by
  exact repair_forces_targets state _
    (fun step => (firstRoundPrefix state block (step.val + 1))[1])
    4 (by decide) step inRange.1 (by omega)

/-- The four backward repairs restore the complete register state after m4,
    despite the intentionally changed a1 output from m0. -/
theorem repair_m0_rejoins_after_m4 (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (newM0 : Word) :
    firstRoundPrefix state (repairModifiedM0 state block newM0) 5 =
      firstRoundPrefix state block 5 := by
  apply Cryptopals.MD4StateShift55.first_five_rejoin
  · exact repair_m0_restores_next_four_outputs state block newM0
      ⟨1, by decide⟩ (by decide)
  · exact repair_m0_restores_next_four_outputs state block newM0
      ⟨2, by decide⟩ (by decide)
  · exact repair_m0_restores_next_four_outputs state block newM0
      ⟨3, by decide⟩ (by decide)
  · exact repair_m0_restores_next_four_outputs state block newM0
      ⟨4, by decide⟩ (by decide)

theorem repair_m0_keeps_later_words (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (newM0 : Word)
    (word : Fin 16) (later : 5 ≤ word.val) :
    (repairModifiedM0 state block newM0)[word.val] = block[word.val] := by
  unfold repairModifiedM0
  rw [repair_keeps_later_words state _ _ 4 (by decide) word later]
  exact rewrite_preserves_other_word block ⟨0, by decide⟩
    ⟨0, by decide⟩ newM0 word (by simp [Cryptopals.MD4.wordIndex]; omega)

/-- The complete first-round state from step five onward is unchanged:
    after the four repairs, all subsequent words are identical. -/
theorem repair_m0_preserves_rest_of_first_round
    (state : Cryptopals.MD4.State) (block : Vector Word 16)
    (newM0 : Word) (steps : Nat) (range : 5 ≤ steps ∧ steps ≤ 16) :
    firstRoundPrefix state (repairModifiedM0 state block newM0) steps =
      firstRoundPrefix state block steps := by
  have result := Cryptopals.MD4StateShift55.first_round_rejoin_continues
    state (repairModifiedM0 state block newM0) block
    (repair_m0_rejoins_after_m4 state block newM0)
    (fun word later => repair_m0_keeps_later_words state block newM0 word later)
    (steps - 5) (by omega)
  simpa [Nat.add_sub_of_le range.1] using result

end Cryptopals.MD4PrefixRepair55
