import MD4StateShift55

set_option autoImplicit false

namespace Cryptopals.MD4GeneralRepair55

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4StateShift55
abbrev Word := BitVec 32

/-- A changed round-one word can be followed by four backward-solved words.
    This is the reusable core of multi-step Wang/Naito compensation. -/
def repairFollowing (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (start : Fin 12)
    (targets : Fin 16 → Word) : Nat → Vector Word 16
  | 0 => block
  | count + 1 =>
      if within : start.val + 1 + count < 16 then
        forceFirstRoundStep state (repairFollowing state block start targets count)
          ⟨start.val + 1 + count, within⟩
          (targets ⟨start.val + 1 + count, within⟩)
      else repairFollowing state block start targets count

theorem repair_succ (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (start : Fin 12)
    (targets : Fin 16 → Word) (count : Nat) (within : count < 4) :
    repairFollowing state block start targets (count + 1) =
      forceFirstRoundStep state (repairFollowing state block start targets count)
        ⟨start.val + 1 + count, by omega⟩
        (targets ⟨start.val + 1 + count, by omega⟩) := by
  simp [repairFollowing, show start.val + 1 + count < 16 by omega]

theorem repair_preserves_changed_step (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (start : Fin 12)
    (targets : Fin 16 → Word) (count : Nat) (within : count ≤ 4) :
    firstRoundPrefix state (repairFollowing state block start targets count)
      (start.val + 1) = firstRoundPrefix state block (start.val + 1) := by
  induction count with
  | zero => rfl
  | succ count ih =>
      rw [repair_succ state block start targets count (by omega)]
      rw [force_first_round_step_preserves_prefix state
        (repairFollowing state block start targets count)
        ⟨start.val + 1 + count, by omega⟩
        (targets ⟨start.val + 1 + count, by omega⟩)
        (start.val + 1) (by simp)]
      exact ih (by omega)

theorem repair_forces_targets (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (start : Fin 12)
    (targets : Fin 16 → Word) (count : Nat) (within : count ≤ 4)
    (step : Fin 16) (afterStart : start.val + 1 ≤ step.val)
    (already : step.val < start.val + 1 + count) :
    (firstRoundPrefix state
      (repairFollowing state block start targets count)
      (step.val + 1))[1] = targets step := by
  induction count with
  | zero => omega
  | succ count ih =>
      rw [repair_succ state block start targets count (by omega)]
      by_cases current : step.val = start.val + 1 + count
      · have same : step = ⟨start.val + 1 + count, by omega⟩ := Fin.ext current
        rw [same]
        exact force_first_round_step_forces_output state
          (repairFollowing state block start targets count)
          ⟨start.val + 1 + count, by omega⟩
          (targets ⟨start.val + 1 + count, by omega⟩)
      · have earlier : step.val < start.val + 1 + count := by omega
        rw [force_first_round_step_preserves_prefix state
          (repairFollowing state block start targets count)
          ⟨start.val + 1 + count, by omega⟩
          (targets ⟨start.val + 1 + count, by omega⟩)
          (step.val + 1) (by simpa using
            (show step.val + 1 ≤ start.val + 1 + count by omega))]
        exact ih (by omega) earlier

theorem repair_keeps_later_words (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (start : Fin 12)
    (targets : Fin 16 → Word) (count : Nat) (within : count ≤ 4)
    (word : Fin 16) (later : start.val + 5 ≤ word.val) :
    (repairFollowing state block start targets count)[word.val] = block[word.val] := by
  induction count with
  | zero => rfl
  | succ count ih =>
      rw [repair_succ state block start targets count (by omega)]
      unfold forceFirstRoundStep
      have different : Cryptopals.MD4.wordIndex 0 (start.val + 1 + count) ≠
          word.val := by
        simp [Cryptopals.MD4.wordIndex]
        omega
      rw [rewrite_preserves_other_word _ ⟨0, by decide⟩
        ⟨start.val + 1 + count, by omega⟩ _ word different]
      exact ih (by omega)

theorem repair_keeps_prior_word (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (start : Fin 12)
    (targets : Fin 16 → Word) (count : Nat) (within : count ≤ 4)
    (word : Fin 16) (prior : word.val ≤ start.val) :
    (repairFollowing state block start targets count)[word.val] = block[word.val] := by
  induction count with
  | zero => rfl
  | succ count ih =>
      rw [repair_succ state block start targets count (by omega)]
      unfold forceFirstRoundStep
      have different : Cryptopals.MD4.wordIndex 0 (start.val + 1 + count) ≠
          word.val := by
        simp [Cryptopals.MD4.wordIndex]
        omega
      rw [rewrite_preserves_other_word _ ⟨0, by decide⟩
        ⟨start.val + 1 + count, by omega⟩ _ word different]
      exact ih (by omega)

/-- Replace m_start, then restore the next four first-round outputs. -/
def modifyAndRepair (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (start : Fin 12) (newWord : Word) : Vector Word 16 :=
  let changed := rewriteWord block ⟨0, by decide⟩
    ⟨start.val, by omega⟩ newWord
  repairFollowing state changed start
    (fun step => (firstRoundPrefix state block (step.val + 1))[1]) 4

theorem modify_and_repair_keeps_changed_word
    (state : Cryptopals.MD4.State) (block : Vector Word 16)
    (start : Fin 12) (newWord : Word) :
    (modifyAndRepair state block start newWord)[start.val] = newWord := by
  unfold modifyAndRepair
  rw [repair_keeps_prior_word state _ start _ 4 (by decide)
    ⟨start.val, by omega⟩ (by simp)]
  simp [Cryptopals.MD4.wordIndex, rewriteWord]

theorem modify_and_repair_keeps_earlier_word
    (state : Cryptopals.MD4.State) (block : Vector Word 16)
    (start : Fin 12) (newWord : Word) (word : Fin 16)
    (earlier : word.val < start.val) :
    (modifyAndRepair state block start newWord)[word.val] = block[word.val] := by
  unfold modifyAndRepair
  rw [repair_keeps_prior_word state _ start _ 4 (by decide)
    word (by omega)]
  exact rewrite_preserves_other_word block ⟨0, by decide⟩
    ⟨start.val, by omega⟩ newWord word
    (by simp [Cryptopals.MD4.wordIndex]; omega)

theorem modify_and_repair_restores_next_four (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (start : Fin 12) (newWord : Word)
    (step : Fin 16) (inRange : start.val + 1 ≤ step.val ∧
      step.val ≤ start.val + 4) :
    (firstRoundPrefix state (modifyAndRepair state block start newWord)
      (step.val + 1))[1] =
      (firstRoundPrefix state block (step.val + 1))[1] := by
  exact repair_forces_targets state _ start
    (fun step => (firstRoundPrefix state block (step.val + 1))[1])
    4 (by decide) step inRange.1 (by omega)

theorem modify_and_repair_rejoins (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (start : Fin 12) (newWord : Word) :
    firstRoundPrefix state (modifyAndRepair state block start newWord)
      (start.val + 5) = firstRoundPrefix state block (start.val + 5) := by
  apply first_four_rejoin state _ _ (start.val + 1)
  · simpa [Nat.add_assoc] using modify_and_repair_restores_next_four
      state block start newWord ⟨start.val + 1, by omega⟩
      (by simp)
  · simpa [Nat.add_assoc] using modify_and_repair_restores_next_four
      state block start newWord ⟨start.val + 2, by omega⟩
      (by simp)
  · simpa [Nat.add_assoc] using modify_and_repair_restores_next_four
      state block start newWord ⟨start.val + 3, by omega⟩
      (by simp)
  · simpa [Nat.add_assoc] using modify_and_repair_restores_next_four
      state block start newWord ⟨start.val + 4, by omega⟩
      (by simp)

theorem modify_and_repair_keeps_later_words (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (start : Fin 12) (newWord : Word)
    (word : Fin 16) (later : start.val + 5 ≤ word.val) :
    (modifyAndRepair state block start newWord)[word.val] = block[word.val] := by
  unfold modifyAndRepair
  rw [repair_keeps_later_words state _ start _ 4 (by decide) word later]
  exact rewrite_preserves_other_word block ⟨0, by decide⟩
    ⟨start.val, by omega⟩ newWord word
    (by simp [Cryptopals.MD4.wordIndex]; omega)

/-- All first-round states after the four-word compensation agree with the
    original block. This is valid for any modified m0 through m11. -/
theorem modify_and_repair_preserves_later_first_round
    (state : Cryptopals.MD4.State) (block : Vector Word 16)
    (start : Fin 12) (newWord : Word) (steps : Nat)
    (range : start.val + 5 ≤ steps ∧ steps ≤ 16) :
    firstRoundPrefix state (modifyAndRepair state block start newWord) steps =
      firstRoundPrefix state block steps := by
  have result := first_round_rejoin_continues_from state
    (modifyAndRepair state block start newWord) block
    (start.val + 5) (steps - (start.val + 5)) (by omega)
    (modify_and_repair_rejoins state block start newWord)
    (fun word later => modify_and_repair_keeps_later_words
      state block start newWord word later)
  simpa [Nat.add_sub_of_le range.1] using result

end Cryptopals.MD4GeneralRepair55
