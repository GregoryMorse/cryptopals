import MD4A6Correction55

set_option autoImplicit false

namespace Cryptopals.MD4SkippedRepair55

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4StateShift55
open Cryptopals.MD4SecondRound55
abbrev Word := BitVec 32

/-- The common Wang/Naito repair pattern behind a6, d6, and c6: change
    m_start, restore the next two outputs, leave m_(start+3) untouched, and
    restore the fourth output with m_(start+4). -/
def afterSecond (block : Vector Word 16) (start : Fin 12)
    (newWord : Word) : Vector Word 16 :=
  let changed := rewriteWord block ⟨0, by decide⟩
    ⟨start.val, by omega⟩ newWord
  let first := forceFirstRoundStep Cryptopals.MD4.initial changed
    ⟨start.val + 1, by omega⟩
    (firstRoundPrefix Cryptopals.MD4.initial block (start.val + 2))[1]
  forceFirstRoundStep Cryptopals.MD4.initial first
    ⟨start.val + 2, by omega⟩
    (firstRoundPrefix Cryptopals.MD4.initial block (start.val + 3))[1]

def repairSkipped (block : Vector Word 16) (start : Fin 12)
    (newWord : Word) : Vector Word 16 :=
  forceFirstRoundStep Cryptopals.MD4.initial
    (afterSecond block start newWord)
    ⟨start.val + 4, by omega⟩
    (firstRoundPrefix Cryptopals.MD4.initial block (start.val + 5))[1]

def skippedStable (block : Vector Word 16) (start : Fin 12)
    (newWord : Word) : Prop :=
  (firstRoundPrefix Cryptopals.MD4.initial
    (afterSecond block start newWord) (start.val + 4))[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block (start.val + 4))[1]

theorem restores_first (block : Vector Word 16) (start : Fin 12)
    (newWord : Word) :
    (firstRoundPrefix Cryptopals.MD4.initial
      (repairSkipped block start newWord) (start.val + 2))[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block (start.val + 2))[1] := by
  let changed := rewriteWord block ⟨0, by decide⟩
    ⟨start.val, by omega⟩ newWord
  let first := forceFirstRoundStep Cryptopals.MD4.initial changed
    ⟨start.val + 1, by omega⟩
    (firstRoundPrefix Cryptopals.MD4.initial block (start.val + 2))[1]
  let second := forceFirstRoundStep Cryptopals.MD4.initial first
    ⟨start.val + 2, by omega⟩
    (firstRoundPrefix Cryptopals.MD4.initial block (start.val + 3))[1]
  have h4 := congrArg (fun s : Cryptopals.MD4.State => s[1])
    (force_first_round_step_preserves_prefix Cryptopals.MD4.initial
      second ⟨start.val + 4, by omega⟩
      (firstRoundPrefix Cryptopals.MD4.initial block (start.val + 5))[1]
      (start.val + 2) (by simp))
  have h2 := congrArg (fun s : Cryptopals.MD4.State => s[1])
    (force_first_round_step_preserves_prefix Cryptopals.MD4.initial
      first ⟨start.val + 2, by omega⟩
      (firstRoundPrefix Cryptopals.MD4.initial block (start.val + 3))[1]
      (start.val + 2) (by simp))
  have h1 := force_first_round_step_forces_output Cryptopals.MD4.initial
    changed ⟨start.val + 1, by omega⟩
    (firstRoundPrefix Cryptopals.MD4.initial block (start.val + 2))[1]
  exact h4.trans (h2.trans h1)

theorem preserves_prior (block : Vector Word 16) (start : Fin 12)
    (newWord : Word) (count : Nat) (before : count ≤ start.val) :
    firstRoundPrefix Cryptopals.MD4.initial
      (repairSkipped block start newWord) count =
      firstRoundPrefix Cryptopals.MD4.initial block count := by
  let changed := rewriteWord block ⟨0, by decide⟩
    ⟨start.val, by omega⟩ newWord
  let first := forceFirstRoundStep Cryptopals.MD4.initial changed
    ⟨start.val + 1, by omega⟩
    (firstRoundPrefix Cryptopals.MD4.initial block (start.val + 2))[1]
  let second := forceFirstRoundStep Cryptopals.MD4.initial first
    ⟨start.val + 2, by omega⟩
    (firstRoundPrefix Cryptopals.MD4.initial block (start.val + 3))[1]
  calc
    firstRoundPrefix Cryptopals.MD4.initial
        (repairSkipped block start newWord) count =
        firstRoundPrefix Cryptopals.MD4.initial second count :=
      force_first_round_step_preserves_prefix _ _
        ⟨start.val + 4, by omega⟩ _ count (by simp; omega)
    _ = firstRoundPrefix Cryptopals.MD4.initial first count :=
      force_first_round_step_preserves_prefix _ _
        ⟨start.val + 2, by omega⟩ _ count (by simp; omega)
    _ = firstRoundPrefix Cryptopals.MD4.initial changed count :=
      force_first_round_step_preserves_prefix _ _
        ⟨start.val + 1, by omega⟩ _ count (by simp; omega)
    _ = firstRoundPrefix Cryptopals.MD4.initial block count :=
      prefix_rewrite_preserves_before _ _ ⟨start.val, by omega⟩ _
        count before

theorem restores_second (block : Vector Word 16) (start : Fin 12)
    (newWord : Word) :
    (firstRoundPrefix Cryptopals.MD4.initial
      (repairSkipped block start newWord) (start.val + 3))[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block (start.val + 3))[1] := by
  have h4 := congrArg (fun s : Cryptopals.MD4.State => s[1])
    (force_first_round_step_preserves_prefix Cryptopals.MD4.initial
      (afterSecond block start newWord) ⟨start.val + 4, by omega⟩
      (firstRoundPrefix Cryptopals.MD4.initial block (start.val + 5))[1]
      (start.val + 3) (by simp))
  have h2 : (firstRoundPrefix Cryptopals.MD4.initial
      (afterSecond block start newWord) (start.val + 3))[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block (start.val + 3))[1] :=
    force_first_round_step_forces_output _ _
      ⟨start.val + 2, by omega⟩ _
  exact h4.trans h2

theorem keeps_skipped_output (block : Vector Word 16) (start : Fin 12)
    (newWord : Word) (stable : skippedStable block start newWord) :
    (firstRoundPrefix Cryptopals.MD4.initial
      (repairSkipped block start newWord) (start.val + 4))[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block (start.val + 4))[1] := by
  have h4 := congrArg (fun s : Cryptopals.MD4.State => s[1])
    (force_first_round_step_preserves_prefix Cryptopals.MD4.initial
      (afterSecond block start newWord) ⟨start.val + 4, by omega⟩
      (firstRoundPrefix Cryptopals.MD4.initial block (start.val + 5))[1]
      (start.val + 4) (by simp))
  exact h4.trans stable

theorem restores_fourth (block : Vector Word 16) (start : Fin 12)
    (newWord : Word) :
    (firstRoundPrefix Cryptopals.MD4.initial
      (repairSkipped block start newWord) (start.val + 5))[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block (start.val + 5))[1] :=
  force_first_round_step_forces_output _ _ ⟨start.val + 4, by omega⟩ _

theorem rejoins (block : Vector Word 16) (start : Fin 12)
    (newWord : Word) (stable : skippedStable block start newWord) :
    firstRoundPrefix Cryptopals.MD4.initial
      (repairSkipped block start newWord) (start.val + 5) =
      firstRoundPrefix Cryptopals.MD4.initial block (start.val + 5) := by
  exact first_four_rejoin _ _ _ (start.val + 1)
    (restores_first block start newWord)
    (restores_second block start newWord)
    (keeps_skipped_output block start newWord stable)
    (restores_fourth block start newWord)

private theorem force_keeps_other (block : Vector Word 16)
    (step other : Fin 16) (target : Word) (different : step.val ≠ other.val) :
    (forceFirstRoundStep Cryptopals.MD4.initial block step target)[other.val] =
      block[other.val] := by
  unfold forceFirstRoundStep
  exact rewrite_preserves_other_word block ⟨0, by decide⟩ step _ other
    (by simpa [Cryptopals.MD4.wordIndex] using different)

theorem keeps_other_word (block : Vector Word 16) (start : Fin 12)
    (newWord : Word) (other : Fin 16)
    (different : other.val ≠ start.val ∧
      other.val ≠ start.val + 1 ∧
      other.val ≠ start.val + 2 ∧
      other.val ≠ start.val + 4) :
    (repairSkipped block start newWord)[other.val] = block[other.val] := by
  let changed := rewriteWord block ⟨0, by decide⟩
    ⟨start.val, by omega⟩ newWord
  let first := forceFirstRoundStep Cryptopals.MD4.initial changed
    ⟨start.val + 1, by omega⟩
    (firstRoundPrefix Cryptopals.MD4.initial block (start.val + 2))[1]
  let second := forceFirstRoundStep Cryptopals.MD4.initial first
    ⟨start.val + 2, by omega⟩
    (firstRoundPrefix Cryptopals.MD4.initial block (start.val + 3))[1]
  calc
    (repairSkipped block start newWord)[other.val] = second[other.val] :=
      force_keeps_other _ ⟨start.val + 4, by omega⟩ other _
        (by simpa using different.2.2.2.symm)
    _ = first[other.val] :=
      force_keeps_other _ ⟨start.val + 2, by omega⟩ other _
        (by simpa using different.2.2.1.symm)
    _ = changed[other.val] :=
      force_keeps_other _ ⟨start.val + 1, by omega⟩ other _
        (by simpa using different.2.1.symm)
    _ = block[other.val] :=
      rewrite_preserves_other_word block ⟨0, by decide⟩
        ⟨start.val, by omega⟩ newWord other
        (by simpa [Cryptopals.MD4.wordIndex] using different.1.symm)

theorem preserves_first_round (block : Vector Word 16) (start : Fin 12)
    (newWord : Word) (stable : skippedStable block start newWord) :
    firstRoundPrefix Cryptopals.MD4.initial
      (repairSkipped block start newWord) 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16 := by
  have laterWords : ∀ step : Fin 16, start.val + 5 ≤ step.val →
      (repairSkipped block start newWord)[step.val] = block[step.val] := by
    intro step after
    exact keeps_other_word block start newWord step (by omega)
  have count : start.val + 5 + (11 - start.val) = 16 := by omega
  rw [← count]
  exact first_round_rejoin_continues_from
    Cryptopals.MD4.initial (repairSkipped block start newWord) block
    (start.val + 5) (11 - start.val) (by omega)
    (rejoins block start newWord stable) laterWords

theorem uses_changed_word (block : Vector Word 16) (start : Fin 12)
    (newWord : Word) :
    (repairSkipped block start newWord)[start.val] = newWord := by
  let changed := rewriteWord block ⟨0, by decide⟩
    ⟨start.val, by omega⟩ newWord
  let first := forceFirstRoundStep Cryptopals.MD4.initial changed
    ⟨start.val + 1, by omega⟩
    (firstRoundPrefix Cryptopals.MD4.initial block (start.val + 2))[1]
  let second := forceFirstRoundStep Cryptopals.MD4.initial first
    ⟨start.val + 2, by omega⟩
    (firstRoundPrefix Cryptopals.MD4.initial block (start.val + 3))[1]
  calc
    (repairSkipped block start newWord)[start.val] = second[start.val] :=
      force_keeps_other _ ⟨start.val + 4, by omega⟩
        ⟨start.val, by omega⟩ _ (by simp)
    _ = first[start.val] :=
      force_keeps_other _ ⟨start.val + 2, by omega⟩
        ⟨start.val, by omega⟩ _ (by simp)
    _ = changed[start.val] :=
      force_keeps_other _ ⟨start.val + 1, by omega⟩
        ⟨start.val, by omega⟩ _ (by simp)
    _ = newWord := by
      simp [changed, rewriteWord, Cryptopals.MD4.wordIndex]

end Cryptopals.MD4SkippedRepair55
