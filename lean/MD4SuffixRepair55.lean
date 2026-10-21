import MD4ModificationCore

set_option autoImplicit false

namespace Cryptopals.MD4SuffixRepair55

open Cryptopals.MD4ModificationCore

abbrev Word := BitVec 32

def repairAfterFive (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (targets : Fin 16 → Word) :
    Nat → Vector Word 16
  | 0 => block
  | count + 1 =>
      if within : 6 + count < 16 then
        forceFirstRoundStep state (repairAfterFive state block targets count)
          ⟨6 + count, within⟩ (targets ⟨6 + count, within⟩)
      else repairAfterFive state block targets count

theorem repair_succ (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (targets : Fin 16 → Word)
    (count : Nat) (within : count < 10) :
    repairAfterFive state block targets (count + 1) =
      forceFirstRoundStep state (repairAfterFive state block targets count)
        ⟨6 + count, by omega⟩ (targets ⟨6 + count, by omega⟩) := by
  simp [repairAfterFive, show 6 + count < 16 by omega]

/-- Every suffix compensation leaves the first six round-one states alone. -/
theorem repair_preserves_prefix (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (targets : Fin 16 → Word)
    (count : Nat) (within : count ≤ 10)
    (prefixCount : Nat) (prefixBound : prefixCount ≤ 6) :
    firstRoundPrefix state (repairAfterFive state block targets count) prefixCount =
      firstRoundPrefix state block prefixCount := by
  induction count with
  | zero => rfl
  | succ count ih =>
      have stepWithin : count < 10 := by omega
      rw [repair_succ state block targets count stepWithin]
      rw [force_first_round_step_preserves_prefix state
        (repairAfterFive state block targets count)
        ⟨6 + count, by omega⟩ (targets ⟨6 + count, by omega⟩)
        prefixCount (by simpa using (show prefixCount ≤ 6 + count by omega))]
      exact ih (by omega)

/-- The requested output at every repaired step survives all later rewrites. -/
theorem repair_forces_targets (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (targets : Fin 16 → Word)
    (count : Nat) (within : count ≤ 10) (step : Fin 16)
    (afterFive : 6 ≤ step.val) (already : step.val < 6 + count) :
    (firstRoundPrefix state (repairAfterFive state block targets count)
      (step.val + 1))[1] = targets step := by
  induction count with
  | zero => omega
  | succ count ih =>
      have stepWithin : count < 10 := by omega
      rw [repair_succ state block targets count stepWithin]
      by_cases current : step.val = 6 + count
      · have same : step = ⟨6 + count, by omega⟩ := Fin.ext current
        rw [same]
        exact force_first_round_step_forces_output state
          (repairAfterFive state block targets count)
          ⟨6 + count, by omega⟩ (targets ⟨6 + count, by omega⟩)
      · have earlier : step.val < 6 + count := by omega
        rw [force_first_round_step_preserves_prefix state
          (repairAfterFive state block targets count)
          ⟨6 + count, by omega⟩ (targets ⟨6 + count, by omega⟩)
          (step.val + 1) (by simpa using
            (show step.val + 1 ≤ 6 + count by omega))]
        exact ih (by omega) earlier

/-- In particular, all ten later first-round outputs can be restored while
    keeping the modified state after word five. -/
theorem all_ten_suffix_outputs (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (targets : Fin 16 → Word)
    (step : Fin 16) (afterFive : 6 ≤ step.val) :
    (firstRoundPrefix state (repairAfterFive state block targets 10)
      (step.val + 1))[1] = targets step := by
  exact repair_forces_targets state block targets 10 (by decide)
    step afterFive (by omega)

/-- Change m5, then solve each following first-round word backward to
    restore its original output without disturbing earlier steps. -/
def repairModifiedM5 (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (newM5 : Word) : Vector Word 16 :=
  let changed := rewriteWord block ⟨0, by decide⟩ ⟨5, by decide⟩ newM5
  repairAfterFive state changed
    (fun step => (firstRoundPrefix state block (step.val + 1))[1]) 10

theorem repair_m5_keeps_earlier_steps (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (newM5 : Word) :
    firstRoundPrefix state (repairModifiedM5 state block newM5) 5 =
      firstRoundPrefix state block 5 := by
  rw [show repairModifiedM5 state block newM5 =
    repairAfterFive state
      (rewriteWord block ⟨0, by decide⟩ ⟨5, by decide⟩ newM5)
      (fun step => (firstRoundPrefix state block (step.val + 1))[1]) 10 from rfl]
  rw [repair_preserves_prefix state _ _ 10 (by decide) 5 (by decide)]
  exact prefix_rewrite_preserves_before state block ⟨5, by decide⟩ newM5 5 (by decide)

theorem repair_m5_restores_later_steps (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (newM5 : Word) (step : Fin 16)
    (later : 6 ≤ step.val) :
    (firstRoundPrefix state (repairModifiedM5 state block newM5)
      (step.val + 1))[1] =
      (firstRoundPrefix state block (step.val + 1))[1] := by
  exact all_ten_suffix_outputs state
    (rewriteWord block ⟨0, by decide⟩ ⟨5, by decide⟩ newM5)
    (fun step => (firstRoundPrefix state block (step.val + 1))[1]) step later

end Cryptopals.MD4SuffixRepair55
