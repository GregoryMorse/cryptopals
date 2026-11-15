import MD4A5Work55
import MD4D5Bit18Work55

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 2500000

namespace Cryptopals.MD4D5HighWork55

open MD4ModificationCore
abbrev Word := BitVec 32
abbrev Block := Vector Word 16
abbrev Report := MD4StepWork55.Report Block

def met (block : Block) (index : Nat) : MD4StepWork55.Report Bool :=
  MD4BooleanWork55.pair (MD4SecondPrefixWork55.run block 2) (MD4SecondPrefixWork55.run block 1)
    (fun left right => decide (left[1].getLsbD index = right[2].getLsbD index))

attribute [local irreducible] met

theorem met_spec (block : Block) (index : Nat) :
    (met block index).value = true ↔ MD4D5HighLoop55.highTargetMet block index := by
  unfold met MD4D5HighLoop55.highTargetMet
  exact MD4BooleanWork55.pair_spec _ _ _ _ _
    (MD4SecondPrefixWork55.result block 2) (MD4SecondPrefixWork55.result block 1)

theorem met_forward (block : Block) (index : Nat) : (met block index).forward = 35 := by
  simp only [met, MD4BooleanWork55.pair_forward, MD4SecondPrefixWork55.forward]

theorem met_inverse (block : Block) (index : Nat) : (met block index).inverse = 0 := by
  simp only [met, MD4BooleanWork55.pair_inverse, MD4SecondPrefixWork55.inverse, Nat.zero_add]

def signedM4 (block : Block) (index : Nat) : MD4StepWork55.Report Word :=
  let state := MD4FirstRoundWork55.firstPrefix MD4.initial block 5
  let delta : Word := (1 : Word) <<< (index - 5)
  ⟨if state.value[1].getLsbD (index - 2) then block[4] - delta else block[4] + delta,
    state.forward, state.inverse⟩

attribute [local irreducible] signedM4

theorem signed_result (block : Block) (index : Nat) :
    (signedM4 block index).value = MD4D5HighLoop55.signedM4 block index := by
  simp only [signedM4, MD4FirstRoundWork55.prefix_result, MD4D5HighLoop55.signedM4]

theorem signed_forward (block : Block) (index : Nat) : (signedM4 block index).forward = 5 := by
  simp only [signedM4, MD4FirstRoundWork55.prefix_forward]

theorem signed_inverse (block : Block) (index : Nat) : (signedM4 block index).inverse = 0 := by
  simp only [signedM4, MD4FirstRoundWork55.prefix_inverse]

def restoreIndices : List (Fin 16) := [⟨5, by decide⟩, ⟨6, by decide⟩, ⟨7, by decide⟩, ⟨8, by decide⟩]

def repairM4 (block : Block) (word : Word) : Report :=
  MD4StepLoops55.fold (MD4A5Work55.restoreTarget MD4.initial block)
    (rewriteWord block ⟨0, by decide⟩ ⟨4, by decide⟩ word) restoreIndices

attribute [local irreducible] repairM4 MD4A5Work55.restoreTarget

theorem repair_result (block : Block) (word : Word) :
    (repairM4 block word).value = MD4GeneralRepair55.modifyAndRepair MD4.initial block ⟨4, by decide⟩ word := by
  unfold repairM4
  rw [MD4StepLoops55.fold_result (MD4A5Work55.restoreTarget MD4.initial block)
    (fun current index => forceFirstRoundStep MD4.initial current index
      (firstRoundPrefix MD4.initial block (index.val + 1))[1]) (MD4A5Work55.restore_result MD4.initial block)]
  rfl

theorem repair_forward (block : Block) (word : Word) : (repairM4 block word).forward ≤ 56 := by
  unfold repairM4
  exact MD4StepLoops55.fold_forward (MD4A5Work55.restoreTarget MD4.initial block)
    (fun index => 2 * index.val + 1)
    (fun current index => (MD4A5Work55.restore_forward MD4.initial block current index).le) _ restoreIndices

theorem repair_inverse (block : Block) (word : Word) : (repairM4 block word).inverse ≤ 4 := by
  unfold repairM4
  exact MD4StepLoops55.fold_inverse (MD4A5Work55.restoreTarget MD4.initial block) (fun _ => 1)
    (fun current index => (MD4A5Work55.restore_inverse MD4.initial block current index).le) _ restoreIndices

def edit (block : Block) (index : Nat) : Report :=
  MD4StepWork55.bind (signedM4 block index) (repairM4 block)

attribute [local irreducible] edit

theorem edit_result (block : Block) (index : Nat) :
    (edit block index).value = MD4D5HighLoop55.repairHighStep block index := by
  unfold edit MD4D5HighLoop55.repairHighStep
  exact MD4StepLoops55.bind_result _ _ _ _ (signed_result block index) (repair_result block)

theorem edit_forward (block : Block) (index : Nat) : (edit block index).forward ≤ 61 := by
  unfold edit
  exact MD4StepLoops55.bind_forward_bound _ _ 5 56 (signed_forward block index).le (repair_forward block)

theorem edit_inverse (block : Block) (index : Nat) : (edit block index).inverse ≤ 4 := by
  unfold edit
  exact MD4StepLoops55.bind_inverse_bound _ _ 0 4 (signed_inverse block index).le (repair_inverse block)

def correct (block : Block) (index : Nat) : Report :=
  MD4BooleanWork55.choose (met block index) (fun _ => edit block index) block

attribute [local irreducible] correct MD4D5HighLoop55.highTargetMet MD4D5HighLoop55.repairHighIfNeeded

theorem correct_result (block : Block) (index : Nat) :
    (correct block index).value = MD4D5HighLoop55.repairHighIfNeeded block index := by
  unfold correct MD4D5HighLoop55.repairHighIfNeeded
  exact MD4BooleanWork55.choose_result _ _ _ _ _ (met_spec block index) (edit_result block index)

theorem correct_forward (block : Block) (index : Nat) : (correct block index).forward ≤ 96 := by
  unfold correct
  exact MD4BooleanWork55.choose_forward _ _ _ 35 61 (met_forward block index).le (edit_forward block index)

theorem correct_inverse (block : Block) (index : Nat) : (correct block index).inverse ≤ 4 := by
  unfold correct
  exact MD4BooleanWork55.choose_inverse _ _ _ 0 4 (met_inverse block index).le (edit_inverse block index)

def run (block : Block) : Report := MD4StepLoops55.fold correct block [25,26,28,31]

attribute [local irreducible] run MD4D5HighLoop55.runHighD5

theorem result (block : Block) : (run block).value = MD4D5HighLoop55.runHighD5 block := by
  unfold run MD4D5HighLoop55.runHighD5
  exact MD4StepLoops55.fold_result correct MD4D5HighLoop55.repairHighIfNeeded correct_result block _

theorem forward_bound (block : Block) : (run block).forward ≤ 384 := by
  unfold run
  exact MD4StepLoops55.fold_forward correct (fun _ => 96) correct_forward block _

theorem inverse_bound (block : Block) : (run block).inverse ≤ 16 := by
  unfold run
  exact MD4StepLoops55.fold_inverse correct (fun _ => 4) correct_inverse block _

end Cryptopals.MD4D5HighWork55
