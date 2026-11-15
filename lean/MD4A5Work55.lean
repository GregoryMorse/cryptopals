import MD4FirstRoundWork55
import MD4StepLoops55
import MD4A5FullLoop55

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 2500000

/-! Source-refined prices for every skipped/repaired A5 bit and its complete
seven-bit loop. This follows the uncached source helper calls, not an
assumed cached-state or three-hash implementation. -/
namespace Cryptopals.MD4A5Work55

open MD4ModificationCore
abbrev Word := BitVec 32
abbrev Block := Vector Word 16
abbrev Report := MD4StepWork55.Report Block

attribute [local irreducible] MD4FirstRoundWork55.firstRoundSource
  MD4FirstMiddleTail55.firstRoundSource MD4A5FullLoop55.correctA5IfNeeded

def c4 (block : Block) : MD4StepWork55.Report Word :=
  let before := MD4FirstRoundWork55.firstPrefix MD4.initial block 14
  ⟨forwardFirst before.value[0] before.value[1] before.value[2] before.value[3] block[14] 11,
    before.forward + 1, before.inverse⟩

theorem c4_result (block : Block) : (c4 block).value = MD4C5Bit32Correction55.c4Word block := by
  simp only [c4, MD4FirstRoundWork55.prefix_result, MD4C5Bit32Correction55.c4Word]

theorem c4_forward (block : Block) : (c4 block).forward = 15 := by
  simp only [c4, MD4FirstRoundWork55.prefix_forward]

theorem c4_inverse (block : Block) : (c4 block).inverse = 0 := by
  simp only [c4, MD4FirstRoundWork55.prefix_inverse]

def b4 (block : Block) : MD4StepWork55.Report Word :=
  let before := MD4FirstRoundWork55.firstPrefix MD4.initial block 14
  let third := c4 block
  ⟨forwardFirst before.value[3] third.value before.value[1] before.value[2] block[15] 19,
    before.forward + third.forward + 1, before.inverse + third.inverse⟩

theorem b4_result (block : Block) : (b4 block).value = MD4C5Bit32Correction55.b4Word block := by
  simp only [b4, MD4FirstRoundWork55.prefix_result, c4_result, MD4C5Bit32Correction55.b4Word]

theorem b4_forward (block : Block) : (b4 block).forward = 30 := by
  simp only [b4, MD4FirstRoundWork55.prefix_forward, c4_forward]

theorem b4_inverse (block : Block) : (b4 block).inverse = 0 := by
  simp only [b4, MD4FirstRoundWork55.prefix_inverse, c4_inverse, Nat.zero_add]

def a5 (block : Block) : MD4StepWork55.Report Word :=
  let before := MD4FirstRoundWork55.firstPrefix MD4.initial block 14
  let fourth := b4 block
  let third := c4 block
  ⟨forwardSecond before.value[2] fourth.value third.value before.value[1] block[0] 3,
    before.forward + fourth.forward + third.forward + 1,
    before.inverse + fourth.inverse + third.inverse⟩

theorem a5_result (block : Block) : (a5 block).value = MD4C5Bit32Correction55.a5Word block := by
  simp only [a5, MD4FirstRoundWork55.prefix_result, b4_result, c4_result,
    MD4C5Bit32Correction55.a5Word]

theorem a5_forward (block : Block) : (a5 block).forward = 60 := by
  simp only [a5, MD4FirstRoundWork55.prefix_forward, b4_forward, c4_forward]

theorem a5_inverse (block : Block) : (a5 block).inverse = 0 := by
  simp only [a5, MD4FirstRoundWork55.prefix_inverse, b4_inverse, c4_inverse, Nat.zero_add]

def targetBit (block : Block) (index : Nat) : MD4StepWork55.Report Bool :=
  if index = 18 then
    let state := MD4FirstRoundWork55.firstPrefix MD4.initial block 16
    ⟨state.value[2].getLsbD index, state.forward, state.inverse⟩
  else if index = 19 ∨ index = 21 then
    let state := MD4FirstRoundWork55.firstPrefix MD4.initial block 16
    ⟨state.value[1].getLsbD index, state.forward, state.inverse⟩
  else MD4StepWork55.pure (decide (index ≠ 26))

def referenceCost (index : Nat) : Nat :=
  if index = 18 then 16 else if index = 19 ∨ index = 21 then 16 else 0

theorem target_result (block : Block) (index : Nat) :
    (targetBit block index).value = MD4A5FullLoop55.a5TargetBit block index := by
  by_cases first : index = 18
  · simp [targetBit, first, MD4FirstRoundWork55.prefix_result, MD4A5FullLoop55.a5TargetBit]
  · by_cases next : index = 19 ∨ index = 21
    · simp [targetBit, first, next, MD4FirstRoundWork55.prefix_result, MD4A5FullLoop55.a5TargetBit]
    · simp [targetBit, first, next, MD4StepWork55.pure, MD4A5FullLoop55.a5TargetBit]

theorem target_forward (block : Block) (index : Nat) :
    (targetBit block index).forward = referenceCost index := by
  by_cases first : index = 18
  · simp [targetBit, referenceCost, first, MD4FirstRoundWork55.prefix_forward]
  · by_cases next : index = 19 ∨ index = 21
    · simp [targetBit, referenceCost, first, next, MD4FirstRoundWork55.prefix_forward]
    · simp [targetBit, referenceCost, first, next, MD4StepWork55.pure]

theorem target_inverse (block : Block) (index : Nat) : (targetBit block index).inverse = 0 := by
  by_cases first : index = 18
  · simp [targetBit, first, MD4FirstRoundWork55.prefix_inverse]
  · by_cases next : index = 19 ∨ index = 21
    · simp [targetBit, first, next, MD4FirstRoundWork55.prefix_inverse]
    · simp [targetBit, first, next, MD4StepWork55.pure]

def signedM0 (block : Block) (index : Nat) : MD4StepWork55.Report Word :=
  let first := MD4FirstRoundWork55.firstPrefix MD4.initial block 1
  let delta : Word := (1 : Word) <<< (index - 3)
  ⟨if first.value[1].getLsbD index then block[0] - delta else block[0] + delta,
    first.forward, first.inverse⟩

theorem signed_result (block : Block) (index : Nat) :
    (signedM0 block index).value = MD4A5Selector55.signedA5M0 block index := by
  simp only [signedM0, MD4FirstRoundWork55.prefix_result, MD4A5Selector55.signedA5M0]

theorem signed_forward (block : Block) (index : Nat) : (signedM0 block index).forward = 1 := by
  simp only [signedM0, MD4FirstRoundWork55.prefix_forward]

theorem signed_inverse (block : Block) (index : Nat) : (signedM0 block index).inverse = 0 := by
  simp only [signedM0, MD4FirstRoundWork55.prefix_inverse]

def restoreTarget (state : MD4.State) (original current : Block) (index : Fin 16) : Report :=
  let target := MD4FirstRoundWork55.firstPrefix state original (index.val + 1)
  let after := MD4FirstRoundWork55.force state current index target.value[1]
  ⟨after.value, target.forward + after.forward, target.inverse + after.inverse⟩

theorem restore_result (state : MD4.State) (original current : Block) (index : Fin 16) :
    (restoreTarget state original current index).value =
      forceFirstRoundStep state current index (firstRoundPrefix state original (index.val + 1))[1] := by
  simp only [restoreTarget, MD4FirstRoundWork55.force_result, MD4FirstRoundWork55.prefix_result]

theorem restore_forward (state : MD4.State) (original current : Block) (index : Fin 16) :
    (restoreTarget state original current index).forward = 2 * index.val + 1 := by
  simp only [restoreTarget, MD4FirstRoundWork55.force_forward, MD4FirstRoundWork55.prefix_forward]
  omega

theorem restore_inverse (state : MD4.State) (original current : Block) (index : Fin 16) :
    (restoreTarget state original current index).inverse = 1 := by
  simp only [restoreTarget, MD4FirstRoundWork55.force_inverse, MD4FirstRoundWork55.prefix_inverse,
    Nat.zero_add]

def repairIndices : List (Fin 16) := [⟨1, by decide⟩, ⟨2, by decide⟩, ⟨3, by decide⟩, ⟨4, by decide⟩]

def repairM0 (state : MD4.State) (block : Block) (word : Word) : Report :=
  MD4StepLoops55.fold (restoreTarget state block)
    (rewriteWord block ⟨0, by decide⟩ ⟨0, by decide⟩ word) repairIndices

theorem repair_result (state : MD4.State) (block : Block) (word : Word) :
    (repairM0 state block word).value = MD4PrefixRepair55.repairModifiedM0 state block word := by
  unfold repairM0
  rw [MD4StepLoops55.fold_result (restoreTarget state block)
    (fun current index => forceFirstRoundStep state current index
      (firstRoundPrefix state block (index.val + 1))[1]) (restore_result state block)]
  rfl

theorem repair_forward (state : MD4.State) (block : Block) (word : Word) :
    (repairM0 state block word).forward ≤ 24 := by
  exact MD4StepLoops55.fold_forward (restoreTarget state block) (fun index => 2 * index.val + 1)
    (fun current index => (restore_forward state block current index).le) _ repairIndices

theorem repair_inverse (state : MD4.State) (block : Block) (word : Word) :
    (repairM0 state block word).inverse ≤ 4 := by
  exact MD4StepLoops55.fold_inverse (restoreTarget state block) (fun _ => 1)
    (fun current index => (restore_inverse state block current index).le) _ repairIndices

def repairA5 (block : Block) (index : Nat) : Report :=
  MD4StepWork55.bind (signedM0 block index) (repairM0 MD4.initial block)

theorem repair_a5_result (block : Block) (index : Nat) :
    (repairA5 block index).value = MD4A5Selector55.repairA5Step block index := by
  simp only [repairA5, MD4StepWork55.bind_value, signed_result, repair_result,
    MD4A5Selector55.repairA5Step]

theorem repair_a5_forward (block : Block) (index : Nat) : (repairA5 block index).forward ≤ 25 := by
  have bound := repair_forward MD4.initial block (signedM0 block index).value
  simp only [repairA5, MD4StepWork55.bind_forward, signed_forward]
  omega

theorem repair_a5_inverse (block : Block) (index : Nat) : (repairA5 block index).inverse ≤ 4 := by
  simpa only [repairA5, MD4StepWork55.bind_inverse, signed_inverse, Nat.zero_add] using
    repair_inverse MD4.initial block (signedM0 block index).value

def correct (block : Block) (index : Nat) : Report :=
  let current := a5 block
  let target := targetBit block index
  if current.value.getLsbD index == target.value then
    ⟨block, current.forward + target.forward, current.inverse + target.inverse⟩
  else
    let after := repairA5 block index
    ⟨after.value, current.forward + target.forward + after.forward,
      current.inverse + target.inverse + after.inverse⟩

attribute [local irreducible] c4 b4 a5 targetBit signedM0 repairM0 repairA5 correct

theorem correct_result (block : Block) (index : Nat) :
    (correct block index).value = MD4A5FullLoop55.correctA5IfNeeded block index := by
  simp only [correct, a5_result, target_result, MD4A5FullLoop55.correctA5IfNeeded]
  split
  · rfl
  · exact repair_a5_result block index

theorem correct_forward (block : Block) (index : Nat) :
    (correct block index).forward ≤ 85 + referenceCost index := by
  have bound := repair_a5_forward block index
  by_cases tested : ((a5 block).value.getLsbD index == (targetBit block index).value) = true
  · simp only [correct, tested, ↓reduceIte, a5_forward, target_forward]; omega
  · simp only [correct, tested, Bool.false_eq_true, ↓reduceIte, a5_forward, target_forward]; omega

theorem correct_inverse (block : Block) (index : Nat) : (correct block index).inverse ≤ 4 := by
  have bound := repair_a5_inverse block index
  by_cases tested : ((a5 block).value.getLsbD index == (targetBit block index).value) = true
  · simp only [correct, tested, ↓reduceIte, a5_inverse, target_inverse, Nat.zero_add]; omega
  · simpa only [correct, tested, Bool.false_eq_true, ↓reduceIte, a5_inverse, target_inverse, Nat.zero_add] using bound


def runA5 (block : Block) : Report :=
  MD4StepLoops55.fold correct block [18, 19, 21, 25, 26, 28, 31]

attribute [local irreducible] runA5 MD4A5FullLoop55.runA5

theorem run_a5_result (block : Block) : (runA5 block).value = MD4A5FullLoop55.runA5 block := by
  unfold runA5 MD4A5FullLoop55.runA5
  exact MD4StepLoops55.fold_result correct MD4A5FullLoop55.correctA5IfNeeded correct_result block _


theorem run_a5_forward (block : Block) : (runA5 block).forward ≤ 643 := by
  unfold runA5
  exact MD4StepLoops55.fold_forward correct (fun index => 85 + referenceCost index)
    correct_forward block [18, 19, 21, 25, 26, 28, 31]

theorem run_a5_inverse (block : Block) : (runA5 block).inverse ≤ 28 := by
  unfold runA5
  exact MD4StepLoops55.fold_inverse correct (fun _ => 4) correct_inverse block _


def throughA5 (block : Block) : Report :=
  MD4StepWork55.bind (MD4FirstRoundWork55.firstRoundSource block) runA5

attribute [local irreducible] throughA5


theorem through_a5_result (block : Block) :
    (throughA5 block).value = MD4A5FullLoop55.runA5 (MD4FirstMiddleTail55.firstRoundSource block) := by
  unfold throughA5
  exact MD4StepLoops55.bind_result _ _ _ _
    (MD4FirstRoundWork55.first_round_result block) run_a5_result


theorem through_a5_forward (block : Block) : (throughA5 block).forward ≤ 1030 := by
  unfold throughA5
  exact MD4StepLoops55.bind_forward_bound _ _ 387 643
    (MD4FirstRoundWork55.first_round_forward block).le run_a5_forward

theorem through_a5_inverse (block : Block) : (throughA5 block).inverse ≤ 44 := by
  unfold throughA5
  exact MD4StepLoops55.bind_inverse_bound _ _ 16 28
    (MD4FirstRoundWork55.first_round_inverse block).le run_a5_inverse

theorem through_a5_unit_steps (block : Block) :
    (throughA5 block).forward + (throughA5 block).inverse ≤ 1074 := by
  have forwards := through_a5_forward block
  have inverses := through_a5_inverse block
  omega

end Cryptopals.MD4A5Work55
