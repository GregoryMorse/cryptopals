import MD4VerifierControlWork55
import MD4Path55

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 4096

namespace Cryptopals.MD4PathWork55

open MD4StepWork55
abbrev Block := Vector (BitVec 32) 16

def rounds (block : Block) (count : Nat) : Report MD4.State :=
  MD4StepLoops55.fold (fun state index =>
    ⟨MD4.roundStep state (index / 16) (index % 16) block, 1, 0⟩)
    MD4.initial (List.range count)

theorem rounds_result (block : Block) (count : Nat) :
    (rounds block count).value = (List.range count).foldl
      (fun state index => MD4.roundStep state (index / 16) (index % 16) block) MD4.initial :=
  MD4StepLoops55.fold_result _ _ (by intros; rfl) _ _

theorem rounds_forward (block : Block) (count : Nat) :
    (rounds block count).forward ≤ count := by
  have bound := MD4StepLoops55.fold_forward
    (fun state index => (⟨MD4.roundStep state (index / 16) (index % 16) block, 1, 0⟩ : Report MD4.State))
    (fun _ => 1) (by intros; exact Nat.le_refl _) MD4.initial (List.range count)
  simpa only [rounds, List.map_const', List.length_range, MD4VerifierControlWork55.sum_replicate, Nat.mul_one] using bound

theorem rounds_inverse (block : Block) (count : Nat) :
    (rounds block count).inverse ≤ 0 := by
  have bound := MD4StepLoops55.fold_inverse
    (fun state index => (⟨MD4.roundStep state (index / 16) (index % 16) block, 1, 0⟩ : Report MD4.State))
    (fun _ => 0) (by intros; exact Nat.le_refl _) MD4.initial (List.range count)
  simpa only [rounds, List.map_const', MD4VerifierControlWork55.sum_replicate, Nat.mul_zero] using bound

def wordPrice (index : Nat) : Nat := if index = 48 then 0 else index + 1

def word (block : Block) (index : Nat) : Report (BitVec 32) :=
  if index = 48 then pure MD4.initial[1]
  else let before := rounds block (index + 1)
       ⟨before.value[1], before.forward, before.inverse⟩

theorem word_result (block : Block) (index : Nat) :
    (word block index).value = MD4Path55.stepWord block index := by
  simp only [word, MD4Path55.stepWord, rounds_result]
  split <;> rfl

theorem word_forward (block : Block) (index : Nat) :
    (word block index).forward ≤ wordPrice index := by
  unfold word wordPrice
  split
  · exact Nat.le_refl _
  · exact rounds_forward _ _

theorem word_inverse (block : Block) (index : Nat) : (word block index).inverse ≤ 0 := by
  unfold word
  split
  · exact Nat.le_refl _
  · exact rounds_inverse _ _

def right (block : Block) (condition : MD4Path55.BitCondition) : Report Bool :=
  if condition.rhsStep = 49 then pure false
  else MD4BooleanWork55.test (word block condition.rhsStep)
    (fun value => value.getLsbD condition.rhsBit)

theorem right_result (block : Block) (condition : MD4Path55.BitCondition) :
    (right block condition).value = if condition.rhsStep = 49 then false
      else (MD4Path55.stepWord block condition.rhsStep).getLsbD condition.rhsBit := by
  unfold right
  split
  · rfl
  · exact congrArg (fun value => value.getLsbD condition.rhsBit) (word_result _ _)

def conditionPrice (condition : MD4Path55.BitCondition) : Nat :=
  wordPrice condition.lhsStep + if condition.rhsStep = 49 then 0 else wordPrice condition.rhsStep

def check (block : Block) (condition : MD4Path55.BitCondition) : Report Bool :=
  MD4BooleanWork55.pair
    (MD4BooleanWork55.test (word block condition.lhsStep) (fun value => value.getLsbD condition.lhsBit))
    (right block condition)
    (fun left other => if condition.equal then left == other else left != other)

theorem check_result (block : Block) (condition : MD4Path55.BitCondition) :
    (check block condition).value = MD4Path55.holds block condition := by
  simp only [check, MD4BooleanWork55.pair_result, MD4BooleanWork55.test_result,
    word_result, right_result, MD4Path55.holds]

theorem check_forward (block : Block) (condition : MD4Path55.BitCondition) :
    (check block condition).forward ≤ conditionPrice condition := by
  simp only [check, MD4BooleanWork55.pair_forward, MD4BooleanWork55.test_forward, conditionPrice]
  apply Nat.add_le_add (word_forward _ _)
  unfold right
  split
  · exact Nat.le_refl _
  · exact word_forward _ _

theorem check_inverse (block : Block) (condition : MD4Path55.BitCondition) :
    (check block condition).inverse ≤ 0 := by
  have left := word_inverse block condition.lhsStep
  have other : (right block condition).inverse ≤ 0 := by
    unfold right
    split
    · exact Nat.le_refl _
    · exact word_inverse _ _
  exact Nat.add_le_add left other

theorem actual_condition_price : (MD4Path55.allConditions.map conditionPrice).sum = 2005 := by
  decide +kernel

def run (block : Block) : Report Bool :=
  MD4VerifierControlWork55.scan (check block) MD4Path55.allConditions

theorem result (block : Block) :
    (run block).value = MD4Path55.allConditions.all (MD4Path55.holds block) :=
  MD4VerifierControlWork55.scan_result _ _ (check_result block) _

theorem forward (block : Block) : (run block).forward ≤ 2005 := by
  have bound := MD4VerifierControlWork55.scan_forward (check block) conditionPrice (check_forward block)
    MD4Path55.allConditions
  exact actual_condition_price ▸ bound

theorem inverse (block : Block) : (run block).inverse ≤ 0 := by
  have bound := MD4VerifierControlWork55.scan_inverse (check block) (fun _ => 0) (check_inverse block)
    MD4Path55.allConditions
  simpa only [run, List.map_const', MD4VerifierControlWork55.sum_replicate, Nat.mul_zero] using bound

end Cryptopals.MD4PathWork55
