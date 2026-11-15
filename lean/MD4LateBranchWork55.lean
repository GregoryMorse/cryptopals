import MD4SignedRepairWork55
import MD4D5Bit18Work55
import MD4A6Ordered55
import MD4D6Ordered55
import MD4C6OrderedCompletion55
import MD4C6HighOrdered55

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 2500000

/-! Price the actual guard-free late host branches, including every skip test. -/
namespace Cryptopals.MD4LateBranchWork55

open MD4D5Bit18Work55
abbrev Word := BitVec 32
abbrev Block := Vector Word 16
abbrev Check := MD4StepWork55.Report Bool
abbrev Report := MD4StepWork55.Report Block

attribute [local irreducible] MD4ModificationCore.firstRoundPrefix MD4SecondRound55.secondPrefix
  MD4SignedRepairWork55.edit

def a6Met (block : Block) (bit : BitVec 5) (wanted : Bool) : Check :=
  MD4BooleanWork55.test (secondWord block 5) (fun word => decide (word.getLsbD (bit.toNat + 3) = wanted))

def d6Met (block : Block) : Check :=
  MD4BooleanWork55.pair (secondWord block 6) (secondWord block 4)
    (fun left right => decide (left.getLsbD 28 = right.getLsbD 28))

def c6Met (block : Block) (bit : BitVec 5) (equal : Bool) : Check :=
  MD4BooleanWork55.pair (secondWord block 7) (secondWord block 6)
    (fun left right => decide (if equal then left.getLsbD bit.toNat = right.getLsbD bit.toNat
      else left.getLsbD bit.toNat ≠ right.getLsbD bit.toNat))

attribute [local irreducible] a6Met d6Met c6Met

theorem a6_met_result (block : Block) (bit : BitVec 5) (wanted : Bool) :
    (a6Met block bit wanted).value = decide (MD4A6Ordered55.a6BitMet block bit wanted) := by
  simp only [a6Met, MD4BooleanWork55.test_result, second_result, MD4A6Ordered55.a6BitMet]

theorem a6_met_forward (block : Block) (bit : BitVec 5) (wanted : Bool) : (a6Met block bit wanted).forward = 21 := by
  simp only [a6Met, MD4BooleanWork55.test_forward, second_forward]

theorem a6_met_inverse (block : Block) (bit : BitVec 5) (wanted : Bool) : (a6Met block bit wanted).inverse = 0 := by
  simp only [a6Met, MD4BooleanWork55.test_inverse, second_inverse]

theorem d6_met_result (block : Block) : (d6Met block).value = decide (MD4D6Ordered55.d6Bit28Met block) := by
  simp only [d6Met, MD4BooleanWork55.pair_result, second_result, MD4D6Ordered55.d6Bit28Met]

theorem d6_met_forward (block : Block) : (d6Met block).forward = 42 := by
  simp only [d6Met, MD4BooleanWork55.pair_forward, second_forward]

theorem d6_met_inverse (block : Block) : (d6Met block).inverse = 0 := by
  simp only [d6Met, MD4BooleanWork55.pair_inverse, second_inverse, Nat.zero_add]

theorem c6_met_result (block : Block) (bit : BitVec 5) (equal : Bool) :
    (c6Met block bit equal).value = decide (MD4C6Ordered55.c6BitMet block bit equal) := by
  simp only [c6Met, MD4BooleanWork55.pair_result, second_result, MD4C6Ordered55.c6BitMet]

theorem c6_met_forward (block : Block) (bit : BitVec 5) (equal : Bool) : (c6Met block bit equal).forward = 45 := by
  simp only [c6Met, MD4BooleanWork55.pair_forward, second_forward]

theorem c6_met_inverse (block : Block) (bit : BitVec 5) (equal : Bool) : (c6Met block bit equal).inverse = 0 := by
  simp only [c6Met, MD4BooleanWork55.pair_inverse, second_inverse, Nat.zero_add]

def a6Step (block : Block) (bit : BitVec 5) (wanted : Bool) : Report :=
  MD4BooleanWork55.choose (a6Met block bit wanted)
    (fun _ => MD4SignedRepairWork55.edit block ⟨1, by decide⟩ bit) block

def d6Step (block : Block) : Report :=
  MD4BooleanWork55.choose (d6Met block)
    (fun _ => MD4SignedRepairWork55.edit block ⟨5, by decide⟩ 23) block

def c6Step (block : Block) (bit : BitVec 5) (equal : Bool) : Report :=
  MD4BooleanWork55.choose (c6Met block bit equal)
    (fun _ => MD4SignedRepairWork55.edit block ⟨9, by decide⟩ (bit - 9)) block

def highStep (block : Block) : Report :=
  MD4BooleanWork55.choose (c6Met block 31 false)
    (fun _ => MD4StepWork55.pure (MD4C6Bit32Correction55.specialCorrection block)) block

attribute [local irreducible] a6Step d6Step c6Step highStep
  MD4A6Ordered55.hostA6Step MD4D6Ordered55.hostD6Step
  MD4C6Ordered55.hostC6LowStep MD4C6HighOrdered55.hostC6HighStep

theorem a6_result (block : Block) (bit : BitVec 5) (wanted : Bool) :
    (a6Step block bit wanted).value = MD4A6Ordered55.hostA6Step block bit wanted := by
  unfold a6Step MD4A6Ordered55.hostA6Step
  exact MD4BooleanWork55.choose_result _ _ _ _ (MD4A6Ordered55.a6BitMet block bit wanted)
    (MD4BooleanWork55.truth_of_eq_decide _ _ (a6_met_result block bit wanted)) (MD4SignedRepairWork55.a6_result block bit)

theorem d6_result (block : Block) : (d6Step block).value = MD4D6Ordered55.hostD6Step block := by
  unfold d6Step MD4D6Ordered55.hostD6Step
  exact MD4BooleanWork55.choose_result _ _ _ _ (MD4D6Ordered55.d6Bit28Met block)
    (MD4BooleanWork55.truth_of_eq_decide _ _ (d6_met_result block)) (MD4SignedRepairWork55.d6_result block)

theorem c6_result (block : Block) (bit : BitVec 5) (equal : Bool) :
    (c6Step block bit equal).value = MD4C6Ordered55.hostC6LowStep block bit equal := by
  unfold c6Step MD4C6Ordered55.hostC6LowStep
  exact MD4BooleanWork55.choose_result _ _ _ _ (MD4C6Ordered55.c6BitMet block bit equal)
    (MD4BooleanWork55.truth_of_eq_decide _ _ (c6_met_result block bit equal)) (MD4SignedRepairWork55.c6_result block (bit - 9))

theorem high_result (block : Block) : (highStep block).value = MD4C6HighOrdered55.hostC6HighStep block := by
  unfold highStep MD4C6HighOrdered55.hostC6HighStep
  exact MD4BooleanWork55.choose_result _ _ _ _ (MD4C6Ordered55.c6BitMet block 31 false)
    (MD4BooleanWork55.truth_of_eq_decide _ _ (c6_met_result block 31 false)) rfl

theorem a6_forward (block : Block) (bit : BitVec 5) (wanted : Bool) : (a6Step block bit wanted).forward ≤ 46 := by
  unfold a6Step
  exact MD4BooleanWork55.choose_forward _ _ _ 21 25 (a6_met_forward block bit wanted).le
    (MD4SignedRepairWork55.edit_forward block ⟨1, by decide⟩ bit)

theorem a6_inverse (block : Block) (bit : BitVec 5) (wanted : Bool) : (a6Step block bit wanted).inverse ≤ 3 := by
  unfold a6Step
  exact MD4BooleanWork55.choose_inverse _ _ _ 0 3 (a6_met_inverse block bit wanted).le
    (MD4SignedRepairWork55.edit_inverse block ⟨1, by decide⟩ bit)

theorem d6_forward (block : Block) : (d6Step block).forward ≤ 95 := by
  unfold d6Step
  exact MD4BooleanWork55.choose_forward _ _ _ 42 53 (d6_met_forward block).le
    (MD4SignedRepairWork55.edit_forward block ⟨5, by decide⟩ 23)

theorem d6_inverse (block : Block) : (d6Step block).inverse ≤ 3 := by
  unfold d6Step
  exact MD4BooleanWork55.choose_inverse _ _ _ 0 3 (d6_met_inverse block).le
    (MD4SignedRepairWork55.edit_inverse block ⟨5, by decide⟩ 23)

theorem c6_forward (block : Block) (bit : BitVec 5) (equal : Bool) : (c6Step block bit equal).forward ≤ 126 := by
  unfold c6Step
  exact MD4BooleanWork55.choose_forward _ _ _ 45 81 (c6_met_forward block bit equal).le
    (MD4SignedRepairWork55.edit_forward block ⟨9, by decide⟩ (bit - 9))

theorem c6_inverse (block : Block) (bit : BitVec 5) (equal : Bool) : (c6Step block bit equal).inverse ≤ 3 := by
  unfold c6Step
  exact MD4BooleanWork55.choose_inverse _ _ _ 0 3 (c6_met_inverse block bit equal).le
    (MD4SignedRepairWork55.edit_inverse block ⟨9, by decide⟩ (bit - 9))

theorem high_forward (block : Block) : (highStep block).forward ≤ 45 := by
  unfold highStep
  exact MD4BooleanWork55.choose_forward _ _ _ 45 0 (c6_met_forward block 31 false).le (Nat.le_refl _)

theorem high_inverse (block : Block) : (highStep block).inverse ≤ 0 := by
  unfold highStep
  exact MD4BooleanWork55.choose_inverse _ _ _ 0 0 (c6_met_inverse block 31 false).le (Nat.le_refl _)

end Cryptopals.MD4LateBranchWork55
