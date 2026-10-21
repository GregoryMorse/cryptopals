import MD4C6HighOrdered55

set_option autoImplicit false

namespace Cryptopals.MD4C6ShieldA5D555

open Cryptopals.MD4ModificationCore

abbrev Word := BitVec 32
abbrev Block := Vector Word 16

private def b3Word (block : Block) : Word :=
  (firstRoundPrefix Cryptopals.MD4.initial block 12)[1]

theorem a5_repair_preserves_b3 (block : Block) (index : Nat) :
    b3Word (Cryptopals.MD4A5Selector55.repairA5Step block index) =
      b3Word block := by
  exact congrArg (fun state : Cryptopals.MD4.State => state[1])
    (Cryptopals.MD4PrefixRepair55.repair_m0_preserves_rest_of_first_round
      Cryptopals.MD4.initial block
      (Cryptopals.MD4A5Selector55.signedA5M0 block index)
      12 (by decide))

theorem a5_checked_preserves_b3 (block : Block) (index : Nat) :
    b3Word (Cryptopals.MD4A5FullLoop55.correctA5IfNeeded block index) =
      b3Word block := by
  unfold Cryptopals.MD4A5FullLoop55.correctA5IfNeeded
  split_ifs
  · rfl
  · exact a5_repair_preserves_b3 block index

private theorem a5_fold_preserves_b3 (edits : List Nat) (block : Block) :
    b3Word (edits.foldl Cryptopals.MD4A5FullLoop55.correctA5IfNeeded block) =
      b3Word block := by
  induction edits generalizing block with
  | nil => rfl
  | cons index rest ih =>
      change b3Word (rest.foldl Cryptopals.MD4A5FullLoop55.correctA5IfNeeded
        (Cryptopals.MD4A5FullLoop55.correctA5IfNeeded block index)) =
        b3Word block
      exact (ih _).trans (a5_checked_preserves_b3 block index)

theorem run_a5_preserves_b3 (block : Block) :
    b3Word (Cryptopals.MD4A5FullLoop55.runA5 block) = b3Word block := by
  exact a5_fold_preserves_b3 [18, 19, 21, 25, 26, 28, 31] block

theorem d5_bit18_preserves_b3 (block : Block)
    (guards : Cryptopals.MD4D5M1Correction55.selectorGuards block) :
    b3Word (Cryptopals.MD4D5HighLoop55.correctBit18IfNeeded block) =
      b3Word block := by
  by_cases met : Cryptopals.MD4D5HighLoop55.bit18TargetMet block
  · simp [Cryptopals.MD4D5HighLoop55.correctBit18IfNeeded, met]
  · simpa only [Cryptopals.MD4D5HighLoop55.correctBit18IfNeeded,
      met, ↓reduceIte, b3Word] using
      Cryptopals.MD4D5M1Correction55.correction_replays_other_first_round_outputs
        block guards ⟨11, by decide⟩ (by decide)

theorem d5_high_step_preserves_b3 (block : Block) (index : Nat) :
    b3Word (Cryptopals.MD4D5HighLoop55.repairHighIfNeeded block index) =
      b3Word block := by
  unfold Cryptopals.MD4D5HighLoop55.repairHighIfNeeded
  split_ifs
  · rfl
  · exact congrArg (fun state : Cryptopals.MD4.State => state[1])
      (Cryptopals.MD4GeneralRepair55.modify_and_repair_preserves_later_first_round
        Cryptopals.MD4.initial block ⟨4, by decide⟩
        (Cryptopals.MD4D5HighLoop55.signedM4 block index) 12 (by decide))

theorem run_high_d5_preserves_b3 (block : Block) :
    b3Word (Cryptopals.MD4D5HighLoop55.runHighD5 block) = b3Word block := by
  simp only [Cryptopals.MD4D5HighLoop55.runHighD5,
    List.foldl_cons, List.foldl_nil]
  rw [d5_high_step_preserves_b3, d5_high_step_preserves_b3,
    d5_high_step_preserves_b3, d5_high_step_preserves_b3]

theorem run_complete_d5_preserves_b3 (block : Block)
    (guards : Cryptopals.MD4D5M1Correction55.selectorGuards block) :
    b3Word (Cryptopals.MD4D5HighLoop55.runCompleteD5 block) =
      b3Word block := by
  rw [Cryptopals.MD4D5HighLoop55.runCompleteD5,
    run_high_d5_preserves_b3, d5_bit18_preserves_b3 block guards]

theorem source_after_a5_d5_c6_shields (block : Block) :
    let first := Cryptopals.MD4FirstMiddleTail55.firstRoundSource block
    let afterA5 := Cryptopals.MD4A5FullLoop55.runA5 first
    Cryptopals.MD4C6Ordered55.allC6LowShields
      (Cryptopals.MD4D5HighLoop55.runCompleteD5 afterA5) := by
  dsimp only
  let first := Cryptopals.MD4FirstMiddleTail55.firstRoundSource block
  let afterA5 := Cryptopals.MD4A5FullLoop55.runA5 first
  have firstShields := Cryptopals.MD4C6SourceShield55.first_round_source_c6_shields block
  obtain ⟨d5Ready, _, _, _⟩ :=
    Cryptopals.MD4FirstMiddleTail55.full_first_round_guards block
  have prepared := Cryptopals.MD4A5FullLoop55.run_a5_preserves_prepared
    first d5Ready
  unfold Cryptopals.MD4C6Ordered55.allC6LowShields
    Cryptopals.MD4C6Ordered55.b3Shield at firstShields ⊢
  rw [show (firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4D5HighLoop55.runCompleteD5 afterA5) 12)[1] =
      b3Word afterA5 from run_complete_d5_preserves_b3 afterA5 prepared.1]
  rw [run_a5_preserves_b3]
  exact firstShields

end Cryptopals.MD4C6ShieldA5D555
