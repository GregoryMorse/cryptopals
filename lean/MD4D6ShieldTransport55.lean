import MD4D6SourceShield55

set_option autoImplicit false

namespace Cryptopals.MD4D6ShieldTransport55

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4StateShift55

abbrev Word := BitVec 32
abbrev Block := Vector Word 16

private def b2Word (block : Block) : Word :=
  (firstRoundPrefix Cryptopals.MD4.initial block 8)[1]

theorem a5_repair_preserves_b2 (block : Block) (index : Nat) :
    b2Word (Cryptopals.MD4A5Selector55.repairA5Step block index) =
      b2Word block := by
  exact congrArg (fun state : Cryptopals.MD4.State => state[1])
    (Cryptopals.MD4PrefixRepair55.repair_m0_preserves_rest_of_first_round
      Cryptopals.MD4.initial block
      (Cryptopals.MD4A5Selector55.signedA5M0 block index)
      8 (by decide))

theorem a5_checked_preserves_b2 (block : Block) (index : Nat) :
    b2Word (Cryptopals.MD4A5FullLoop55.correctA5IfNeeded block index) =
      b2Word block := by
  unfold Cryptopals.MD4A5FullLoop55.correctA5IfNeeded
  split_ifs
  · rfl
  · exact a5_repair_preserves_b2 block index

private theorem a5_fold_preserves_b2 (edits : List Nat) (block : Block) :
    b2Word (edits.foldl Cryptopals.MD4A5FullLoop55.correctA5IfNeeded block) =
      b2Word block := by
  induction edits generalizing block with
  | nil => rfl
  | cons index rest ih =>
      change b2Word (rest.foldl Cryptopals.MD4A5FullLoop55.correctA5IfNeeded
        (Cryptopals.MD4A5FullLoop55.correctA5IfNeeded block index)) =
        b2Word block
      exact (ih _).trans (a5_checked_preserves_b2 block index)

theorem run_a5_preserves_b2 (block : Block) :
    b2Word (Cryptopals.MD4A5FullLoop55.runA5 block) = b2Word block := by
  exact a5_fold_preserves_b2 [18, 19, 21, 25, 26, 28, 31] block

theorem d5_bit18_preserves_b2 (block : Block)
    (guards : Cryptopals.MD4D5M1Correction55.selectorGuards block) :
    b2Word (Cryptopals.MD4D5HighLoop55.correctBit18IfNeeded block) =
      b2Word block := by
  by_cases met : Cryptopals.MD4D5HighLoop55.bit18TargetMet block
  · simp [Cryptopals.MD4D5HighLoop55.correctBit18IfNeeded, met]
  · have checks :=
      Cryptopals.MD4D5M1Correction55.selector_guards_imply_replayed
        block guards
    rcases checks with ⟨hc1, hb1, ha2, hd2⟩
    have joined := first_four_rejoin Cryptopals.MD4.initial
      (Cryptopals.MD4D5M1Correction55.correction block) block 2
      hc1 hb1 ha2 hd2
    have throughB2 : firstRoundPrefix Cryptopals.MD4.initial
        (Cryptopals.MD4D5M1Correction55.correction block) 8 =
        firstRoundPrefix Cryptopals.MD4.initial block 8 := by
      simpa using first_round_rejoin_continues_from
        Cryptopals.MD4.initial
        (Cryptopals.MD4D5M1Correction55.correction block) block
        6 2 (by decide) joined (fun step later =>
          Cryptopals.MD4D5M1Correction55.correction_other_word
            block step (by omega))
    simpa only [Cryptopals.MD4D5HighLoop55.correctBit18IfNeeded,
      met, ↓reduceIte, b2Word] using
      congrArg (fun state : Cryptopals.MD4.State => state[1]) throughB2

theorem d5_high_step_preserves_b2 (block : Block) (index : Nat) :
    b2Word (Cryptopals.MD4D5HighLoop55.repairHighIfNeeded block index) =
      b2Word block := by
  unfold Cryptopals.MD4D5HighLoop55.repairHighIfNeeded
  split_ifs
  · rfl
  · exact Cryptopals.MD4GeneralRepair55.modify_and_repair_restores_next_four
      Cryptopals.MD4.initial block ⟨4, by decide⟩
      (Cryptopals.MD4D5HighLoop55.signedM4 block index)
      ⟨7, by decide⟩ (by decide)

theorem run_high_d5_preserves_b2 (block : Block) :
    b2Word (Cryptopals.MD4D5HighLoop55.runHighD5 block) = b2Word block := by
  simp only [Cryptopals.MD4D5HighLoop55.runHighD5,
    List.foldl_cons, List.foldl_nil]
  rw [d5_high_step_preserves_b2, d5_high_step_preserves_b2,
    d5_high_step_preserves_b2, d5_high_step_preserves_b2]

theorem run_complete_d5_preserves_b2 (block : Block)
    (guards : Cryptopals.MD4D5M1Correction55.selectorGuards block) :
    b2Word (Cryptopals.MD4D5HighLoop55.runCompleteD5 block) =
      b2Word block := by
  rw [Cryptopals.MD4D5HighLoop55.runCompleteD5,
    run_high_d5_preserves_b2, d5_bit18_preserves_b2 block guards]

theorem source_after_a5_d5_d6_shield (block : Block) :
    let first := Cryptopals.MD4FirstMiddleTail55.firstRoundSource block
    let afterA5 := Cryptopals.MD4A5FullLoop55.runA5 first
    Cryptopals.MD4D6Ordered55.b2Shield
      (Cryptopals.MD4D5HighLoop55.runCompleteD5 afterA5) := by
  dsimp only
  let first := Cryptopals.MD4FirstMiddleTail55.firstRoundSource block
  let afterA5 := Cryptopals.MD4A5FullLoop55.runA5 first
  obtain ⟨d5Ready, _, _, _⟩ :=
    Cryptopals.MD4FirstMiddleTail55.full_first_round_guards block
  have prepared := Cryptopals.MD4A5FullLoop55.run_a5_preserves_prepared
    first d5Ready
  unfold Cryptopals.MD4D6Ordered55.b2Shield
  rw [show (firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4D5HighLoop55.runCompleteD5 afterA5) 8)[1] =
      b2Word afterA5 from run_complete_d5_preserves_b2 afterA5 prepared.1]
  rw [run_a5_preserves_b2]
  exact Cryptopals.MD4D6SourceShield55.first_round_source_d6_shield block

end Cryptopals.MD4D6ShieldTransport55
