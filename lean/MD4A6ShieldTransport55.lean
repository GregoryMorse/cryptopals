import MD4A6SourceShield55

set_option autoImplicit false

namespace Cryptopals.MD4A6ShieldTransport55

open Cryptopals.MD4ModificationCore

abbrev Word := BitVec 32
abbrev Block := Vector Word 16

private def b1Word (block : Block) : Word :=
  (firstRoundPrefix Cryptopals.MD4.initial block 4)[1]

/-- Each signed m0 edit repairs the first-round b1 output at step three. -/
theorem a5_repair_preserves_b1 (block : Block) (index : Nat) :
    b1Word (Cryptopals.MD4A5Selector55.repairA5Step block index) =
      b1Word block := by
  exact Cryptopals.MD4PrefixRepair55.repair_m0_restores_next_four_outputs
    Cryptopals.MD4.initial block
    (Cryptopals.MD4A5Selector55.signedA5M0 block index)
    ⟨3, by decide⟩ (by decide)

theorem a5_checked_preserves_b1 (block : Block) (index : Nat) :
    b1Word (Cryptopals.MD4A5FullLoop55.correctA5IfNeeded block index) =
      b1Word block := by
  unfold Cryptopals.MD4A5FullLoop55.correctA5IfNeeded
  split_ifs
  · rfl
  · exact a5_repair_preserves_b1 block index

private theorem a5_fold_preserves_b1 (edits : List Nat) (block : Block) :
    b1Word (edits.foldl Cryptopals.MD4A5FullLoop55.correctA5IfNeeded block) =
      b1Word block := by
  induction edits generalizing block with
  | nil => rfl
  | cons index rest ih =>
      change b1Word (rest.foldl Cryptopals.MD4A5FullLoop55.correctA5IfNeeded
        (Cryptopals.MD4A5FullLoop55.correctA5IfNeeded block index)) =
        b1Word block
      exact (ih _).trans (a5_checked_preserves_b1 block index)

theorem run_a5_preserves_b1 (block : Block) :
    b1Word (Cryptopals.MD4A5FullLoop55.runA5 block) = b1Word block := by
  exact a5_fold_preserves_b1 [18, 19, 21, 25, 26, 28, 31] block

/-- The special d5 bit-18 correction replays b1 under the exact selector
    guards already carried by the production first-round and a5 stages. -/
theorem d5_bit18_preserves_b1 (block : Block)
    (guards : Cryptopals.MD4D5M1Correction55.selectorGuards block) :
    b1Word (Cryptopals.MD4D5HighLoop55.correctBit18IfNeeded block) =
      b1Word block := by
  by_cases met : Cryptopals.MD4D5HighLoop55.bit18TargetMet block
  · simp [Cryptopals.MD4D5HighLoop55.correctBit18IfNeeded, met]
  · simpa only [Cryptopals.MD4D5HighLoop55.correctBit18IfNeeded,
      met, ↓reduceIte, b1Word] using
      Cryptopals.MD4D5M1Correction55.correction_b1_replayed
        block guards.1 guards.2.1

theorem d5_high_step_preserves_b1 (block : Block) (index : Nat) :
    b1Word (Cryptopals.MD4D5HighLoop55.repairHighIfNeeded block index) =
      b1Word block := by
  unfold Cryptopals.MD4D5HighLoop55.repairHighIfNeeded
  split_ifs
  · rfl
  · exact congrArg (fun state : Cryptopals.MD4.State => state[1])
      (Cryptopals.MD4D5HighLoop55.repair_high_preserves_early_prefix
        block index 4 (by decide))

theorem run_high_d5_preserves_b1 (block : Block) :
    b1Word (Cryptopals.MD4D5HighLoop55.runHighD5 block) = b1Word block := by
  simp only [Cryptopals.MD4D5HighLoop55.runHighD5,
    List.foldl_cons, List.foldl_nil]
  rw [d5_high_step_preserves_b1, d5_high_step_preserves_b1,
    d5_high_step_preserves_b1, d5_high_step_preserves_b1]

theorem run_complete_d5_preserves_b1 (block : Block)
    (guards : Cryptopals.MD4D5M1Correction55.selectorGuards block) :
    b1Word (Cryptopals.MD4D5HighLoop55.runCompleteD5 block) =
      b1Word block := by
  rw [Cryptopals.MD4D5HighLoop55.runCompleteD5,
    run_high_d5_preserves_b1, d5_bit18_preserves_b1 block guards]

theorem source_after_a5_d5_a6_shields (block : Block) :
    let first := Cryptopals.MD4FirstMiddleTail55.firstRoundSource block
    let afterA5 := Cryptopals.MD4A5FullLoop55.runA5 first
    Cryptopals.MD4A6Ordered55.allA6Shields
      (Cryptopals.MD4D5HighLoop55.runCompleteD5 afterA5) := by
  dsimp only
  let first := Cryptopals.MD4FirstMiddleTail55.firstRoundSource block
  let afterA5 := Cryptopals.MD4A5FullLoop55.runA5 first
  have firstShields := Cryptopals.MD4A6SourceShield55.first_round_source_a6_shields block
  obtain ⟨d5Ready, _, _, _⟩ :=
    Cryptopals.MD4FirstMiddleTail55.full_first_round_guards block
  have prepared := Cryptopals.MD4A5FullLoop55.run_a5_preserves_prepared
    first d5Ready
  unfold Cryptopals.MD4A6Ordered55.allA6Shields
    Cryptopals.MD4A6Ordered55.b1Shield at firstShields ⊢
  rw [show (firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4D5HighLoop55.runCompleteD5 afterA5) 4)[1] =
      b1Word afterA5 from run_complete_d5_preserves_b1 afterA5 prepared.1]
  rw [run_a5_preserves_b1]
  exact firstShields

end Cryptopals.MD4A6ShieldTransport55
