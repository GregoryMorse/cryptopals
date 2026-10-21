import MD4C6HighA655
import MD4D6Ordered55

set_option autoImplicit false

namespace Cryptopals.MD4C6HighD655

open Cryptopals.MD4ModificationCore

abbrev Word := BitVec 32
abbrev Block := Vector Word 16

theorem signed_d6_preserves_high_ready (block : Block)
    (shield : Cryptopals.MD4D6Ordered55.b2Shield block)
    (ready : Cryptopals.MD4C6HighOrdered55.highReady block) :
    Cryptopals.MD4C6HighOrdered55.highReady
      (Cryptopals.MD4D6Correction55.naitoSignedD6Candidate block) := by
  let final := Cryptopals.MD4D6Correction55.naitoSignedD6Candidate block
  obtain ⟨c2, d2, b2, a3⟩ :=
    (Cryptopals.MD4C6HighSource55.high_ready_iff_first_round block).1 ready
  have same5 : firstRoundPrefix Cryptopals.MD4.initial final 5 =
      firstRoundPrefix Cryptopals.MD4.initial block 5 :=
    Cryptopals.MD4SkippedRepair55.preserves_prior block
      ⟨5, by decide⟩ (Cryptopals.MD4D6Correction55.signedM5 block)
      5 (by decide)
  have same7 : (firstRoundPrefix Cryptopals.MD4.initial final 7)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block 7)[1] :=
    Cryptopals.MD4SkippedRepair55.restores_first block
      ⟨5, by decide⟩ (Cryptopals.MD4D6Correction55.signedM5 block)
  have same8 : (firstRoundPrefix Cryptopals.MD4.initial final 8)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block 8)[1] :=
    Cryptopals.MD4SkippedRepair55.restores_second block
      ⟨5, by decide⟩ (Cryptopals.MD4D6Correction55.signedM5 block)
  have stable :=
    (Cryptopals.MD4D6Correction55.naito_signed_d6_preserves_a6
      block shield).1
  have same9 : (firstRoundPrefix Cryptopals.MD4.initial final 9)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block 9)[1] :=
    Cryptopals.MD4SkippedRepair55.keeps_skipped_output block
      ⟨5, by decide⟩ (Cryptopals.MD4D6Correction55.signedM5 block)
      stable
  have changedD2 := Cryptopals.MD4D6Correction55.signed_repair_d2_difference
    block
  have sameD2Bit :
      (firstRoundPrefix Cryptopals.MD4.initial final 6)[1].getLsbD 22 =
      (firstRoundPrefix Cryptopals.MD4.initial block 6)[1].getLsbD 22 := by
    have bit := congrArg (fun word : Word => word.getLsbD 22) changedD2
    rw [BitVec.getLsbD_xor] at bit
    have zero : (((1 : Word) <<< 30).getLsbD 22) = false := by decide
    simp only [zero] at bit
    have bit' :
        Bool.xor
          ((firstRoundPrefix Cryptopals.MD4.initial final 6)[1].getLsbD 22)
          ((firstRoundPrefix Cryptopals.MD4.initial block 6)[1].getLsbD 22) =
        (false : Bool) := by
      simpa only [final, Cryptopals.MD4D6Correction55.naitoSignedD6Candidate]
        using bit
    cases left : (firstRoundPrefix Cryptopals.MD4.initial final 6)[1].getLsbD 22 <;>
      cases right : (firstRoundPrefix Cryptopals.MD4.initial block 6)[1].getLsbD 22 <;>
      simp_all
  have d2Mask := Cryptopals.MD4C6HighSource55.same_mask22_of_bit
    _ _ sameD2Bit
  have d2Mask' :
      (firstRoundPrefix Cryptopals.MD4.initial final 6)[1] &&&
        Cryptopals.MD4C6HighSource55.mask =
      (firstRoundPrefix Cryptopals.MD4.initial block 6)[1] &&&
        Cryptopals.MD4C6HighSource55.mask := by
    simpa only [Cryptopals.MD4C6HighSource55.mask] using d2Mask
  apply (Cryptopals.MD4C6HighSource55.high_ready_iff_first_round final).2
  rw [same5, same7, same8, same9]
  exact ⟨c2, by rw [d2Mask']; exact d2, b2, a3⟩

theorem checked_d6_preserves_high_ready (block final : Block)
    (ready : Cryptopals.MD4C6HighOrdered55.highReady block)
    (accepted : Cryptopals.MD4D6Ordered55.correctD6Checked block =
      some final) :
    Cryptopals.MD4C6HighOrdered55.highReady final := by
  unfold Cryptopals.MD4D6Ordered55.correctD6Checked at accepted
  split_ifs at accepted with met shield
  · cases accepted; exact ready
  · cases accepted; exact signed_d6_preserves_high_ready block shield ready

end Cryptopals.MD4C6HighD655
