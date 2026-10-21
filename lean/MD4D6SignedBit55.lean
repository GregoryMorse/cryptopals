import MD4A6SourceCompletion55
import MD4D6Correction55

set_option autoImplicit false

namespace Cryptopals.MD4D6SignedBit55

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4SecondRound55

abbrev Word := BitVec 32
abbrev Block := Vector Word 16

theorem rotate5_bit28 (value : Word) :
    (value.rotateLeft 5).getLsbD 28 = value.getLsbD 23 := by
  simp

/-- Either signed m5 edit flips exactly the selected d6 bit, even when
    32-bit addition wraps. Other higher bits are not asserted unchanged. -/
theorem forward_d6_signed_flips (a b c d word : Word) (add : Bool) :
    (forwardSecond a b c d
      (if add then word + ((1 : Word) <<< 23)
        else word - ((1 : Word) <<< 23)) 5).getLsbD 28 =
      !(forwardSecond a b c d word 5).getLsbD 28 := by
  let delta : Word := (1 : Word) <<< 23
  let preimage := a + majority b c d + word + 0x5a827999
  have shiftedAdd :
      a + majority b c d + (word + delta) + 0x5a827999 =
        preimage + delta := by
    simp [preimage, add_assoc, add_comm, add_left_comm]
  have shiftedSub :
      a + majority b c d + (word - delta) + 0x5a827999 =
        preimage - delta := by
    simp [preimage, sub_eq_add_neg, add_assoc, add_comm, add_left_comm]
  cases add
  · change ((a + majority b c d + (word - delta) + 0x5a827999).rotateLeft 5).getLsbD 28 =
      !((a + majority b c d + word + 0x5a827999).rotateLeft 5).getLsbD 28
    rw [shiftedSub, rotate5_bit28, rotate5_bit28]
    exact Cryptopals.MD4B5BitCorrection55.sub_isolated_bit_flips
      preimage delta 23 (by decide) (by decide +kernel) (by decide +kernel)
  · change ((a + majority b c d + (word + delta) + 0x5a827999).rotateLeft 5).getLsbD 28 =
      !((a + majority b c d + word + 0x5a827999).rotateLeft 5).getLsbD 28
    rw [shiftedAdd, rotate5_bit28, rotate5_bit28]
    exact Cryptopals.MD4B5BitCorrection55.add_isolated_bit_flips
      preimage delta 23 (by decide) (by decide +kernel) (by decide +kernel)

theorem signed_candidate_flips_d6_bit (block : Block)
    (shield : (firstRoundPrefix Cryptopals.MD4.initial block 8)[1].getLsbD
      30 = true) :
    (secondPrefix (Cryptopals.MD4D6Correction55.naitoSignedD6Candidate block) 6)[1].getLsbD
      28 = !(secondPrefix block 6)[1].getLsbD 28 := by
  have afterOutput :=
    Cryptopals.MD4D6Correction55.naito_signed_d6_output block shield
  have beforeOutput : (secondPrefix block 6)[1] =
      forwardSecond (secondPrefix block 5)[0] (secondPrefix block 5)[1]
        (secondPrefix block 5)[2] (secondPrefix block 5)[3] block[5] 5 := by
    change (Cryptopals.MD4.roundStep (secondPrefix block 5) 1 5 block)[1] = _
    simpa [inputWord, Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift] using
      second_round_step_output (secondPrefix block 5) block 5
  rw [afterOutput, beforeOutput]
  let before := firstRoundPrefix Cryptopals.MD4.initial block 5
  let selected := (forwardFirst before[0] before[1] before[2] before[3]
    block[5] 7).getLsbD 30
  cases h : selected
  · have signed : Cryptopals.MD4D6Correction55.signedM5 block =
        block[5] + ((1 : Word) <<< 23) := by
      dsimp only [selected, before] at h
      rw [BitVec.getLsbD_eq_getElem (by decide)] at h
      simp [Cryptopals.MD4D6Correction55.signedM5,
        Cryptopals.MD4A6Correction55.signedFirstWord,
        h]
    rw [signed]
    exact forward_d6_signed_flips _ _ _ _ block[5] true
  · have signed : Cryptopals.MD4D6Correction55.signedM5 block =
        block[5] - ((1 : Word) <<< 23) := by
      dsimp only [selected, before] at h
      rw [BitVec.getLsbD_eq_getElem (by decide)] at h
      simp [Cryptopals.MD4D6Correction55.signedM5,
        Cryptopals.MD4A6Correction55.signedFirstWord,
        h]
    rw [signed]
    exact forward_d6_signed_flips _ _ _ _ block[5] false

end Cryptopals.MD4D6SignedBit55
