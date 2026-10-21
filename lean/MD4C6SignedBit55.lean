import MD4D6SourceCompletion55
import MD4C6Correction55

set_option autoImplicit false

namespace Cryptopals.MD4C6SignedBit55

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4SecondRound55

abbrev Word := BitVec 32
abbrev Block := Vector Word 16

theorem rotate9_selected_bit (value : Word) (index : Nat)
    (valid : index = 19 ∨ index = 20) :
    (value.rotateLeft 9).getLsbD (index + 9) = value.getLsbD index := by
  rcases valid with rfl | rfl <;> simp

theorem forward_c6_signed_flips (a b c d word : Word) (index : Nat)
    (valid : index = 19 ∨ index = 20) (add : Bool) :
    (forwardSecond a b c d
      (if add then word + ((1 : Word) <<< index)
        else word - ((1 : Word) <<< index)) 9).getLsbD (index + 9) =
      !(forwardSecond a b c d word 9).getLsbD (index + 9) := by
  let delta : Word := (1 : Word) <<< index
  let preimage := a + majority b c d + word + 0x5a827999
  have shiftedAdd :
      a + majority b c d + (word + delta) + 0x5a827999 =
        preimage + delta := by
    simp [preimage, add_assoc, add_comm, add_left_comm]
  have shiftedSub :
      a + majority b c d + (word - delta) + 0x5a827999 =
        preimage - delta := by
    simp [preimage, sub_eq_add_neg, add_assoc, add_comm, add_left_comm]
  have lowZero : delta.toNat % 2 ^ index = 0 := by
    rcases valid with rfl | rfl <;> decide +kernel
  have set : delta.getLsbD index = true := by
    rcases valid with rfl | rfl <;> decide +kernel
  have within : index < 32 := by
    rcases valid with rfl | rfl <;> decide
  cases add
  · change ((a + majority b c d + (word - delta) + 0x5a827999).rotateLeft 9).getLsbD
        (index + 9) =
      !((a + majority b c d + word + 0x5a827999).rotateLeft 9).getLsbD
        (index + 9)
    rw [shiftedSub, rotate9_selected_bit _ index valid,
      rotate9_selected_bit _ index valid]
    exact Cryptopals.MD4B5BitCorrection55.sub_isolated_bit_flips
      preimage delta index within lowZero set
  · change ((a + majority b c d + (word + delta) + 0x5a827999).rotateLeft 9).getLsbD
        (index + 9) =
      !((a + majority b c d + word + 0x5a827999).rotateLeft 9).getLsbD
        (index + 9)
    rw [shiftedAdd, rotate9_selected_bit _ index valid,
      rotate9_selected_bit _ index valid]
    exact Cryptopals.MD4B5BitCorrection55.add_isolated_bit_flips
      preimage delta index within lowZero set

theorem signed_candidate_flips_c6_bit (block : Block) (bit : BitVec 5)
    (valid : bit = 19#5 ∨ bit = 20#5)
    (shield : (firstRoundPrefix Cryptopals.MD4.initial block 12)[1] &&&
      ((1 : Word) <<< (bit + 7).toNat) =
        ((1 : Word) <<< (bit + 7).toNat)) :
    (secondPrefix
      (Cryptopals.MD4C6Correction55.naitoSignedC6Candidate block bit) 7)[1].getLsbD
        (bit.toNat + 9) =
      !(secondPrefix block 7)[1].getLsbD (bit.toNat + 9) := by
  have afterOutput :=
    Cryptopals.MD4C6Correction55.naito_signed_c6_output block bit shield
  have beforeOutput : (secondPrefix block 7)[1] =
      forwardSecond (secondPrefix block 6)[0] (secondPrefix block 6)[1]
        (secondPrefix block 6)[2] (secondPrefix block 6)[3] block[9] 9 := by
    change (Cryptopals.MD4.roundStep (secondPrefix block 6) 1 6 block)[1] = _
    simpa [inputWord, Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift] using
      second_round_step_output (secondPrefix block 6) block 6
  rw [afterOutput, beforeOutput]
  let before := firstRoundPrefix Cryptopals.MD4.initial block 9
  let selected := (forwardFirst before[0] before[1] before[2] before[3]
    block[9] 7).getLsbD ((bit.toNat + 7) % 32)
  have indexValid : bit.toNat = 19 ∨ bit.toNat = 20 := by
    rcases valid with rfl | rfl <;> simp
  cases h : selected
  · have signed : Cryptopals.MD4C6Correction55.signedM9 block bit =
        block[9] + ((1 : Word) <<< bit.toNat) := by
      dsimp only [selected, before] at h
      simp [Cryptopals.MD4C6Correction55.signedM9,
        Cryptopals.MD4A6Correction55.signedFirstWord, h]
    rw [signed]
    exact forward_c6_signed_flips _ _ _ _ block[9]
      bit.toNat indexValid true
  · have signed : Cryptopals.MD4C6Correction55.signedM9 block bit =
        block[9] - ((1 : Word) <<< bit.toNat) := by
      dsimp only [selected, before] at h
      simp [Cryptopals.MD4C6Correction55.signedM9,
        Cryptopals.MD4A6Correction55.signedFirstWord, h]
    rw [signed]
    exact forward_c6_signed_flips _ _ _ _ block[9]
      bit.toNat indexValid false

end Cryptopals.MD4C6SignedBit55
