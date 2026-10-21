import MD4C6SignedBit55
import MD4C6Bit32Correction55

set_option autoImplicit false

namespace Cryptopals.MD4C6LowerBit55

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4SecondRound55

abbrev Word := BitVec 32
abbrev Block := Vector Word 16

private theorem bit_of_same_low_width (left right : Word)
    (width index : Nat) (within : index < width)
    (same : left.setWidth width = right.setWidth width) :
    left.getLsbD index = right.getLsbD index := by
  have bit := congrArg (fun word : BitVec width => word.getLsbD index) same
  simpa [BitVec.getLsbD_setWidth, within] using bit

theorem signed_delta_preserves_lower (value : Word) (high lower : Nat)
    (order : lower < high) (bound : high ≤ 32) (add : Bool) :
    (if add then value + ((1 : Word) <<< high)
      else value - ((1 : Word) <<< high)).getLsbD lower =
      value.getLsbD lower := by
  let delta : Word := (1 : Word) <<< high
  have width : lower + 1 ≤ 32 := by omega
  have zero : delta.setWidth (lower + 1) = 0 := by
    change (((1 : Word) <<< high).setWidth (lower + 1)) = 0
    rw [BitVec.setWidth_shiftLeft_of_le width,
      BitVec.shiftLeft_eq_zero (by omega)]
    rfl
  cases add
  · have negZero : (-delta).setWidth (lower + 1) = 0 := by
      rw [BitVec.setWidth_neg_of_le width, zero]
      simp
    have low := BitVec.setWidth_add value (-delta) (i := lower + 1) width
    simp only [negZero, add_zero] at low
    simpa [delta, sub_eq_add_neg] using
      bit_of_same_low_width _ _ (lower + 1) lower (by omega) low
  · have low := BitVec.setWidth_add value delta (i := lower + 1) width
    simp only [zero, add_zero] at low
    exact bit_of_same_low_width _ _ (lower + 1) lower (by omega) low

theorem forward_c6_signed20_preserves_bit28 (a b c d word : Word)
    (add : Bool) :
    (forwardSecond a b c d
      (if add then word + ((1 : Word) <<< 20)
        else word - ((1 : Word) <<< 20)) 9).getLsbD 28 =
      (forwardSecond a b c d word 9).getLsbD 28 := by
  let delta : Word := (1 : Word) <<< 20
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
  · change ((a + majority b c d + (word - delta) + 0x5a827999).rotateLeft 9).getLsbD
        28 = ((a + majority b c d + word + 0x5a827999).rotateLeft 9).getLsbD 28
    rw [shiftedSub, Cryptopals.MD4C6SignedBit55.rotate9_selected_bit _ 19 (Or.inl rfl),
      Cryptopals.MD4C6SignedBit55.rotate9_selected_bit _ 19 (Or.inl rfl)]
    exact signed_delta_preserves_lower preimage 20 19 (by decide) (by decide) false
  · change ((a + majority b c d + (word + delta) + 0x5a827999).rotateLeft 9).getLsbD
        28 = ((a + majority b c d + word + 0x5a827999).rotateLeft 9).getLsbD 28
    rw [shiftedAdd, Cryptopals.MD4C6SignedBit55.rotate9_selected_bit _ 19 (Or.inl rfl),
      Cryptopals.MD4C6SignedBit55.rotate9_selected_bit _ 19 (Or.inl rfl)]
    exact signed_delta_preserves_lower preimage 20 19 (by decide) (by decide) true

private theorem signed_m9_is_isolated_delta (block : Block) :
    ∃ add : Bool,
      Cryptopals.MD4C6Correction55.signedM9 block (20#5) =
        if add then block[9] + ((1 : Word) <<< 20)
        else block[9] - ((1 : Word) <<< 20) := by
  dsimp [Cryptopals.MD4C6Correction55.signedM9,
    Cryptopals.MD4A6Correction55.signedFirstWord]
  split_ifs with h
  · exact ⟨false, rfl⟩
  · exact ⟨true, rfl⟩

theorem signed_candidate20_preserves_bit28 (block : Block)
    (shield : (firstRoundPrefix Cryptopals.MD4.initial block 12)[1] &&&
      ((1 : Word) <<< 27) = ((1 : Word) <<< 27)) :
    (secondPrefix
      (Cryptopals.MD4C6Correction55.naitoSignedC6Candidate block (20#5)) 7)[1].getLsbD
        28 = (secondPrefix block 7)[1].getLsbD 28 := by
  have afterOutput :=
    Cryptopals.MD4C6Correction55.naito_signed_c6_output block (20#5) shield
  have beforeOutput : (secondPrefix block 7)[1] =
      forwardSecond (secondPrefix block 6)[0] (secondPrefix block 6)[1]
        (secondPrefix block 6)[2] (secondPrefix block 6)[3] block[9] 9 := by
    change (Cryptopals.MD4.roundStep (secondPrefix block 6) 1 6 block)[1] = _
    simpa [inputWord, Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift] using
      second_round_step_output (secondPrefix block 6) block 6
  obtain ⟨add, signed⟩ := signed_m9_is_isolated_delta block
  rw [afterOutput, beforeOutput, signed]
  exact forward_c6_signed20_preserves_bit28 _ _ _ _ block[9] add

theorem forward_c6_sub22_preserves_lower (a b c d word : Word)
    (lower : Nat) (valid : lower = 19 ∨ lower = 20) :
    (forwardSecond a b c d (word - ((1 : Word) <<< 22)) 9).getLsbD
      (lower + 9) =
      (forwardSecond a b c d word 9).getLsbD (lower + 9) := by
  let delta : Word := (1 : Word) <<< 22
  let preimage := a + majority b c d + word + 0x5a827999
  have shifted :
      a + majority b c d + (word - delta) + 0x5a827999 =
        preimage - delta := by
    simp [preimage, sub_eq_add_neg, add_assoc, add_comm, add_left_comm]
  change ((a + majority b c d + (word - delta) + 0x5a827999).rotateLeft 9).getLsbD
    (lower + 9) =
    ((a + majority b c d + word + 0x5a827999).rotateLeft 9).getLsbD
      (lower + 9)
  rw [shifted, Cryptopals.MD4C6SignedBit55.rotate9_selected_bit _ lower valid,
    Cryptopals.MD4C6SignedBit55.rotate9_selected_bit _ lower valid]
  exact signed_delta_preserves_lower preimage 22 lower
    (by rcases valid with rfl | rfl <;> decide) (by decide) false

theorem special_correction_preserves_c6_lower (block : Block)
    (prepared : Cryptopals.MD4C6Bit32Correction55.c6Prepared
      (firstRoundPrefix Cryptopals.MD4.initial block 6)
      block[6] block[7] block[8])
    (lower : Nat) (valid : lower = 19 ∨ lower = 20) :
    (secondPrefix (Cryptopals.MD4C6Bit32Correction55.specialCorrection block) 7)[1].getLsbD
      (lower + 9) = (secondPrefix block 7)[1].getLsbD (lower + 9) := by
  rw [Cryptopals.MD4C6Bit32Correction55.special_correction_c6_output
    block prepared]
  have original : (secondPrefix block 7)[1] =
      forwardSecond (secondPrefix block 6)[0] (secondPrefix block 6)[1]
        (secondPrefix block 6)[2] (secondPrefix block 6)[3] block[9] 9 := by
    change (Cryptopals.MD4.roundStep (secondPrefix block 6) 1 6 block)[1] = _
    simpa [inputWord, Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift] using
      second_round_step_output (secondPrefix block 6) block 6
  rw [original]
  simpa [Cryptopals.MD4C6Bit32Correction55.mask22] using
    forward_c6_sub22_preserves_lower (secondPrefix block 6)[0]
      (secondPrefix block 6)[1] (secondPrefix block 6)[2]
      (secondPrefix block 6)[3] block[9] lower valid

end Cryptopals.MD4C6LowerBit55
