import MD4A6Correction55
import MD4B5BitCorrection55

set_option autoImplicit false

namespace Cryptopals.MD4A6SignedBit55

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4SecondRound55

abbrev Word := BitVec 32
abbrev Block := Vector Word 16

theorem rotate3_selected_bit (value : Word) (index : Nat)
    (valid : index = 25 ∨ index = 26 ∨ index = 28) :
    (value.rotateLeft 3).getLsbD (index + 3) = value.getLsbD index := by
  rcases valid with rfl | rfl | rfl <;> simp

/-- Both signs of an isolated m1 delta flip the selected a6 bit. A carry
    may affect higher bits, so this theorem asserts only the selected bit. -/
theorem forward_a6_signed_flips (a b c d word : Word) (index : Nat)
    (valid : index = 25 ∨ index = 26 ∨ index = 28) (add : Bool) :
    (forwardSecond a b c d
      (if add then word + ((1 : Word) <<< index)
        else word - ((1 : Word) <<< index)) 3).getLsbD (index + 3) =
      !(forwardSecond a b c d word 3).getLsbD (index + 3) := by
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
    rcases valid with rfl | rfl | rfl <;> decide +kernel
  have set : delta.getLsbD index = true := by
    rcases valid with rfl | rfl | rfl <;> decide +kernel
  have within : index < 32 := by
    rcases valid with rfl | rfl | rfl <;> decide
  cases add
  · change ((a + majority b c d + (word - delta) + 0x5a827999).rotateLeft 3).getLsbD
        (index + 3) =
        !((a + majority b c d + word + 0x5a827999).rotateLeft 3).getLsbD
          (index + 3)
    rw [shiftedSub, rotate3_selected_bit _ index valid,
      rotate3_selected_bit _ index valid]
    exact Cryptopals.MD4B5BitCorrection55.sub_isolated_bit_flips
      preimage delta index within lowZero set
  · change ((a + majority b c d + (word + delta) + 0x5a827999).rotateLeft 3).getLsbD
        (index + 3) =
        !((a + majority b c d + word + 0x5a827999).rotateLeft 3).getLsbD
          (index + 3)
    rw [shiftedAdd, rotate3_selected_bit _ index valid,
      rotate3_selected_bit _ index valid]
    exact Cryptopals.MD4B5BitCorrection55.add_isolated_bit_flips
      preimage delta index within lowZero set

theorem signed_candidate_flips_a6_bit (block : Block) (bit : BitVec 5)
    (valid : bit = 25#5 ∨ bit = 26#5 ∨ bit = 28#5)
    (shield : (firstRoundPrefix Cryptopals.MD4.initial block 4)[1].getLsbD
      (bit + 7).toNat = true) :
    (secondPrefix
      (Cryptopals.MD4A6Correction55.naitoSignedA6Candidate block bit) 5)[1].getLsbD
        (bit.toNat + 3) =
      !(secondPrefix block 5)[1].getLsbD (bit.toNat + 3) := by
  have afterOutput :=
    Cryptopals.MD4A6Correction55.naito_signed_a6_output block bit shield
  have beforeOutput : (secondPrefix block 5)[1] =
      forwardSecond (secondPrefix block 4)[0] (secondPrefix block 4)[1]
        (secondPrefix block 4)[2] (secondPrefix block 4)[3] block[1] 3 := by
    change (Cryptopals.MD4.roundStep (secondPrefix block 4) 1 4 block)[1] = _
    simpa [inputWord, Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift] using
      second_round_step_output (secondPrefix block 4) block 4
  rw [afterOutput, beforeOutput]
  let prior := firstRoundPrefix Cryptopals.MD4.initial block 1
  let selected := (forwardFirst prior[0] prior[1] prior[2] prior[3]
    block[1] 7).getLsbD ((bit.toNat + 7) % 32)
  have selectedCases : selected = true ∨ selected = false := by
    cases selected <;> simp
  have indexValid : bit.toNat = 25 ∨ bit.toNat = 26 ∨ bit.toNat = 28 := by
    rcases valid with rfl | rfl | rfl <;> simp
  rcases selectedCases with selectedTrue | selectedFalse
  · have signed : Cryptopals.MD4A6Correction55.signedM1 block bit =
        block[1] - ((1 : Word) <<< bit.toNat) := by
      simp [Cryptopals.MD4A6Correction55.signedM1,
        Cryptopals.MD4A6Correction55.signedFirstWord, prior,
        selected, selectedTrue]
    rw [signed]
    exact forward_a6_signed_flips _ _ _ _ block[1] bit.toNat
      indexValid false
  · have signed : Cryptopals.MD4A6Correction55.signedM1 block bit =
        block[1] + ((1 : Word) <<< bit.toNat) := by
      simp [Cryptopals.MD4A6Correction55.signedM1,
        Cryptopals.MD4A6Correction55.signedFirstWord, prior,
        selected, selectedFalse]
    rw [signed]
    exact forward_a6_signed_flips _ _ _ _ block[1] bit.toNat
      indexValid true

private theorem bit_of_same_low_width (left right : Word)
    (width index : Nat) (within : index < width)
    (same : left.setWidth width = right.setWidth width) :
    left.getLsbD index = right.getLsbD index := by
  have bit := congrArg (fun word : BitVec width => word.getLsbD index) same
  simpa [BitVec.getLsbD_setWidth, within] using bit

private theorem signed_delta_preserves_lower (value : Word)
    (high lower : Nat)
    (positions : (high = 26 ∧ lower = 25) ∨
      (high = 28 ∧ (lower = 25 ∨ lower = 26)))
    (add : Bool) :
    (if add then value + ((1 : Word) <<< high)
      else value - ((1 : Word) <<< high)).getLsbD lower =
      value.getLsbD lower := by
  let delta : Word := (1 : Word) <<< high
  have within : lower < lower + 1 := by omega
  have zero : delta.setWidth (lower + 1) = 0 := by
    rcases positions with ⟨rfl, rfl⟩ | ⟨rfl, rfl | rfl⟩ <;>
      decide +kernel
  cases add
  · have negZero : (-delta).setWidth (lower + 1) = 0 := by
      rw [BitVec.setWidth_neg_of_le (by
        rcases positions with ⟨rfl, rfl⟩ | ⟨rfl, rfl | rfl⟩ <;>
          decide), zero]
      simp
    have low := BitVec.setWidth_add value (-delta)
      (i := lower + 1) (by
        rcases positions with ⟨rfl, rfl⟩ | ⟨rfl, rfl | rfl⟩ <;>
          decide)
    simp only [negZero, add_zero] at low
    simpa [delta, sub_eq_add_neg] using
      bit_of_same_low_width _ _ (lower + 1) lower within low
  · have low := BitVec.setWidth_add value delta
      (i := lower + 1) (by
        rcases positions with ⟨rfl, rfl⟩ | ⟨rfl, rfl | rfl⟩ <;>
          decide)
    simp only [zero, add_zero] at low
    exact bit_of_same_low_width _ _ (lower + 1) lower within low

theorem forward_a6_signed_preserves_lower (a b c d word : Word)
    (high lower : Nat)
    (positions : (high = 26 ∧ lower = 25) ∨
      (high = 28 ∧ (lower = 25 ∨ lower = 26)))
    (add : Bool) :
    (forwardSecond a b c d
      (if add then word + ((1 : Word) <<< high)
        else word - ((1 : Word) <<< high)) 3).getLsbD (lower + 3) =
      (forwardSecond a b c d word 3).getLsbD (lower + 3) := by
  let delta : Word := (1 : Word) <<< high
  let preimage := a + majority b c d + word + 0x5a827999
  have shiftedAdd :
      a + majority b c d + (word + delta) + 0x5a827999 =
        preimage + delta := by
    simp [preimage, add_assoc, add_comm, add_left_comm]
  have shiftedSub :
      a + majority b c d + (word - delta) + 0x5a827999 =
        preimage - delta := by
    simp [preimage, sub_eq_add_neg, add_assoc, add_comm, add_left_comm]
  have lowerValid : lower = 25 ∨ lower = 26 ∨ lower = 28 := by
    rcases positions with ⟨_, rfl⟩ | ⟨_, rfl | rfl⟩ <;> simp
  cases add
  · change ((a + majority b c d + (word - delta) + 0x5a827999).rotateLeft 3).getLsbD
        (lower + 3) =
      ((a + majority b c d + word + 0x5a827999).rotateLeft 3).getLsbD
        (lower + 3)
    rw [shiftedSub, rotate3_selected_bit _ lower lowerValid,
      rotate3_selected_bit _ lower lowerValid]
    exact signed_delta_preserves_lower preimage high lower positions false
  · change ((a + majority b c d + (word + delta) + 0x5a827999).rotateLeft 3).getLsbD
        (lower + 3) =
      ((a + majority b c d + word + 0x5a827999).rotateLeft 3).getLsbD
        (lower + 3)
    rw [shiftedAdd, rotate3_selected_bit _ lower lowerValid,
      rotate3_selected_bit _ lower lowerValid]
    exact signed_delta_preserves_lower preimage high lower positions true

private theorem signed_m1_is_isolated_delta (block : Block) (bit : BitVec 5) :
    ∃ add : Bool,
      Cryptopals.MD4A6Correction55.signedM1 block bit =
        if add then block[1] + ((1 : Word) <<< bit.toNat)
        else block[1] - ((1 : Word) <<< bit.toNat) := by
  let prior := firstRoundPrefix Cryptopals.MD4.initial block 1
  let selected := (forwardFirst prior[0] prior[1] prior[2] prior[3]
    block[1] 7).getLsbD ((bit.toNat + 7) % 32)
  cases h : selected
  · refine ⟨true, ?_⟩
    dsimp only [selected, prior] at h
    simp [Cryptopals.MD4A6Correction55.signedM1,
      Cryptopals.MD4A6Correction55.signedFirstWord, h]
  · refine ⟨false, ?_⟩
    dsimp only [selected, prior] at h
    simp [Cryptopals.MD4A6Correction55.signedM1,
      Cryptopals.MD4A6Correction55.signedFirstWord, h]

theorem signed_candidate_preserves_lower (block : Block) (bit : BitVec 5)
    (lower : Nat)
    (positions : (bit.toNat = 26 ∧ lower = 25) ∨
      (bit.toNat = 28 ∧ (lower = 25 ∨ lower = 26)))
    (shield : (firstRoundPrefix Cryptopals.MD4.initial block 4)[1].getLsbD
      (bit + 7).toNat = true) :
    (secondPrefix
      (Cryptopals.MD4A6Correction55.naitoSignedA6Candidate block bit) 5)[1].getLsbD
        (lower + 3) =
      (secondPrefix block 5)[1].getLsbD (lower + 3) := by
  have afterOutput :=
    Cryptopals.MD4A6Correction55.naito_signed_a6_output block bit shield
  have beforeOutput : (secondPrefix block 5)[1] =
      forwardSecond (secondPrefix block 4)[0] (secondPrefix block 4)[1]
        (secondPrefix block 4)[2] (secondPrefix block 4)[3] block[1] 3 := by
    change (Cryptopals.MD4.roundStep (secondPrefix block 4) 1 4 block)[1] = _
    simpa [inputWord, Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift] using
      second_round_step_output (secondPrefix block 4) block 4
  obtain ⟨add, signed⟩ := signed_m1_is_isolated_delta block bit
  rw [afterOutput, beforeOutput, signed]
  exact forward_a6_signed_preserves_lower _ _ _ _ block[1]
    bit.toNat lower positions add

end Cryptopals.MD4A6SignedBit55
