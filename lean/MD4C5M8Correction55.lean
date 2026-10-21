import MD4B5BitCorrection55
import MD4GeneralRepair55

set_option autoImplicit false

namespace Cryptopals.MD4C5M8Correction55

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4GeneralRepair55
open Cryptopals.MD4SecondRound55
open Cryptopals.MD4B5BitCorrection55

abbrev Word := BitVec 32

private theorem rotateLeft_xor_3 (x y : Word) :
    (x ^^^ y).rotateLeft 3 = x.rotateLeft 3 ^^^ y.rotateLeft 3 := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index within
  simp [BitVec.getLsbD_rotateLeft, BitVec.getLsbD_xor,
    Bool.and_xor_distrib_left]
  by_cases low : index < 3 <;> simp [low, within]

private theorem rotateLeft_onehot_3 (bit : BitVec 5) :
    (((1 : Word) <<< bit.toNat).rotateLeft 3) =
      ((1 : Word) <<< (bit + 3).toNat) := by
  decide +kernel +revert

private theorem rotateLeft_bit_3 (value : Word) (bit : BitVec 5) :
    (value.rotateLeft 3).getLsbD (bit + 3).toNat =
      value.getLsbD bit.toNat := by
  have bound : bit.toNat < 32 := bit.isLt
  have index : (bit + 3).toNat = (bit.toNat + 3) % 32 := by
    simp [BitVec.toNat_add]
  rw [index, BitVec.getLsbD_rotateLeft]
  norm_num
  by_cases low : (bit.toNat + 3) % 32 < 3
  · simp only [low, ↓reduceIte]
    have equal : 32 - 3 + (bit.toNat + 3) % 32 = bit.toNat := by omega
    rw [equal]
  · simp only [low, ↓reduceIte]
    have within : (bit.toNat + 3) % 32 < 32 := Nat.mod_lt _ (by omega)
    have equal : (bit.toNat + 3) % 32 - 3 = bit.toNat := by omega
    simp [within, equal]

/-- A signed edit at any rotation-three first-round operation changes exactly
    the selected output bit, including the modular wraparound case. -/
theorem signed_first_three_toggles_one_bit
    (before : Cryptopals.MD4.State) (word : Word) (bit : BitVec 5) :
    let output := forwardFirst before[0] before[1] before[2] before[3] word 3
    let delta : Word := (1 : Word) <<< bit.toNat
    forwardFirst before[0] before[1] before[2] before[3]
      (if output.getLsbD (bit + 3).toNat then word - delta else word + delta) 3 =
      output ^^^ ((1 : Word) <<< (bit + 3).toNat) := by
  let f := choose before[1] before[2] before[3]
  let s := before[0] + f + word
  let delta : Word := (1 : Word) <<< bit.toNat
  have selection := rotateLeft_bit_3 s bit
  have changeWord : before[0] + f +
      (if s.getLsbD bit.toNat then word - delta
        else word + delta) =
      (if s.getLsbD bit.toNat then s - delta else s + delta) := by
    split <;> simp [s, BitVec.sub_eq_add_neg, BitVec.add_assoc]
  change (before[0] + f +
      (if (s.rotateLeft 3).getLsbD (bit + 3).toNat then
        word - delta else word + delta)).rotateLeft 3 =
      s.rotateLeft 3 ^^^ ((1 : Word) <<< (bit + 3).toNat)
  rw [selection, changeWord,
    Cryptopals.MD4NaitoThird55.incremental_toggle_bit s bit,
    rotateLeft_xor_3, rotateLeft_onehot_3]

/-- The production sign choice flips exactly one a3 bit before the four
    following first-round words are inverted. -/
def signedM8 (block : Vector Word 16) (bit : BitVec 5) : Word :=
  let before := firstRoundPrefix Cryptopals.MD4.initial block 8
  let output := forwardFirst before[0] before[1] before[2] before[3]
    block[8] 3
  let delta : Word := (1 : Word) <<< bit.toNat
  if output.getLsbD (bit + 3).toNat then block[8] - delta
  else block[8] + delta

theorem signed_m8_toggles_one_a3_bit (block : Vector Word 16)
    (bit : BitVec 5) :
    let before := firstRoundPrefix Cryptopals.MD4.initial block 8
    forwardFirst before[0] before[1] before[2] before[3]
      (signedM8 block bit) 3 =
      forwardFirst before[0] before[1] before[2] before[3]
        block[8] 3 ^^^ ((1 : Word) <<< (bit + 3).toNat) := by
  exact signed_first_three_toggles_one_bit
    (firstRoundPrefix Cryptopals.MD4.initial block 8) block[8] bit

/-- The exact m8/m9/m10/m11/m12 production repair, expressed through the
    already-proved general four-word inverse algorithm. -/
def corrected (block : Vector Word 16) (bit : BitVec 5) :
    Vector Word 16 :=
  modifyAndRepair Cryptopals.MD4.initial block ⟨8, by decide⟩
    (signedM8 block bit)

theorem corrected_rejoins_first_round (block : Vector Word 16)
    (bit : BitVec 5) :
    firstRoundPrefix Cryptopals.MD4.initial (corrected block bit) 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16 := by
  exact modify_and_repair_preserves_later_first_round
    Cryptopals.MD4.initial block ⟨8, by decide⟩
    (signedM8 block bit) 16 (by decide)

theorem corrected_a3_exact_bit (block : Vector Word 16)
    (bit : BitVec 5) :
    (firstRoundPrefix Cryptopals.MD4.initial (corrected block bit) 9)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block 9)[1] ^^^
        ((1 : Word) <<< (bit + 3).toNat) := by
  let changed := rewriteWord block ⟨0, by decide⟩ ⟨8, by decide⟩
    (signedM8 block bit)
  have preserved :
      firstRoundPrefix Cryptopals.MD4.initial (corrected block bit) 9 =
        firstRoundPrefix Cryptopals.MD4.initial changed 9 := by
    exact repair_preserves_changed_step Cryptopals.MD4.initial changed
      ⟨8, by decide⟩
      (fun step => (firstRoundPrefix Cryptopals.MD4.initial block
        (step.val + 1))[1]) 4 (by decide)
  let before := firstRoundPrefix Cryptopals.MD4.initial block 8
  have sameBefore : firstRoundPrefix Cryptopals.MD4.initial changed 8 =
      before := prefix_rewrite_preserves_before Cryptopals.MD4.initial
        block ⟨8, by decide⟩ (signedM8 block bit) 8 (by decide)
  have changedOutput : (firstRoundPrefix Cryptopals.MD4.initial changed 9)[1] =
      forwardFirst before[0] before[1] before[2] before[3]
        (signedM8 block bit) 3 := by
    change (Cryptopals.MD4.roundStep
      (firstRoundPrefix Cryptopals.MD4.initial changed 8) 0 8 changed)[1] = _
    rw [sameBefore, first_round_step_output]
    have hword : inputWord changed 0 8 = signedM8 block bit :=
      input_word_after_rewrite block ⟨0, by decide⟩ ⟨8, by decide⟩
        (signedM8 block bit)
    rw [hword]
    rfl
  have originalOutput : (firstRoundPrefix Cryptopals.MD4.initial block 9)[1] =
      forwardFirst before[0] before[1] before[2] before[3] block[8] 3 := by
    change (Cryptopals.MD4.roundStep before 0 8 block)[1] = _
    rw [first_round_step_output]
    simp [Cryptopals.MD4.shift, first_round_read]
  rw [congrArg (fun state : Cryptopals.MD4.State => state[1]) preserved,
    changedOutput, originalOutput]
  exact signed_m8_toggles_one_a3_bit block bit

theorem corrected_preserves_early_prefix (block : Vector Word 16)
    (bit : BitVec 5) (count : Nat) (early : count ≤ 8) :
    firstRoundPrefix Cryptopals.MD4.initial (corrected block bit) count =
      firstRoundPrefix Cryptopals.MD4.initial block count := by
  let changed := rewriteWord block ⟨0, by decide⟩ ⟨8, by decide⟩
    (signedM8 block bit)
  have repairs : ∀ n ≤ 4,
      firstRoundPrefix Cryptopals.MD4.initial
        (repairFollowing Cryptopals.MD4.initial changed ⟨8, by decide⟩
          (fun step => (firstRoundPrefix Cryptopals.MD4.initial block
            (step.val + 1))[1]) n) count =
        firstRoundPrefix Cryptopals.MD4.initial changed count := by
    intro n bound
    induction n with
    | zero => rfl
    | succ n ih =>
        rw [repair_succ Cryptopals.MD4.initial changed
          ⟨8, by decide⟩ _ n (by omega)]
        rw [force_first_round_step_preserves_prefix _ _ _ _ count
          (by change count ≤ 8 + 1 + n; omega)]
        exact ih (by omega)
  change firstRoundPrefix Cryptopals.MD4.initial
    (repairFollowing Cryptopals.MD4.initial changed ⟨8, by decide⟩
      (fun step => (firstRoundPrefix Cryptopals.MD4.initial block
        (step.val + 1))[1]) 4) count = _
  rw [repairs 4 (by decide)]
  exact prefix_rewrite_preserves_before Cryptopals.MD4.initial block
    ⟨8, by decide⟩ (signedM8 block bit) count early

theorem corrected_replays_other_first_round_output (block : Vector Word 16)
    (bit : BitVec 5) (step : Fin 16) (other : step.val ≠ 8) :
    (firstRoundPrefix Cryptopals.MD4.initial (corrected block bit)
      (step.val + 1))[1] =
    (firstRoundPrefix Cryptopals.MD4.initial block (step.val + 1))[1] := by
  by_cases early : step.val < 8
  · rw [corrected_preserves_early_prefix block bit (step.val + 1) (by omega)]
  by_cases middle : step.val < 13
  · exact modify_and_repair_restores_next_four
      Cryptopals.MD4.initial block ⟨8, by decide⟩ (signedM8 block bit)
      step (by change 8 + 1 ≤ step.val ∧ step.val ≤ 8 + 4; omega)
  · exact congrArg (fun state : Cryptopals.MD4.State => state[1])
      (modify_and_repair_preserves_later_first_round
        Cryptopals.MD4.initial block ⟨8, by decide⟩ (signedM8 block bit)
        (step.val + 1) (by change 8 + 5 ≤ step.val + 1 ∧ step.val + 1 ≤ 16; omega))

private theorem rotateLeft_bit_9 (value : Word) (bit : BitVec 5) :
    (value.rotateLeft 9).getLsbD (bit + 9).toNat =
      value.getLsbD bit.toNat := by
  have bound : bit.toNat < 32 := bit.isLt
  have index : (bit + 9).toNat = (bit.toNat + 9) % 32 := by
    simp [BitVec.toNat_add]
  rw [index, BitVec.getLsbD_rotateLeft]
  norm_num
  by_cases low : (bit.toNat + 9) % 32 < 9
  · simp only [low, ↓reduceIte]
    have equal : 32 - 9 + (bit.toNat + 9) % 32 = bit.toNat := by omega
    rw [equal]
  · simp only [low, ↓reduceIte]
    have within : (bit.toNat + 9) % 32 < 32 := Nat.mod_lt _ (by omega)
    have equal : (bit.toNat + 9) % 32 - 9 = bit.toNat := by omega
    simp [within, equal]

private theorem onehot_low_zero (bit : BitVec 5) :
    (((1 : Word) <<< bit.toNat).toNat % 2 ^ bit.toNat) = 0 := by
  decide +kernel +revert

private theorem onehot_set (bit : BitVec 5) :
    ((1 : Word) <<< bit.toNat).getLsbD bit.toNat = true := by
  decide +kernel +revert

/-- Either sign of an isolated m8 bit change flips the matching c5 output
    bit, independent of carries in more-significant bits. -/
theorem forward_c5_signed_bit_flips (a b c d word : Word)
    (bit : BitVec 5) (add : Bool) :
    (forwardSecond a b c d
      (if add then word + ((1 : Word) <<< bit.toNat)
        else word - ((1 : Word) <<< bit.toNat)) 9).getLsbD
        (bit + 9).toNat =
      !(forwardSecond a b c d word 9).getLsbD (bit + 9).toNat := by
  let mask : Word := (1 : Word) <<< bit.toNat
  let preimage := a + majority b c d + word + 0x5a827999
  have shiftedAdd :
      a + majority b c d + (word + mask) + 0x5a827999 =
        preimage + mask := by
    simp [preimage, add_assoc, add_comm, add_left_comm]
  have shiftedSub :
      a + majority b c d + (word - mask) + 0x5a827999 =
        preimage - mask := by
    simp [preimage, sub_eq_add_neg, add_assoc, add_comm, add_left_comm]
  cases add
  · change ((a + majority b c d + (word - mask) + 0x5a827999).rotateLeft 9).getLsbD
        (bit + 9).toNat =
        !((a + majority b c d + word + 0x5a827999).rotateLeft 9).getLsbD
          (bit + 9).toNat
    rw [shiftedSub, rotateLeft_bit_9, rotateLeft_bit_9]
    exact sub_isolated_bit_flips preimage mask bit.toNat bit.isLt
      (onehot_low_zero bit) (onehot_set bit)
  · change ((a + majority b c d + (word + mask) + 0x5a827999).rotateLeft 9).getLsbD
        (bit + 9).toNat =
        !((a + majority b c d + word + 0x5a827999).rotateLeft 9).getLsbD
          (bit + 9).toNat
    rw [shiftedAdd, rotateLeft_bit_9, rotateLeft_bit_9]
    exact add_isolated_bit_flips preimage mask bit.toNat bit.isLt
      (onehot_low_zero bit) (onehot_set bit)

theorem corrected_preserves_through_d5 (block : Vector Word 16)
    (bit : BitVec 5) :
    secondPrefix (corrected block bit) 2 = secondPrefix block 2 := by
  apply second_prefix_eq_of_same_first_and_words _ _ 2
    (corrected_rejoins_first_round block bit)
  intro step earlier
  have cases : step = 0 ∨ step = 1 := by omega
  rcases cases with hstep | hstep
  · subst step
    have h := modify_and_repair_keeps_earlier_word
      Cryptopals.MD4.initial block ⟨8, by decide⟩ (signedM8 block bit)
      ⟨0, by decide⟩ (by decide)
    simpa [corrected, inputWord, Cryptopals.MD4.wordIndex] using h
  · subst step
    have h := modify_and_repair_keeps_earlier_word
      Cryptopals.MD4.initial block ⟨8, by decide⟩ (signedM8 block bit)
      ⟨4, by decide⟩ (by decide)
    simpa [corrected, inputWord, Cryptopals.MD4.wordIndex] using h

theorem corrected_c5_output (block : Vector Word 16)
    (bit : BitVec 5) :
    (secondPrefix (corrected block bit) 3)[1] =
      forwardSecond (secondPrefix block 2)[0]
        (secondPrefix block 2)[1] (secondPrefix block 2)[2]
        (secondPrefix block 2)[3] (signedM8 block bit) 9 := by
  change (Cryptopals.MD4.roundStep
    (secondPrefix (corrected block bit) 2) 1 2 (corrected block bit))[1] = _
  rw [corrected_preserves_through_d5, second_round_step_output]
  have hword : (corrected block bit)[8] = signedM8 block bit :=
    modify_and_repair_keeps_changed_word Cryptopals.MD4.initial
      block ⟨8, by decide⟩ (signedM8 block bit)
  rw [show inputWord (corrected block bit) 1 2 =
    (corrected block bit)[8] by simp [inputWord, Cryptopals.MD4.wordIndex], hword]
  simp [Cryptopals.MD4.shift]

theorem original_c5_output (block : Vector Word 16) :
    (secondPrefix block 3)[1] =
      forwardSecond (secondPrefix block 2)[0]
        (secondPrefix block 2)[1] (secondPrefix block 2)[2]
        (secondPrefix block 2)[3] block[8] 9 := by
  change (Cryptopals.MD4.roundStep (secondPrefix block 2) 1 2 block)[1] = _
  rw [second_round_step_output]
  simp [inputWord, Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift]

/-- The complete signed m8/m9/m10/m11/m12 repair flips the selected c5 bit
    for every starting block, while preserving the second round through d5. -/
theorem corrected_c5_bit_flips (block : Vector Word 16)
    (bit : BitVec 5) :
    (secondPrefix (corrected block bit) 3)[1].getLsbD (bit + 9).toNat =
      !(secondPrefix block 3)[1].getLsbD (bit + 9).toNat := by
  rw [corrected_c5_output, original_c5_output]
  let before := firstRoundPrefix Cryptopals.MD4.initial block 8
  let output := forwardFirst before[0] before[1] before[2]
    before[3] block[8] 3
  let mask : Word := (1 : Word) <<< bit.toNat
  have signedWord : signedM8 block bit =
      if output.getLsbD (bit + 3).toNat then block[8] - mask
      else block[8] + mask := rfl
  rw [signedWord]
  by_cases h : output.getLsbD (bit + 3).toNat = true
  · rw [h]
    exact forward_c5_signed_bit_flips
      (secondPrefix block 2)[0] (secondPrefix block 2)[1]
      (secondPrefix block 2)[2] (secondPrefix block 2)[3]
      block[8] bit false
  · have hf : output.getLsbD (bit + 3).toNat = false := by
      cases hb : output.getLsbD (bit + 3).toNat <;> simp_all
    rw [hf]
    exact forward_c5_signed_bit_flips
      (secondPrefix block 2)[0] (secondPrefix block 2)[1]
      (secondPrefix block 2)[2] (secondPrefix block 2)[3]
      block[8] bit true

theorem corrected_c5_bit29_flips (block : Vector Word 16) :
    (secondPrefix (corrected block (20 : BitVec 5)) 3)[1].getLsbD 29 =
      !(secondPrefix block 3)[1].getLsbD 29 := by
  simpa using corrected_c5_bit_flips block (20 : BitVec 5)

theorem corrected_c5_bit30_flips (block : Vector Word 16) :
    (secondPrefix (corrected block (21 : BitVec 5)) 3)[1].getLsbD 30 =
      !(secondPrefix block 3)[1].getLsbD 30 := by
  simpa using corrected_c5_bit_flips block (21 : BitVec 5)

theorem corrected_meets_c5_bit29 (block : Vector Word 16)
    (bad : (secondPrefix block 3)[1].getLsbD 29 ≠
      (secondPrefix block 2)[1].getLsbD 29) :
    (secondPrefix (corrected block (20 : BitVec 5)) 3)[1].getLsbD 29 =
      (secondPrefix (corrected block (20 : BitVec 5)) 2)[1].getLsbD 29 := by
  have hd5 := corrected_preserves_through_d5 block (20 : BitVec 5)
  have flip := corrected_c5_bit29_flips block
  rw [flip, hd5]
  cases hc : (secondPrefix block 3)[1].getLsbD 29 <;>
    cases hd : (secondPrefix block 2)[1].getLsbD 29 <;> simp_all

theorem corrected_meets_c5_bit30 (block : Vector Word 16)
    (bad : (secondPrefix block 3)[1].getLsbD 30 = false) :
    (secondPrefix (corrected block (21 : BitVec 5)) 3)[1].getLsbD 30 =
      true := by
  rw [corrected_c5_bit30_flips, bad]
  rfl

def preparedBit29 : Vector Word 16 :=
  corrected Cryptopals.MD4Path55.generatedBlock (20 : BitVec 5)

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prepared_bit29_exact_fixture :
    preparedBit29 =
      (⟨#[0x244f9d37, 0x6e4dfc60, 0x37b88fcb, 0xa08fbe5e,
          0x9776632d, 0x9e4a3caa, 0xc873a2c8, 0xc4b6925f,
          0x0a02cac8, 0x4be6d8d9, 0x05ab6d9b, 0x11a163ec,
          0xe2dca961, 0x2e6424af, 0x3086fc02, 0x806a171c],
        by decide⟩ : Vector Word 16) := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prepared_bit29_round_trip :
    corrected preparedBit29 (20 : BitVec 5) =
      Cryptopals.MD4Path55.generatedBlock := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem generated_bit30_exact_fixture :
    corrected Cryptopals.MD4Path55.generatedBlock (21 : BitVec 5) =
      (⟨#[0x244f9d37, 0x6e4dfc60, 0x37b88fcb, 0xa08fbe5e,
          0x9776632d, 0x9e4a3caa, 0xc873a2c8, 0xc4b6925f,
          0x09f2cac8, 0x4ce6d8d9, 0x062b6d9b, 0x11a163ec,
          0xe35ca961, 0x2e6424af, 0x3086fc02, 0x806a171c],
        by decide⟩ : Vector Word 16) := by
  decide +kernel

end Cryptopals.MD4C5M8Correction55
