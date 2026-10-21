import MD4C5M6Fallback55

set_option autoImplicit false

namespace Cryptopals.MD4D5M1Correction55

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4SecondRound55
open Cryptopals.MD4B5BitCorrection55
open Cryptopals.MD4StateShift55
open Cryptopals.MD4C6Bit32Correction55

abbrev Word := BitVec 32

def mask : Word := (1 : Word) <<< 13

/-- The m1 update toggles d1 bit 13. Its sign determines the opposite
    compensating edit to m4 and m5. -/
def signedM1 (block : Vector Word 16) : Word :=
  Cryptopals.MD4A6Correction55.signedM1 block (6 : BitVec 5)

def compensatedWord (block : Vector Word 16) (word : Word) : Word :=
  if (firstRoundPrefix Cryptopals.MD4.initial block 2)[1].getLsbD 13 then
    word + mask
  else word - mask

def changed1 (block : Vector Word 16) : Vector Word 16 :=
  rewriteWord block ⟨0, by decide⟩ ⟨1, by decide⟩ (signedM1 block)

def changed4 (block : Vector Word 16) : Vector Word 16 :=
  rewriteWord (changed1 block) ⟨0, by decide⟩ ⟨4, by decide⟩
    (compensatedWord block block[4])

def correction (block : Vector Word 16) : Vector Word 16 :=
  rewriteWord (changed4 block) ⟨0, by decide⟩ ⟨5, by decide⟩
    (compensatedWord block block[5])

private theorem choose_second_xor_guard (b c d : Word)
    (zero : b &&& mask = 0) :
    choose b (c ^^^ mask) d = choose b c d := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro i hi
  have hz := congrArg (fun word : Word => word.getLsbD i) zero
  simp only [BitVec.getLsbD_and] at hz
  simp only [choose, BitVec.getLsbD_or, BitVec.getLsbD_and,
    BitVec.getLsbD_not, BitVec.getLsbD_xor]
  cases hb : b.getLsbD i <;> cases hc : c.getLsbD i <;>
    cases hd : d.getLsbD i <;> cases hm : mask.getLsbD i <;> simp_all

private theorem choose_third_xor_guard (b c d : Word)
    (zero : b &&& mask = 0) :
    choose b c (d ^^^ mask) = choose b c d ^^^ mask := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro i hi
  have hz := congrArg (fun word : Word => word.getLsbD i) zero
  simp only [BitVec.getLsbD_and] at hz
  simp only [choose, BitVec.getLsbD_or, BitVec.getLsbD_and,
    BitVec.getLsbD_not, BitVec.getLsbD_xor]
  cases hb : b.getLsbD i <;> cases hc : c.getLsbD i <;>
    cases hd : d.getLsbD i <;> cases hm : mask.getLsbD i <;> simp_all

private theorem choose_third_bit (b c d : Word)
    (zero : b &&& mask = 0) :
    (choose b c d).getLsbD 13 = d.getLsbD 13 := by
  have hz := congrArg (fun word : Word => word.getLsbD 13) zero
  simp only [BitVec.getLsbD_and] at hz
  have maskBit : mask.getLsbD 13 = true := by decide
  simp only [maskBit, Bool.and_true] at hz
  simp only [choose, BitVec.getLsbD_or, BitVec.getLsbD_and,
    BitVec.getLsbD_not, hz]
  simp

theorem c1_unchanged (c0 d1 a1 b0 m2 : Word)
    (branchesEqual : a1 &&& mask = b0 &&& mask) :
    forwardFirst c0 (d1 ^^^ mask) a1 b0 m2 11 =
      forwardFirst c0 d1 a1 b0 m2 11 := by
  unfold forwardFirst
  rw [choose_selector_xor_guard d1 a1 b0 mask branchesEqual]

theorem b1_unchanged (b0 c1 d1 a1 m3 : Word)
    (c1Zero : c1 &&& mask = 0) :
    forwardFirst b0 c1 (d1 ^^^ mask) a1 m3 19 =
      forwardFirst b0 c1 d1 a1 m3 19 := by
  unfold forwardFirst
  rw [choose_second_xor_guard c1 d1 a1 c1Zero]

private theorem signed_mask_toggle (value : Word) :
    value ^^^ mask =
      (if value.getLsbD 13 then value - mask else value + mask) := by
  simpa [mask] using
    (Cryptopals.MD4NaitoThird55.incremental_toggle_bit
      value (13 : BitVec 5)).symm

theorem a2_unchanged (a1 b1 c1 d1 m4 : Word)
    (b1Zero : b1 &&& mask = 0) :
    forwardFirst a1 b1 c1 (d1 ^^^ mask)
      (if d1.getLsbD 13 then m4 + mask else m4 - mask) 3 =
    forwardFirst a1 b1 c1 d1 m4 3 := by
  let term := choose b1 c1 d1
  have hbit : term.getLsbD 13 = d1.getLsbD 13 :=
    choose_third_bit b1 c1 d1 b1Zero
  have signed :
      (if d1.getLsbD 13 then term - mask else term + mask) =
        term ^^^ mask := by
    rw [← hbit]
    exact (signed_mask_toggle term).symm
  unfold forwardFirst
  rw [choose_third_xor_guard b1 c1 d1 b1Zero]
  rw [← signed]
  cases hd : d1.getLsbD 13 <;>
    simp [term, BitVec.sub_eq_add_neg,
      add_assoc, add_comm, add_left_comm]

theorem d2_unchanged (d1 a2 b1 c1 m5 : Word) :
    forwardFirst (d1 ^^^ mask) a2 b1 c1
      (if d1.getLsbD 13 then m5 + mask else m5 - mask) 7 =
    forwardFirst d1 a2 b1 c1 m5 7 := by
  rw [signed_mask_toggle d1]
  cases hd : d1.getLsbD 13 <;>
    simp [forwardFirst, BitVec.sub_eq_add_neg,
      add_assoc, add_comm, add_left_comm]

private theorem rotate_left_bit_5 (value : Word) :
    (value.rotateLeft 5).getLsbD 18 = value.getLsbD 13 := by
  simp

/-- Either compensation sign flips exactly d5's target bit, regardless of
    carries in the other 32-bit positions. -/
theorem forward_d5_signed_bit_flips (a b c d word : Word) (add : Bool) :
    (forwardSecond a b c d
      (if add then word + mask else word - mask) 5).getLsbD 18 =
    !(forwardSecond a b c d word 5).getLsbD 18 := by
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
  · change ((a + majority b c d + (word - mask) + 0x5a827999).rotateLeft 5).getLsbD 18 =
        !((a + majority b c d + word + 0x5a827999).rotateLeft 5).getLsbD 18
    rw [shiftedSub, rotate_left_bit_5, rotate_left_bit_5]
    exact sub_isolated_bit_flips preimage mask 13 (by decide) (by decide)
      (by decide)
  · change ((a + majority b c d + (word + mask) + 0x5a827999).rotateLeft 5).getLsbD 18 =
        !((a + majority b c d + word + 0x5a827999).rotateLeft 5).getLsbD 18
    rw [shiftedAdd, rotate_left_bit_5, rotate_left_bit_5]
    exact add_isolated_bit_flips preimage mask 13 (by decide) (by decide)
      (by decide)

theorem correction_word0 (block : Vector Word 16) :
    (correction block)[0] = block[0] := by
  simp [correction, changed4, changed1, rewriteWord,
    Cryptopals.MD4.wordIndex]

theorem correction_word1 (block : Vector Word 16) :
    (correction block)[1] = signedM1 block := by
  simp [correction, changed4, changed1, rewriteWord,
    Cryptopals.MD4.wordIndex]

theorem correction_word4 (block : Vector Word 16) :
    (correction block)[4] = compensatedWord block block[4] := by
  simp [correction, changed4, rewriteWord,
    Cryptopals.MD4.wordIndex]

theorem correction_word5 (block : Vector Word 16) :
    (correction block)[5] = compensatedWord block block[5] := by
  simp [correction, rewriteWord, Cryptopals.MD4.wordIndex]

theorem correction_other_word (block : Vector Word 16)
    (other : Fin 16) (different : other.val ≠ 1 ∧
      other.val ≠ 4 ∧ other.val ≠ 5) :
    (correction block)[other.val] = block[other.val] := by
  calc
    (correction block)[other.val] = (changed4 block)[other.val] :=
      rewrite_preserves_other_word _ _ _ _ other
        (by simpa [correction, Cryptopals.MD4.wordIndex] using different.2.2.symm)
    _ = (changed1 block)[other.val] :=
      rewrite_preserves_other_word _ _ _ _ other
        (by simpa [changed4, Cryptopals.MD4.wordIndex] using different.2.1.symm)
    _ = block[other.val] :=
      rewrite_preserves_other_word _ _ _ _ other
        (by simpa [changed1, Cryptopals.MD4.wordIndex] using different.1.symm)

theorem correction_prefix1 (block : Vector Word 16) :
    firstRoundPrefix Cryptopals.MD4.initial (correction block) 1 =
      firstRoundPrefix Cryptopals.MD4.initial block 1 := by
  calc
    firstRoundPrefix Cryptopals.MD4.initial (correction block) 1 =
        firstRoundPrefix Cryptopals.MD4.initial (changed4 block) 1 :=
      prefix_rewrite_preserves_before _ _ ⟨5, by decide⟩ _ 1 (by decide)
    _ = firstRoundPrefix Cryptopals.MD4.initial (changed1 block) 1 :=
      prefix_rewrite_preserves_before _ _ ⟨4, by decide⟩ _ 1 (by decide)
    _ = firstRoundPrefix Cryptopals.MD4.initial block 1 :=
      prefix_rewrite_preserves_before _ _ ⟨1, by decide⟩ _ 1 (by decide)

/-- The signed m1 edit changes exactly d1 bit 13; later rewrites do not
    affect the d1 step. -/
theorem correction_d1_exact_bit (block : Vector Word 16) :
    (firstRoundPrefix Cryptopals.MD4.initial (correction block) 2)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block 2)[1] ^^^ mask := by
  let before := firstRoundPrefix Cryptopals.MD4.initial block 1
  have changedOutput :
      (firstRoundPrefix Cryptopals.MD4.initial (correction block) 2)[1] =
        forwardFirst before[0] before[1] before[2] before[3]
          (signedM1 block) 7 := by
    change (Cryptopals.MD4.roundStep
      (firstRoundPrefix Cryptopals.MD4.initial (correction block) 1)
      0 1 (correction block))[1] = _
    rw [correction_prefix1, first_round_step_output]
    rw [show inputWord (correction block) 0 1 =
      (correction block)[1] by
        simp [inputWord, Cryptopals.MD4.wordIndex], correction_word1]
    rfl
  have originalOutput :
      (firstRoundPrefix Cryptopals.MD4.initial block 2)[1] =
        forwardFirst before[0] before[1] before[2] before[3]
          block[1] 7 := by
    change (Cryptopals.MD4.roundStep before 0 1 block)[1] = _
    rw [first_round_step_output]
    simp [inputWord, Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift]
  rw [changedOutput, originalOutput]
  simpa [signedM1, mask] using
    Cryptopals.MD4A6Correction55.signed_m1_toggles_one_d1_bit
      block (6 : BitVec 5)

theorem correction_c1_replayed (block : Vector Word 16)
    (guard : (firstRoundPrefix Cryptopals.MD4.initial block 1)[1] &&& mask =
      Cryptopals.MD4.initial[1] &&& mask) :
    (firstRoundPrefix Cryptopals.MD4.initial (correction block) 3)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block 3)[1] := by
  let before := firstRoundPrefix Cryptopals.MD4.initial block 1
  let d1 := (firstRoundPrefix Cryptopals.MD4.initial block 2)[1]
  have newState :
      firstRoundPrefix Cryptopals.MD4.initial (correction block) 2 =
        shiftState before (d1 ^^^ mask) := by
    rw [first_prefix_succ_is_shift Cryptopals.MD4.initial (correction block) 1,
      correction_prefix1, correction_d1_exact_bit]
  have oldState : firstRoundPrefix Cryptopals.MD4.initial block 2 =
      shiftState before d1 :=
    first_prefix_succ_is_shift Cryptopals.MD4.initial block 1
  have word2 : (correction block)[2] = block[2] :=
    correction_other_word block ⟨2, by decide⟩ (by decide)
  change (Cryptopals.MD4.roundStep
    (firstRoundPrefix Cryptopals.MD4.initial (correction block) 2)
    0 2 (correction block))[1] =
    (Cryptopals.MD4.roundStep
      (firstRoundPrefix Cryptopals.MD4.initial block 2)
      0 2 block)[1]
  rw [first_round_step_output, first_round_step_output,
    newState, oldState]
  rw [first_round_read (correction block) 2 (by decide),
    first_round_read block 2 (by decide), word2]
  have branches : before[1] &&& mask = before[2] &&& mask := by
    simpa [before, firstRoundPrefix, Cryptopals.MD4.roundStep] using guard
  simpa [shiftState, Cryptopals.MD4.shift] using
    c1_unchanged before[3] d1 before[1] before[2] block[2] branches

theorem correction_b1_replayed (block : Vector Word 16)
    (a1Guard : (firstRoundPrefix Cryptopals.MD4.initial block 1)[1] &&& mask =
      Cryptopals.MD4.initial[1] &&& mask)
    (c1Guard : (firstRoundPrefix Cryptopals.MD4.initial block 3)[1] &&& mask = 0) :
    (firstRoundPrefix Cryptopals.MD4.initial (correction block) 4)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block 4)[1] := by
  let before := firstRoundPrefix Cryptopals.MD4.initial block 1
  let d1 := (firstRoundPrefix Cryptopals.MD4.initial block 2)[1]
  let c1 := (firstRoundPrefix Cryptopals.MD4.initial block 3)[1]
  have newState2 :
      firstRoundPrefix Cryptopals.MD4.initial (correction block) 2 =
        shiftState before (d1 ^^^ mask) := by
    rw [first_prefix_succ_is_shift Cryptopals.MD4.initial (correction block) 1,
      correction_prefix1, correction_d1_exact_bit]
  have oldState2 : firstRoundPrefix Cryptopals.MD4.initial block 2 =
      shiftState before d1 :=
    first_prefix_succ_is_shift Cryptopals.MD4.initial block 1
  have newState3 :
      firstRoundPrefix Cryptopals.MD4.initial (correction block) 3 =
        shiftState (shiftState before (d1 ^^^ mask)) c1 := by
    rw [first_prefix_succ_is_shift Cryptopals.MD4.initial (correction block) 2,
      correction_c1_replayed block a1Guard, newState2]
  have oldState3 : firstRoundPrefix Cryptopals.MD4.initial block 3 =
      shiftState (shiftState before d1) c1 := by
    rw [first_prefix_succ_is_shift Cryptopals.MD4.initial block 2, oldState2]
  have word3 : (correction block)[3] = block[3] :=
    correction_other_word block ⟨3, by decide⟩ (by decide)
  change (Cryptopals.MD4.roundStep
    (firstRoundPrefix Cryptopals.MD4.initial (correction block) 3)
    0 3 (correction block))[1] =
    (Cryptopals.MD4.roundStep
      (firstRoundPrefix Cryptopals.MD4.initial block 3)
      0 3 block)[1]
  rw [first_round_step_output, first_round_step_output,
    newState3, oldState3]
  rw [first_round_read (correction block) 3 (by decide),
    first_round_read block 3 (by decide), word3]
  simpa [shiftState, Cryptopals.MD4.shift] using
    b1_unchanged before[2] c1 d1 before[1] block[3] c1Guard

theorem correction_a2_replayed (block : Vector Word 16)
    (a1Guard : (firstRoundPrefix Cryptopals.MD4.initial block 1)[1] &&& mask =
      Cryptopals.MD4.initial[1] &&& mask)
    (c1Guard : (firstRoundPrefix Cryptopals.MD4.initial block 3)[1] &&& mask = 0)
    (b1Guard : (firstRoundPrefix Cryptopals.MD4.initial block 4)[1] &&& mask = 0) :
    (firstRoundPrefix Cryptopals.MD4.initial (correction block) 5)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block 5)[1] := by
  let before := firstRoundPrefix Cryptopals.MD4.initial block 1
  let d1 := (firstRoundPrefix Cryptopals.MD4.initial block 2)[1]
  let c1 := (firstRoundPrefix Cryptopals.MD4.initial block 3)[1]
  let b1 := (firstRoundPrefix Cryptopals.MD4.initial block 4)[1]
  have newState2 :
      firstRoundPrefix Cryptopals.MD4.initial (correction block) 2 =
        shiftState before (d1 ^^^ mask) := by
    rw [first_prefix_succ_is_shift Cryptopals.MD4.initial (correction block) 1,
      correction_prefix1, correction_d1_exact_bit]
  have oldState2 : firstRoundPrefix Cryptopals.MD4.initial block 2 =
      shiftState before d1 :=
    first_prefix_succ_is_shift Cryptopals.MD4.initial block 1
  have newState3 :
      firstRoundPrefix Cryptopals.MD4.initial (correction block) 3 =
        shiftState (shiftState before (d1 ^^^ mask)) c1 := by
    rw [first_prefix_succ_is_shift Cryptopals.MD4.initial (correction block) 2,
      correction_c1_replayed block a1Guard, newState2]
  have oldState3 : firstRoundPrefix Cryptopals.MD4.initial block 3 =
      shiftState (shiftState before d1) c1 := by
    rw [first_prefix_succ_is_shift Cryptopals.MD4.initial block 2, oldState2]
  have newState4 :
      firstRoundPrefix Cryptopals.MD4.initial (correction block) 4 =
        shiftState (shiftState (shiftState before (d1 ^^^ mask)) c1) b1 := by
    rw [first_prefix_succ_is_shift Cryptopals.MD4.initial (correction block) 3,
      correction_b1_replayed block a1Guard c1Guard, newState3]
  have oldState4 : firstRoundPrefix Cryptopals.MD4.initial block 4 =
      shiftState (shiftState (shiftState before d1) c1) b1 := by
    rw [first_prefix_succ_is_shift Cryptopals.MD4.initial block 3, oldState3]
  change (Cryptopals.MD4.roundStep
    (firstRoundPrefix Cryptopals.MD4.initial (correction block) 4)
    0 4 (correction block))[1] =
    (Cryptopals.MD4.roundStep
      (firstRoundPrefix Cryptopals.MD4.initial block 4)
      0 4 block)[1]
  rw [first_round_step_output, first_round_step_output,
    newState4, oldState4]
  rw [first_round_read (correction block) 4 (by decide),
    first_round_read block 4 (by decide), correction_word4]
  simpa [shiftState, Cryptopals.MD4.shift, compensatedWord, d1] using
    a2_unchanged before[1] b1 c1 d1 block[4] b1Guard

theorem correction_d2_replayed (block : Vector Word 16)
    (a1Guard : (firstRoundPrefix Cryptopals.MD4.initial block 1)[1] &&& mask =
      Cryptopals.MD4.initial[1] &&& mask)
    (c1Guard : (firstRoundPrefix Cryptopals.MD4.initial block 3)[1] &&& mask = 0)
    (b1Guard : (firstRoundPrefix Cryptopals.MD4.initial block 4)[1] &&& mask = 0) :
    (firstRoundPrefix Cryptopals.MD4.initial (correction block) 6)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block 6)[1] := by
  let before := firstRoundPrefix Cryptopals.MD4.initial block 1
  let d1 := (firstRoundPrefix Cryptopals.MD4.initial block 2)[1]
  let c1 := (firstRoundPrefix Cryptopals.MD4.initial block 3)[1]
  let b1 := (firstRoundPrefix Cryptopals.MD4.initial block 4)[1]
  let a2 := (firstRoundPrefix Cryptopals.MD4.initial block 5)[1]
  have newState2 :
      firstRoundPrefix Cryptopals.MD4.initial (correction block) 2 =
        shiftState before (d1 ^^^ mask) := by
    rw [first_prefix_succ_is_shift Cryptopals.MD4.initial (correction block) 1,
      correction_prefix1, correction_d1_exact_bit]
  have oldState2 : firstRoundPrefix Cryptopals.MD4.initial block 2 =
      shiftState before d1 :=
    first_prefix_succ_is_shift Cryptopals.MD4.initial block 1
  have newState3 :
      firstRoundPrefix Cryptopals.MD4.initial (correction block) 3 =
        shiftState (shiftState before (d1 ^^^ mask)) c1 := by
    rw [first_prefix_succ_is_shift Cryptopals.MD4.initial (correction block) 2,
      correction_c1_replayed block a1Guard, newState2]
  have oldState3 : firstRoundPrefix Cryptopals.MD4.initial block 3 =
      shiftState (shiftState before d1) c1 := by
    rw [first_prefix_succ_is_shift Cryptopals.MD4.initial block 2, oldState2]
  have newState4 :
      firstRoundPrefix Cryptopals.MD4.initial (correction block) 4 =
        shiftState (shiftState (shiftState before (d1 ^^^ mask)) c1) b1 := by
    rw [first_prefix_succ_is_shift Cryptopals.MD4.initial (correction block) 3,
      correction_b1_replayed block a1Guard c1Guard, newState3]
  have oldState4 : firstRoundPrefix Cryptopals.MD4.initial block 4 =
      shiftState (shiftState (shiftState before d1) c1) b1 := by
    rw [first_prefix_succ_is_shift Cryptopals.MD4.initial block 3, oldState3]
  have newState5 :
      firstRoundPrefix Cryptopals.MD4.initial (correction block) 5 =
        shiftState (shiftState (shiftState (shiftState before (d1 ^^^ mask)) c1) b1) a2 := by
    rw [first_prefix_succ_is_shift Cryptopals.MD4.initial (correction block) 4,
      correction_a2_replayed block a1Guard c1Guard b1Guard, newState4]
  have oldState5 : firstRoundPrefix Cryptopals.MD4.initial block 5 =
      shiftState (shiftState (shiftState (shiftState before d1) c1) b1) a2 := by
    rw [first_prefix_succ_is_shift Cryptopals.MD4.initial block 4, oldState4]
  change (Cryptopals.MD4.roundStep
    (firstRoundPrefix Cryptopals.MD4.initial (correction block) 5)
    0 5 (correction block))[1] =
    (Cryptopals.MD4.roundStep
      (firstRoundPrefix Cryptopals.MD4.initial block 5)
      0 5 block)[1]
  rw [first_round_step_output, first_round_step_output,
    newState5, oldState5]
  rw [first_round_read (correction block) 5 (by decide),
    first_round_read block 5 (by decide), correction_word5]
  simpa [shiftState, Cryptopals.MD4.shift, compensatedWord, d1] using
    d2_unchanged d1 a2 b1 c1 block[5]

theorem correction_preserves_a5 (block : Vector Word 16)
    (rejoins : firstRoundPrefix Cryptopals.MD4.initial (correction block) 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16) :
    secondPrefix (correction block) 1 = secondPrefix block 1 := by
  apply second_prefix_eq_of_same_first_and_words _ _ 1 rejoins
  intro step earlier
  have hstep : step = 0 := by omega
  subst step
  simpa [inputWord, Cryptopals.MD4.wordIndex] using correction_word0 block

theorem correction_d5_output (block : Vector Word 16)
    (rejoins : firstRoundPrefix Cryptopals.MD4.initial (correction block) 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16) :
    (secondPrefix (correction block) 2)[1] =
      forwardSecond (secondPrefix block 1)[0]
        (secondPrefix block 1)[1] (secondPrefix block 1)[2]
        (secondPrefix block 1)[3]
        (compensatedWord block block[4]) 5 := by
  change (Cryptopals.MD4.roundStep
    (secondPrefix (correction block) 1) 1 1 (correction block))[1] = _
  rw [correction_preserves_a5 block rejoins, second_round_step_output]
  rw [show inputWord (correction block) 1 1 =
    (correction block)[4] by
      simp [inputWord, Cryptopals.MD4.wordIndex], correction_word4]
  simp [Cryptopals.MD4.shift]

theorem correction_d5_bit_flips (block : Vector Word 16)
    (rejoins : firstRoundPrefix Cryptopals.MD4.initial (correction block) 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16) :
    (secondPrefix (correction block) 2)[1].getLsbD 18 =
      !(secondPrefix block 2)[1].getLsbD 18 := by
  rw [correction_d5_output block rejoins]
  have originalOutput :
      (secondPrefix block 2)[1] =
      forwardSecond (secondPrefix block 1)[0]
        (secondPrefix block 1)[1] (secondPrefix block 1)[2]
        (secondPrefix block 1)[3] block[4] 5 := by
    change (Cryptopals.MD4.roundStep
      (secondPrefix block 1) 1 1 block)[1] = _
    rw [second_round_step_output]
    simp [inputWord, Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift]
  rw [originalOutput]
  simpa [compensatedWord] using forward_d5_signed_bit_flips
    (secondPrefix block 1)[0] (secondPrefix block 1)[1]
    (secondPrefix block 1)[2] (secondPrefix block 1)[3]
    block[4]
    ((firstRoundPrefix Cryptopals.MD4.initial block 2)[1].getLsbD 13)

theorem correction_meets_d5_bit18 (block : Vector Word 16)
    (rejoins : firstRoundPrefix Cryptopals.MD4.initial (correction block) 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16)
    (bad : (secondPrefix block 2)[1].getLsbD 18 ≠
      (secondPrefix block 1)[1].getLsbD 18) :
    (secondPrefix (correction block) 2)[1].getLsbD 18 =
      (secondPrefix (correction block) 1)[1].getLsbD 18 := by
  have ha5 := correction_preserves_a5 block rejoins
  have flip := correction_d5_bit_flips block rejoins
  rw [flip, ha5]
  cases hd : (secondPrefix block 2)[1].getLsbD 18 <;>
    cases ha : (secondPrefix block 1)[1].getLsbD 18 <;> simp_all

/-- These are precisely the c1, b1, a2, and d2 replay checks in the
    production correction. They determine the full register state at step 6. -/
def replayed (block : Vector Word 16) : Prop :=
  (firstRoundPrefix Cryptopals.MD4.initial (correction block) 3)[1] =
    (firstRoundPrefix Cryptopals.MD4.initial block 3)[1] ∧
  (firstRoundPrefix Cryptopals.MD4.initial (correction block) 4)[1] =
    (firstRoundPrefix Cryptopals.MD4.initial block 4)[1] ∧
  (firstRoundPrefix Cryptopals.MD4.initial (correction block) 5)[1] =
    (firstRoundPrefix Cryptopals.MD4.initial block 5)[1] ∧
  (firstRoundPrefix Cryptopals.MD4.initial (correction block) 6)[1] =
    (firstRoundPrefix Cryptopals.MD4.initial block 6)[1]

/-- Exactly the three selector shields checked by both production routes. -/
def selectorGuards (block : Vector Word 16) : Prop :=
  (firstRoundPrefix Cryptopals.MD4.initial block 1)[1] &&& mask =
    Cryptopals.MD4.initial[1] &&& mask ∧
  (firstRoundPrefix Cryptopals.MD4.initial block 3)[1] &&& mask = 0 ∧
  (firstRoundPrefix Cryptopals.MD4.initial block 4)[1] &&& mask = 0

theorem selector_guards_imply_replayed (block : Vector Word 16)
    (guards : selectorGuards block) : replayed block := by
  rcases guards with ⟨a1Guard, c1Guard, b1Guard⟩
  exact ⟨correction_c1_replayed block a1Guard,
    correction_b1_replayed block a1Guard c1Guard,
    correction_a2_replayed block a1Guard c1Guard b1Guard,
    correction_d2_replayed block a1Guard c1Guard b1Guard⟩

theorem correction_rejoins_first_round (block : Vector Word 16)
    (checks : replayed block) :
    firstRoundPrefix Cryptopals.MD4.initial (correction block) 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16 := by
  rcases checks with ⟨hc1, hb1, ha2, hd2⟩
  have joined := first_four_rejoin Cryptopals.MD4.initial
    (correction block) block 2 hc1 hb1 ha2 hd2
  simpa using first_round_rejoin_continues_from
    Cryptopals.MD4.initial (correction block) block 6 10
    (by omega) joined (fun step later =>
      correction_other_word block step (by omega))

theorem correction_rejoins_first_round_of_guards (block : Vector Word 16)
    (guards : selectorGuards block) :
    firstRoundPrefix Cryptopals.MD4.initial (correction block) 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16 :=
  correction_rejoins_first_round block
    (selector_guards_imply_replayed block guards)

/-- The production replay loop checks every first-round output except d1,
    whose single-bit change is checked separately. The three guards suffice
    for the entire loop, including the untouched suffix. -/
theorem correction_replays_other_first_round_outputs
    (block : Vector Word 16) (guards : selectorGuards block)
    (step : Fin 16) (other : step.val ≠ 1) :
    (firstRoundPrefix Cryptopals.MD4.initial (correction block)
      (step.val + 1))[1] =
    (firstRoundPrefix Cryptopals.MD4.initial block (step.val + 1))[1] := by
  rcases selector_guards_imply_replayed block guards with ⟨hc1, hb1, ha2, hd2⟩
  by_cases first : step.val = 0
  · simpa [first] using congrArg (fun state : Cryptopals.MD4.State => state[1])
      (correction_prefix1 block)
  by_cases third : step.val = 2
  · simpa [third] using hc1
  by_cases fourth : step.val = 3
  · simpa [fourth] using hb1
  by_cases fifth : step.val = 4
  · simpa [fifth] using ha2
  by_cases sixth : step.val = 5
  · simpa [sixth] using hd2
  have joined := first_four_rejoin Cryptopals.MD4.initial
    (correction block) block 2 hc1 hb1 ha2 hd2
  have suffix := first_round_rejoin_continues_from
    Cryptopals.MD4.initial (correction block) block 6
    (step.val + 1 - 6) (by omega) (by simpa using joined)
    (fun later within => correction_other_word block later (by omega))
  have count : 6 + (step.val + 1 - 6) = step.val + 1 := by omega
  rw [count] at suffix
  exact congrArg (fun state : Cryptopals.MD4.State => state[1]) suffix

theorem correction_meets_d5_bit18_if_replayed (block : Vector Word 16)
    (checks : replayed block)
    (bad : (secondPrefix block 2)[1].getLsbD 18 ≠
      (secondPrefix block 1)[1].getLsbD 18) :
    (secondPrefix (correction block) 2)[1].getLsbD 18 =
      (secondPrefix (correction block) 1)[1].getLsbD 18 :=
  correction_meets_d5_bit18 block
    (correction_rejoins_first_round block checks) bad

theorem correction_meets_d5_bit18_of_guards (block : Vector Word 16)
    (guards : selectorGuards block)
    (bad : (secondPrefix block 2)[1].getLsbD 18 ≠
      (secondPrefix block 1)[1].getLsbD 18) :
    (secondPrefix (correction block) 2)[1].getLsbD 18 =
      (secondPrefix (correction block) 1)[1].getLsbD 18 :=
  correction_meets_d5_bit18 block
    (correction_rejoins_first_round_of_guards block guards) bad

def fixtureAdd : Vector Word 16 :=
  ⟨#[0xbe2b4cf9, 0x06821e01, 0x7414551a, 0xc9db5db1,
     0x49915708, 0x30c469dc, 0x9e81bd40, 0xe1d08369,
     0x07f0e987, 0x2d8e93a2, 0xcc49c842, 0x076b31ec,
     0x830f39b0, 0x896e9742, 0xbf69627f, 0xe921d57e], by rfl⟩

def fixtureSubtract : Vector Word 16 :=
  ⟨#[0xc876841b, 0x5cf1b651, 0x8c443256, 0x9faba646,
     0x34bfad1b, 0x48a659f2, 0xd1e2df00, 0x6dab1dc3,
     0x5d601a45, 0xa2db6922, 0x182421f4, 0x6f7cbcc8,
     0xfc76ebdc, 0xd88c27bd, 0xa5879430, 0x853b87c5], by rfl⟩

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem fixture_add_guards :
    (firstRoundPrefix Cryptopals.MD4.initial fixtureAdd 2)[1].getLsbD 13 = false ∧
    (firstRoundPrefix Cryptopals.MD4.initial fixtureAdd 1)[1] &&& mask =
      Cryptopals.MD4.initial[1] &&& mask ∧
    (firstRoundPrefix Cryptopals.MD4.initial fixtureAdd 3)[1] &&& mask = 0 ∧
    (firstRoundPrefix Cryptopals.MD4.initial fixtureAdd 4)[1] &&& mask = 0 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem fixture_subtract_guards :
    (firstRoundPrefix Cryptopals.MD4.initial fixtureSubtract 2)[1].getLsbD 13 = true ∧
    (firstRoundPrefix Cryptopals.MD4.initial fixtureSubtract 1)[1] &&& mask =
      Cryptopals.MD4.initial[1] &&& mask ∧
    (firstRoundPrefix Cryptopals.MD4.initial fixtureSubtract 3)[1] &&& mask = 0 ∧
    (firstRoundPrefix Cryptopals.MD4.initial fixtureSubtract 4)[1] &&& mask = 0 := by
  decide +kernel

theorem fixture_add_replayed : replayed fixtureAdd := by
  exact selector_guards_imply_replayed fixtureAdd
    (by simpa [selectorGuards] using fixture_add_guards.2)

theorem fixture_subtract_replayed : replayed fixtureSubtract := by
  exact selector_guards_imply_replayed fixtureSubtract
    (by simpa [selectorGuards] using fixture_subtract_guards.2)

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem fixture_add_bad_bit :
    (secondPrefix fixtureAdd 2)[1].getLsbD 18 ≠
      (secondPrefix fixtureAdd 1)[1].getLsbD 18 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem fixture_subtract_bad_bit :
    (secondPrefix fixtureSubtract 2)[1].getLsbD 18 ≠
      (secondPrefix fixtureSubtract 1)[1].getLsbD 18 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem fixture_add_exact_correction :
    correction fixtureAdd =
      (⟨#[0xbe2b4cf9, 0x06821e41, 0x7414551a, 0xc9db5db1,
          0x49913708, 0x30c449dc, 0x9e81bd40, 0xe1d08369,
          0x07f0e987, 0x2d8e93a2, 0xcc49c842, 0x076b31ec,
          0x830f39b0, 0x896e9742, 0xbf69627f, 0xe921d57e],
        by rfl⟩ : Vector Word 16) := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem fixture_subtract_exact_correction :
    correction fixtureSubtract =
      (⟨#[0xc876841b, 0x5cf1b611, 0x8c443256, 0x9faba646,
          0x34bfcd1b, 0x48a679f2, 0xd1e2df00, 0x6dab1dc3,
          0x5d601a45, 0xa2db6922, 0x182421f4, 0x6f7cbcc8,
          0xfc76ebdc, 0xd88c27bd, 0xa5879430, 0x853b87c5],
        by rfl⟩ : Vector Word 16) := by
  decide +kernel

theorem fixture_add_corrected :
    (secondPrefix (correction fixtureAdd) 2)[1].getLsbD 18 =
      (secondPrefix (correction fixtureAdd) 1)[1].getLsbD 18 :=
  correction_meets_d5_bit18_if_replayed fixtureAdd
    fixture_add_replayed fixture_add_bad_bit

theorem fixture_subtract_corrected :
    (secondPrefix (correction fixtureSubtract) 2)[1].getLsbD 18 =
      (secondPrefix (correction fixtureSubtract) 1)[1].getLsbD 18 :=
  correction_meets_d5_bit18_if_replayed fixtureSubtract
    fixture_subtract_replayed fixture_subtract_bad_bit

end Cryptopals.MD4D5M1Correction55
