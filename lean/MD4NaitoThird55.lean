import MD4ModificationCore
import MD4Path55Core
import MD4SecondRound55

set_option autoImplicit false

namespace Cryptopals.MD4NaitoThird55

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4StateShift55
abbrev Word := BitVec 32

/-- The 19 output-bit positions corresponding to Naito's free m11 input bits. -/
def freeB3Mask : Word := 0x41827fff

theorem free_mask_has_nineteen_bits :
    ((List.range 32).filter fun index => freeB3Mask.getLsbD index).length = 19 := by
  decide

set_option maxRecDepth 4096 in
set_option maxHeartbeats 0 in
theorem generated_free_mask_conditions :
    let block := Cryptopals.MD4Path55.generatedBlock
    let c3 := Cryptopals.MD4Path55.stepWord block 10
    let d3 := Cryptopals.MD4Path55.stepWord block 9
    let a4 := Cryptopals.MD4Path55.stepWord block 12
    let d4 := Cryptopals.MD4Path55.stepWord block 13
    freeB3Mask &&& c3 = freeB3Mask &&& d3 ∧
      freeB3Mask &&& a4 = 0 ∧
      freeB3Mask &&& d4 = freeB3Mask := by
  decide +kernel

/-- The three sufficient conditions are downward closed under submasks. -/
theorem free_conditions_for_submask
    (mask allowed c3 d3 a4 d4 : Word)
    (subset : mask &&& allowed = mask)
    (same : allowed &&& c3 = allowed &&& d3)
    (zero : allowed &&& a4 = 0)
    (ones : allowed &&& d4 = allowed) :
    mask &&& c3 = mask &&& d3 ∧
      mask &&& a4 = 0 ∧
      mask &&& d4 = mask := by
  constructor
  · apply BitVec.eq_of_getLsbD_eq_iff.mpr
    intro index within
    have subBit := congrArg (fun word : Word => word.getLsbD index) subset
    have sameBit := congrArg (fun word : Word => word.getLsbD index) same
    simp only [BitVec.getLsbD_and] at subBit sameBit ⊢
    cases hm : mask.getLsbD index <;> cases hf : allowed.getLsbD index <;>
      cases hc : c3.getLsbD index <;> cases hd : d3.getLsbD index <;> simp_all
  constructor
  · apply BitVec.eq_of_getLsbD_eq_iff.mpr
    intro index within
    have subBit := congrArg (fun word : Word => word.getLsbD index) subset
    have zeroBit := congrArg (fun word : Word => word.getLsbD index) zero
    simp only [BitVec.getLsbD_and] at subBit zeroBit ⊢
    simp at zeroBit
    cases hm : mask.getLsbD index <;> cases hf : allowed.getLsbD index <;>
      cases ha : a4.getLsbD index <;> simp_all
  · apply BitVec.eq_of_getLsbD_eq_iff.mpr
    intro index within
    have subBit := congrArg (fun word : Word => word.getLsbD index) subset
    have oneBit := congrArg (fun word : Word => word.getLsbD index) ones
    simp only [BitVec.getLsbD_and] at subBit oneBit ⊢
    cases hm : mask.getLsbD index <;> cases hf : allowed.getLsbD index <;>
      cases hd : d4.getLsbD index <;> simp_all

theorem generated_submask_conditions (mask : Word)
    (subset : mask &&& freeB3Mask = mask) :
    let block := Cryptopals.MD4Path55.generatedBlock
    let c3 := Cryptopals.MD4Path55.stepWord block 10
    let d3 := Cryptopals.MD4Path55.stepWord block 9
    let a4 := Cryptopals.MD4Path55.stepWord block 12
    let d4 := Cryptopals.MD4Path55.stepWord block 13
    mask &&& c3 = mask &&& d3 ∧
      mask &&& a4 = 0 ∧
      mask &&& d4 = mask := by
  have conditions := generated_free_mask_conditions
  dsimp at conditions ⊢
  exact free_conditions_for_submask mask freeB3Mask
    (Cryptopals.MD4Path55.stepWord Cryptopals.MD4Path55.generatedBlock 10)
    (Cryptopals.MD4Path55.stepWord Cryptopals.MD4Path55.generatedBlock 9)
    (Cryptopals.MD4Path55.stepWord Cryptopals.MD4Path55.generatedBlock 12)
    (Cryptopals.MD4Path55.stepWord Cryptopals.MD4Path55.generatedBlock 13)
    subset conditions.1 conditions.2.1 conditions.2.2

set_option maxRecDepth 4096 in
set_option maxHeartbeats 0 in
theorem generated_tail_step_equations :
    let block := Cryptopals.MD4Path55.generatedBlock
    let b2 := Cryptopals.MD4Path55.stepWord block 7
    let a3 := Cryptopals.MD4Path55.stepWord block 8
    let d3 := Cryptopals.MD4Path55.stepWord block 9
    let c3 := Cryptopals.MD4Path55.stepWord block 10
    let b3 := Cryptopals.MD4Path55.stepWord block 11
    let a4 := Cryptopals.MD4Path55.stepWord block 12
    let d4 := Cryptopals.MD4Path55.stepWord block 13
    let c4 := Cryptopals.MD4Path55.stepWord block 14
    forwardFirst b2 c3 d3 a3 block[11] 19 = b3 ∧
      forwardFirst a3 b3 c3 d3 block[12] 3 = a4 ∧
      forwardFirst d3 a4 b3 c3 block[13] 7 = d4 ∧
      forwardFirst c3 d4 a4 b3 block[14] 11 = c4 := by
  decide +kernel

/-- Naito Table 7: flipping only b3 bits selected by set bits of d4
    leaves the nonlinear input to the c4 step unchanged. -/
theorem selected_b3_bits_leave_f_unchanged (d4 a4 b3 mask : Word)
    (selected : mask &&& d4 = mask) :
    choose d4 a4 (b3 ^^^ mask) = choose d4 a4 b3 := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index within
  have selectedBit := congrArg (fun word : Word => word.getLsbD index) selected
  simp only [BitVec.getLsbD_and] at selectedBit
  simp only [choose, BitVec.getLsbD_or, BitVec.getLsbD_and,
    BitVec.getLsbD_xor, BitVec.getLsbD_not,
    show decide (index < 32) = true by simp [within], Bool.true_and]
  cases hd : d4.getLsbD index <;> cases hm : mask.getLsbD index <;>
    cases ha : a4.getLsbD index <;> cases hb : b3.getLsbD index <;> simp_all

/-- If c3 and d3 agree at every selected bit, changing those b3 bits
    leaves the nonlinear input of the a4 step unchanged. -/
theorem selected_b3_bits_leave_a4_f_unchanged (b3 c3 d3 mask : Word)
    (same : mask &&& c3 = mask &&& d3) :
    choose (b3 ^^^ mask) c3 d3 = choose b3 c3 d3 := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index within
  have sameBit := congrArg (fun word : Word => word.getLsbD index) same
  simp only [BitVec.getLsbD_and] at sameBit
  simp only [choose, BitVec.getLsbD_or, BitVec.getLsbD_and,
    BitVec.getLsbD_xor, BitVec.getLsbD_not,
    show decide (index < 32) = true by simp [within], Bool.true_and]
  cases hm : mask.getLsbD index <;> cases hc : c3.getLsbD index <;>
    cases hd : d3.getLsbD index <;> cases hb : b3.getLsbD index <;> simp_all

/-- If a4 is zero at every selected bit, changing those b3 bits
    leaves the nonlinear input of the d4 step unchanged. -/
theorem selected_b3_bits_leave_d4_f_unchanged (a4 b3 c3 mask : Word)
    (zero : mask &&& a4 = 0) :
    choose a4 (b3 ^^^ mask) c3 = choose a4 b3 c3 := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index within
  have zeroBit := congrArg (fun word : Word => word.getLsbD index) zero
  simp only [BitVec.getLsbD_and] at zeroBit
  simp at zeroBit
  simp only [choose, BitVec.getLsbD_or, BitVec.getLsbD_and,
    BitVec.getLsbD_xor, BitVec.getLsbD_not,
    show decide (index < 32) = true by simp [within], Bool.true_and]
  cases hm : mask.getLsbD index <;> cases ha : a4.getLsbD index <;>
    cases hc : c3.getLsbD index <;> cases hb : b3.getLsbD index <;> simp_all

theorem selected_b3_bits_preserve_a4 (a3 b3 c3 d3 m12 mask : Word)
    (same : mask &&& c3 = mask &&& d3) :
    forwardFirst a3 (b3 ^^^ mask) c3 d3 m12 3 =
      forwardFirst a3 b3 c3 d3 m12 3 := by
  simp only [forwardFirst, selected_b3_bits_leave_a4_f_unchanged b3 c3 d3 mask same]

theorem selected_b3_bits_preserve_d4 (d3 a4 b3 c3 m13 mask : Word)
    (zero : mask &&& a4 = 0) :
    forwardFirst d3 a4 (b3 ^^^ mask) c3 m13 7 =
      forwardFirst d3 a4 b3 c3 m13 7 := by
  simp only [forwardFirst, selected_b3_bits_leave_d4_f_unchanged a4 b3 c3 mask zero]

/-- Consequently, with the other operands and m14 fixed, c4 stays fixed. -/
theorem selected_b3_bits_preserve_c4 (c3 d4 a4 b3 m14 mask : Word)
    (selected : mask &&& d4 = mask) :
    forwardFirst c3 d4 a4 (b3 ^^^ mask) m14 11 =
      forwardFirst c3 d4 a4 b3 m14 11 := by
  simp only [forwardFirst, selected_b3_bits_leave_f_unchanged d4 a4 b3 mask selected]

/-- Once b3 changes while c4 stays fixed, recomputing m15 recovers the
    original b4 exactly, as in the 19-bit third-round search. -/
theorem repair_b4_after_selected_b3_change
    (b3 c4 d4 a4 wantedB4 mask : Word) :
    forwardFirst (b3 ^^^ mask) c4 d4 a4
      (recoverFirstWord (b3 ^^^ mask) c4 d4 a4 wantedB4 19) 19 = wantedB4 := by
  exact force_first_word (b3 ^^^ mask) c4 d4 a4 wantedB4 19 (by simp [validRotation])

/-- Directly invert the m11 step to toggle an arbitrary mask of b3 bits.
    This is the algebraic counterpart of Naito's incremental free-bit search. -/
theorem direct_masked_b3_word (b2 c3 d3 a3 m11 mask : Word) :
    forwardFirst b2 c3 d3 a3
      (recoverFirstWord b2 c3 d3 a3
        (forwardFirst b2 c3 d3 a3 m11 19 ^^^ mask) 19) 19 =
      forwardFirst b2 c3 d3 a3 m11 19 ^^^ mask := by
  exact force_first_word b2 c3 d3 a3
    (forwardFirst b2 c3 d3 a3 m11 19 ^^^ mask) 19 (by simp [validRotation])

/-- For every selected free-bit mask, the direct m11 inverse realizes the
    requested b3 state, c4 stays fixed, and a new m15 restores b4. -/
theorem direct_masked_candidate
    (b2 c3 d3 a3 m11 d4 a4 m14 wantedB4 mask : Word)
    (selected : mask &&& d4 = mask) :
    let b3 := forwardFirst b2 c3 d3 a3 m11 19
    let changedB3 := b3 ^^^ mask
    let changedM11 := recoverFirstWord b2 c3 d3 a3 changedB3 19
    let c4 := forwardFirst c3 d4 a4 b3 m14 11
    let changedM15 := recoverFirstWord changedB3 c4 d4 a4 wantedB4 19
    forwardFirst b2 c3 d3 a3 changedM11 19 = changedB3 ∧
      forwardFirst c3 d4 a4 changedB3 m14 11 = c4 ∧
      forwardFirst changedB3 c4 d4 a4 changedM15 19 = wantedB4 := by
  dsimp
  exact ⟨direct_masked_b3_word b2 c3 d3 a3 m11 mask,
    selected_b3_bits_preserve_c4 c3 d4 a4
      (forwardFirst b2 c3 d3 a3 m11 19) m14 mask selected,
    repair_b4_after_selected_b3_change
      (forwardFirst b2 c3 d3 a3 m11 19)
      (forwardFirst c3 d4 a4 (forwardFirst b2 c3 d3 a3 m11 19) m14 11)
      d4 a4 wantedB4 mask⟩

/-- The three sufficient free-bit conditions preserve every intervening
    first-round output a4, d4, c4; the inverse m15 step then restores b4. -/
theorem selected_b3_bits_preserve_tail
    (a3 b3 c3 d3 a4 d4 c4 m12 m13 m14 wantedB4 mask : Word)
    (same : mask &&& c3 = mask &&& d3)
    (zero : mask &&& a4 = 0)
    (ones : mask &&& d4 = mask)
    (a4Step : forwardFirst a3 b3 c3 d3 m12 3 = a4)
    (d4Step : forwardFirst d3 a4 b3 c3 m13 7 = d4)
    (c4Step : forwardFirst c3 d4 a4 b3 m14 11 = c4) :
    let changedA4 := forwardFirst a3 (b3 ^^^ mask) c3 d3 m12 3
    let changedD4 := forwardFirst d3 changedA4 (b3 ^^^ mask) c3 m13 7
    let changedC4 := forwardFirst c3 changedD4 changedA4 (b3 ^^^ mask) m14 11
    changedA4 = a4 ∧ changedD4 = d4 ∧ changedC4 = c4 ∧
      forwardFirst (b3 ^^^ mask) changedC4 changedD4 changedA4
        (recoverFirstWord (b3 ^^^ mask) changedC4 changedD4 changedA4 wantedB4 19)
        19 = wantedB4 := by
  dsimp
  have ha : forwardFirst a3 (b3 ^^^ mask) c3 d3 m12 3 = a4 := by
    rw [selected_b3_bits_preserve_a4 a3 b3 c3 d3 m12 mask same]
    exact a4Step
  have hd : forwardFirst d3 (forwardFirst a3 (b3 ^^^ mask) c3 d3 m12 3)
      (b3 ^^^ mask) c3 m13 7 = d4 := by
    rw [ha, selected_b3_bits_preserve_d4 d3 a4 b3 c3 m13 mask zero]
    exact d4Step
  have hc : forwardFirst c3
      (forwardFirst d3 (forwardFirst a3 (b3 ^^^ mask) c3 d3 m12 3)
        (b3 ^^^ mask) c3 m13 7)
      (forwardFirst a3 (b3 ^^^ mask) c3 d3 m12 3)
      (b3 ^^^ mask) m14 11 = c4 := by
    rw [hd, ha, selected_b3_bits_preserve_c4 c3 d4 a4 b3 m14 mask ones]
    exact c4Step
  refine ⟨ha, hd, hc, ?_⟩
  rw [hc, hd, ha]
  exact force_first_word (b3 ^^^ mask) c4 d4 a4 wantedB4 19
    (by simp [validRotation])

/-- Every submask of the certified 19-bit free mask yields a sound
    m11/m15 candidate on the generated block, preserving a4 through b4. -/
theorem generated_all_submask_candidates (mask : Word)
    (subset : mask &&& freeB3Mask = mask) :
    let block := Cryptopals.MD4Path55.generatedBlock
    let step := Cryptopals.MD4Path55.stepWord block
    let changedB3 := step 11 ^^^ mask
    let changedM11 := recoverFirstWord (step 7) (step 10) (step 9) (step 8)
      changedB3 19
    let changedA4 := forwardFirst (step 8) changedB3 (step 10) (step 9) block[12] 3
    let changedD4 := forwardFirst (step 9) changedA4 changedB3 (step 10)
      block[13] 7
    let changedC4 := forwardFirst (step 10) changedD4 changedA4 changedB3
      block[14] 11
    let changedM15 := recoverFirstWord changedB3 changedC4 changedD4 changedA4
      (step 15) 19
    forwardFirst (step 7) (step 10) (step 9) (step 8) changedM11 19 = changedB3 ∧
      changedA4 = step 12 ∧ changedD4 = step 13 ∧ changedC4 = step 14 ∧
      forwardFirst changedB3 changedC4 changedD4 changedA4 changedM15 19 =
        step 15 := by
  have conditions := generated_submask_conditions mask subset
  have steps := generated_tail_step_equations
  dsimp at conditions steps ⊢
  have hm11 := direct_masked_b3_word
    (Cryptopals.MD4Path55.stepWord Cryptopals.MD4Path55.generatedBlock 7)
    (Cryptopals.MD4Path55.stepWord Cryptopals.MD4Path55.generatedBlock 10)
    (Cryptopals.MD4Path55.stepWord Cryptopals.MD4Path55.generatedBlock 9)
    (Cryptopals.MD4Path55.stepWord Cryptopals.MD4Path55.generatedBlock 8)
    Cryptopals.MD4Path55.generatedBlock[11] mask
  rw [steps.1] at hm11
  have htail := selected_b3_bits_preserve_tail
    (Cryptopals.MD4Path55.stepWord Cryptopals.MD4Path55.generatedBlock 8)
    (Cryptopals.MD4Path55.stepWord Cryptopals.MD4Path55.generatedBlock 11)
    (Cryptopals.MD4Path55.stepWord Cryptopals.MD4Path55.generatedBlock 10)
    (Cryptopals.MD4Path55.stepWord Cryptopals.MD4Path55.generatedBlock 9)
    (Cryptopals.MD4Path55.stepWord Cryptopals.MD4Path55.generatedBlock 12)
    (Cryptopals.MD4Path55.stepWord Cryptopals.MD4Path55.generatedBlock 13)
    (Cryptopals.MD4Path55.stepWord Cryptopals.MD4Path55.generatedBlock 14)
    Cryptopals.MD4Path55.generatedBlock[12]
    Cryptopals.MD4Path55.generatedBlock[13]
    Cryptopals.MD4Path55.generatedBlock[14]
    (Cryptopals.MD4Path55.stepWord Cryptopals.MD4Path55.generatedBlock 15)
    mask conditions.1 conditions.2.1 conditions.2.2
    steps.2.1 steps.2.2.1 steps.2.2.2
  dsimp at htail
  exact ⟨hm11, htail⟩

/-- Naito's m11 inversion as an actual 16-word MD4 message block. -/
def maskedB3Block (block : Vector Word 16) (mask : Word) : Vector Word 16 :=
  let before := firstRoundPrefix Cryptopals.MD4.initial block 11
  let wanted := (firstRoundPrefix Cryptopals.MD4.initial block 12)[1] ^^^ mask
  rewriteWord block ⟨0, by decide⟩ ⟨11, by decide⟩
    (recoverFirstWord before[0] before[1] before[2] before[3] wanted 19)

theorem masked_b3_keeps_prefix (block : Vector Word 16) (mask : Word) :
    firstRoundPrefix Cryptopals.MD4.initial (maskedB3Block block mask) 11 =
      firstRoundPrefix Cryptopals.MD4.initial block 11 := by
  exact prefix_rewrite_preserves_before Cryptopals.MD4.initial block
    ⟨11, by decide⟩ _ 11 (by decide)

theorem masked_b3_exact (block : Vector Word 16) (mask : Word) :
    (firstRoundPrefix Cryptopals.MD4.initial (maskedB3Block block mask) 12)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block 12)[1] ^^^ mask := by
  simpa [maskedB3Block, Cryptopals.MD4.shift] using
    prefix_rewrite_forces_next Cryptopals.MD4.initial block
      ⟨11, by decide⟩
      ((firstRoundPrefix Cryptopals.MD4.initial block 12)[1] ^^^ mask)

/-- Restore b4 by solving m15 backward after the selected b3 change. -/
def naitoMaskedCandidate (block : Vector Word 16) (mask : Word) :
    Vector Word 16 :=
  forceFirstRoundStep Cryptopals.MD4.initial (maskedB3Block block mask)
    ⟨15, by decide⟩
    (firstRoundPrefix Cryptopals.MD4.initial block 16)[1]

theorem naito_candidate_keeps_prefix_15 (block : Vector Word 16) (mask : Word) :
    firstRoundPrefix Cryptopals.MD4.initial (naitoMaskedCandidate block mask) 15 =
      firstRoundPrefix Cryptopals.MD4.initial (maskedB3Block block mask) 15 := by
  exact force_first_round_step_preserves_prefix Cryptopals.MD4.initial
    (maskedB3Block block mask) ⟨15, by decide⟩
    (firstRoundPrefix Cryptopals.MD4.initial block 16)[1] 15 (by decide)

theorem naito_candidate_restores_b4 (block : Vector Word 16) (mask : Word) :
    (firstRoundPrefix Cryptopals.MD4.initial (naitoMaskedCandidate block mask) 16)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block 16)[1] := by
  exact force_first_round_step_forces_output Cryptopals.MD4.initial
    (maskedB3Block block mask) ⟨15, by decide⟩
    (firstRoundPrefix Cryptopals.MD4.initial block 16)[1]

/-- The concrete candidate edits only m11 and m15. -/
theorem naito_candidate_keeps_other_word (block : Vector Word 16)
    (mask : Word) (word : Fin 16)
    (not11 : word.val ≠ 11) (not15 : word.val ≠ 15) :
    (naitoMaskedCandidate block mask)[word.val] = block[word.val] := by
  have h15 : (naitoMaskedCandidate block mask)[word.val] =
      (maskedB3Block block mask)[word.val] := by
    simpa [naitoMaskedCandidate, forceFirstRoundStep,
      Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift] using
      rewrite_preserves_other_word (maskedB3Block block mask)
        ⟨0, by decide⟩ ⟨15, by decide⟩
        (recoverFirstWord
          (firstRoundPrefix Cryptopals.MD4.initial
            (maskedB3Block block mask) 15)[0]
          (firstRoundPrefix Cryptopals.MD4.initial
            (maskedB3Block block mask) 15)[1]
          (firstRoundPrefix Cryptopals.MD4.initial
            (maskedB3Block block mask) 15)[2]
          (firstRoundPrefix Cryptopals.MD4.initial
            (maskedB3Block block mask) 15)[3]
          (firstRoundPrefix Cryptopals.MD4.initial block 16)[1] 19)
        word (by simpa [Cryptopals.MD4.wordIndex] using Ne.symm not15)
  have h11 : (maskedB3Block block mask)[word.val] = block[word.val] := by
    simpa [maskedB3Block, Cryptopals.MD4.wordIndex] using
      rewrite_preserves_other_word block ⟨0, by decide⟩
        ⟨11, by decide⟩
        (let before := firstRoundPrefix Cryptopals.MD4.initial block 11
         recoverFirstWord before[0] before[1] before[2] before[3]
           ((firstRoundPrefix Cryptopals.MD4.initial block 12)[1] ^^^ mask) 19)
        word (by simpa [Cryptopals.MD4.wordIndex] using Ne.symm not11)
  exact h15.trans h11

/-- Once the masked candidate has restored the final round-one state,
    changing only m11/m15 cannot disturb a5, d5, c5 or b5. -/
theorem naito_candidate_preserves_through_b5
    (block : Vector Word 16) (mask : Word)
    (sameFirst : firstRoundPrefix Cryptopals.MD4.initial
      (naitoMaskedCandidate block mask) 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16) :
    Cryptopals.MD4SecondRound55.secondPrefix
      (naitoMaskedCandidate block mask) 4 =
      Cryptopals.MD4SecondRound55.secondPrefix block 4 := by
  apply Cryptopals.MD4SecondRound55.second_prefix_eq_of_same_first_and_words
    (naitoMaskedCandidate block mask) block 4 sameFirst
  intro step within
  have cases : step = 0 ∨ step = 1 ∨ step = 2 ∨ step = 3 := by omega
  rcases cases with h | h | h | h
  all_goals subst step
  · simpa [inputWord, Cryptopals.MD4.wordIndex] using
      naito_candidate_keeps_other_word block mask ⟨0, by decide⟩
        (by decide) (by decide)
  · simpa [inputWord, Cryptopals.MD4.wordIndex] using
      naito_candidate_keeps_other_word block mask ⟨4, by decide⟩
        (by decide) (by decide)
  · simpa [inputWord, Cryptopals.MD4.wordIndex] using
      naito_candidate_keeps_other_word block mask ⟨8, by decide⟩
        (by decide) (by decide)
  · simpa [inputWord, Cryptopals.MD4.wordIndex] using
      naito_candidate_keeps_other_word block mask ⟨12, by decide⟩
        (by decide) (by decide)

theorem naito_candidate_state_after_b3 (block : Vector Word 16)
    (mask : Word) :
    firstRoundPrefix Cryptopals.MD4.initial (naitoMaskedCandidate block mask) 12 =
      shiftState (firstRoundPrefix Cryptopals.MD4.initial block 11)
        ((firstRoundPrefix Cryptopals.MD4.initial block 12)[1] ^^^ mask) := by
  calc
    firstRoundPrefix Cryptopals.MD4.initial (naitoMaskedCandidate block mask) 12 =
        firstRoundPrefix Cryptopals.MD4.initial (maskedB3Block block mask) 12 := by
          exact force_first_round_step_preserves_prefix Cryptopals.MD4.initial
            (maskedB3Block block mask) ⟨15, by decide⟩
            (firstRoundPrefix Cryptopals.MD4.initial block 16)[1] 12 (by decide)
    _ = shiftState
          (firstRoundPrefix Cryptopals.MD4.initial (maskedB3Block block mask) 11)
          (firstRoundPrefix Cryptopals.MD4.initial
            (maskedB3Block block mask) 12)[1] :=
          first_prefix_succ_is_shift Cryptopals.MD4.initial
            (maskedB3Block block mask) 11
    _ = _ := by rw [masked_b3_keeps_prefix, masked_b3_exact]

theorem naito_candidate_a4_formula (block : Vector Word 16)
    (mask : Word) :
    let before := firstRoundPrefix Cryptopals.MD4.initial block 11
    let b3 := (firstRoundPrefix Cryptopals.MD4.initial block 12)[1]
    (firstRoundPrefix Cryptopals.MD4.initial
      (naitoMaskedCandidate block mask) 13)[1] =
      forwardFirst before[3] (b3 ^^^ mask) before[1] before[2]
        block[12] 3 := by
  dsimp
  change (Cryptopals.MD4.roundStep
    (firstRoundPrefix Cryptopals.MD4.initial (naitoMaskedCandidate block mask) 12)
    0 12 (naitoMaskedCandidate block mask))[1] = _
  rw [first_round_step_output,
    first_round_read (naitoMaskedCandidate block mask) 12 (by decide),
    naito_candidate_state_after_b3,
    naito_candidate_keeps_other_word block mask ⟨12, by decide⟩
      (by decide) (by decide)]
  simp [Cryptopals.MD4.shift, shiftState]

theorem original_a4_formula (block : Vector Word 16) :
    let before := firstRoundPrefix Cryptopals.MD4.initial block 11
    let b3 := (firstRoundPrefix Cryptopals.MD4.initial block 12)[1]
    (firstRoundPrefix Cryptopals.MD4.initial block 13)[1] =
      forwardFirst before[3] b3 before[1] before[2] block[12] 3 := by
  dsimp
  change (Cryptopals.MD4.roundStep
    (firstRoundPrefix Cryptopals.MD4.initial block 12) 0 12 block)[1] = _
  rw [first_round_step_output, first_round_read block 12 (by decide),
    first_prefix_succ_is_shift Cryptopals.MD4.initial block 11]
  simp [Cryptopals.MD4.shift, shiftState]

theorem naito_candidate_preserves_a4 (block : Vector Word 16)
    (mask : Word)
    (same : mask &&& (firstRoundPrefix Cryptopals.MD4.initial block 11)[1] =
      mask &&& (firstRoundPrefix Cryptopals.MD4.initial block 11)[2]) :
    (firstRoundPrefix Cryptopals.MD4.initial
      (naitoMaskedCandidate block mask) 13)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block 13)[1] := by
  rw [naito_candidate_a4_formula, original_a4_formula]
  exact selected_b3_bits_preserve_a4
    (firstRoundPrefix Cryptopals.MD4.initial block 11)[3]
    (firstRoundPrefix Cryptopals.MD4.initial block 12)[1]
    (firstRoundPrefix Cryptopals.MD4.initial block 11)[1]
    (firstRoundPrefix Cryptopals.MD4.initial block 11)[2]
    block[12] mask same

theorem naito_candidate_d4_formula (block : Vector Word 16)
    (mask : Word) :
    let before := firstRoundPrefix Cryptopals.MD4.initial block 11
    let b3 := (firstRoundPrefix Cryptopals.MD4.initial block 12)[1]
    let a4 := (firstRoundPrefix Cryptopals.MD4.initial
      (naitoMaskedCandidate block mask) 13)[1]
    (firstRoundPrefix Cryptopals.MD4.initial
      (naitoMaskedCandidate block mask) 14)[1] =
      forwardFirst before[2] a4 (b3 ^^^ mask) before[1]
        block[13] 7 := by
  dsimp
  change (Cryptopals.MD4.roundStep
    (firstRoundPrefix Cryptopals.MD4.initial (naitoMaskedCandidate block mask) 13)
    0 13 (naitoMaskedCandidate block mask))[1] = _
  rw [first_round_step_output,
    first_round_read (naitoMaskedCandidate block mask) 13 (by decide),
    first_prefix_succ_is_shift Cryptopals.MD4.initial
      (naitoMaskedCandidate block mask) 12,
    naito_candidate_state_after_b3,
    naito_candidate_keeps_other_word block mask ⟨13, by decide⟩
      (by decide) (by decide)]
  simp [Cryptopals.MD4.shift, shiftState]

theorem original_d4_formula (block : Vector Word 16) :
    let before := firstRoundPrefix Cryptopals.MD4.initial block 11
    let b3 := (firstRoundPrefix Cryptopals.MD4.initial block 12)[1]
    let a4 := (firstRoundPrefix Cryptopals.MD4.initial block 13)[1]
    (firstRoundPrefix Cryptopals.MD4.initial block 14)[1] =
      forwardFirst before[2] a4 b3 before[1] block[13] 7 := by
  dsimp
  change (Cryptopals.MD4.roundStep
    (firstRoundPrefix Cryptopals.MD4.initial block 13) 0 13 block)[1] = _
  rw [first_round_step_output, first_round_read block 13 (by decide),
    first_prefix_succ_is_shift Cryptopals.MD4.initial block 12,
    first_prefix_succ_is_shift Cryptopals.MD4.initial block 11]
  simp [Cryptopals.MD4.shift, shiftState]

theorem naito_candidate_preserves_d4 (block : Vector Word 16)
    (mask : Word)
    (same : mask &&& (firstRoundPrefix Cryptopals.MD4.initial block 11)[1] =
      mask &&& (firstRoundPrefix Cryptopals.MD4.initial block 11)[2])
    (zero : mask &&& (firstRoundPrefix Cryptopals.MD4.initial block 13)[1] = 0) :
    (firstRoundPrefix Cryptopals.MD4.initial
      (naitoMaskedCandidate block mask) 14)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block 14)[1] := by
  rw [naito_candidate_d4_formula, original_d4_formula,
    naito_candidate_preserves_a4 block mask same]
  exact selected_b3_bits_preserve_d4
    (firstRoundPrefix Cryptopals.MD4.initial block 11)[2]
    (firstRoundPrefix Cryptopals.MD4.initial block 13)[1]
    (firstRoundPrefix Cryptopals.MD4.initial block 12)[1]
    (firstRoundPrefix Cryptopals.MD4.initial block 11)[1]
    block[13] mask zero

theorem naito_candidate_c4_formula (block : Vector Word 16)
    (mask : Word) :
    let before := firstRoundPrefix Cryptopals.MD4.initial block 11
    let b3 := (firstRoundPrefix Cryptopals.MD4.initial block 12)[1]
    let a4 := (firstRoundPrefix Cryptopals.MD4.initial
      (naitoMaskedCandidate block mask) 13)[1]
    let d4 := (firstRoundPrefix Cryptopals.MD4.initial
      (naitoMaskedCandidate block mask) 14)[1]
    (firstRoundPrefix Cryptopals.MD4.initial
      (naitoMaskedCandidate block mask) 15)[1] =
      forwardFirst before[1] d4 a4 (b3 ^^^ mask) block[14] 11 := by
  dsimp
  change (Cryptopals.MD4.roundStep
    (firstRoundPrefix Cryptopals.MD4.initial (naitoMaskedCandidate block mask) 14)
    0 14 (naitoMaskedCandidate block mask))[1] = _
  rw [first_round_step_output,
    first_round_read (naitoMaskedCandidate block mask) 14 (by decide),
    first_prefix_succ_is_shift Cryptopals.MD4.initial
      (naitoMaskedCandidate block mask) 13,
    first_prefix_succ_is_shift Cryptopals.MD4.initial
      (naitoMaskedCandidate block mask) 12,
    naito_candidate_state_after_b3,
    naito_candidate_keeps_other_word block mask ⟨14, by decide⟩
      (by decide) (by decide)]
  simp [Cryptopals.MD4.shift, shiftState]

theorem original_c4_formula (block : Vector Word 16) :
    let before := firstRoundPrefix Cryptopals.MD4.initial block 11
    let b3 := (firstRoundPrefix Cryptopals.MD4.initial block 12)[1]
    let a4 := (firstRoundPrefix Cryptopals.MD4.initial block 13)[1]
    let d4 := (firstRoundPrefix Cryptopals.MD4.initial block 14)[1]
    (firstRoundPrefix Cryptopals.MD4.initial block 15)[1] =
      forwardFirst before[1] d4 a4 b3 block[14] 11 := by
  dsimp
  change (Cryptopals.MD4.roundStep
    (firstRoundPrefix Cryptopals.MD4.initial block 14) 0 14 block)[1] = _
  rw [first_round_step_output, first_round_read block 14 (by decide),
    first_prefix_succ_is_shift Cryptopals.MD4.initial block 13,
    first_prefix_succ_is_shift Cryptopals.MD4.initial block 12,
    first_prefix_succ_is_shift Cryptopals.MD4.initial block 11]
  simp [Cryptopals.MD4.shift, shiftState]

theorem naito_candidate_preserves_c4 (block : Vector Word 16)
    (mask : Word)
    (same : mask &&& (firstRoundPrefix Cryptopals.MD4.initial block 11)[1] =
      mask &&& (firstRoundPrefix Cryptopals.MD4.initial block 11)[2])
    (zero : mask &&& (firstRoundPrefix Cryptopals.MD4.initial block 13)[1] = 0)
    (ones : mask &&& (firstRoundPrefix Cryptopals.MD4.initial block 14)[1] = mask) :
    (firstRoundPrefix Cryptopals.MD4.initial
      (naitoMaskedCandidate block mask) 15)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block 15)[1] := by
  rw [naito_candidate_c4_formula, original_c4_formula,
    naito_candidate_preserves_d4 block mask same zero,
    naito_candidate_preserves_a4 block mask same]
  exact selected_b3_bits_preserve_c4
    (firstRoundPrefix Cryptopals.MD4.initial block 11)[1]
    (firstRoundPrefix Cryptopals.MD4.initial block 14)[1]
    (firstRoundPrefix Cryptopals.MD4.initial block 13)[1]
    (firstRoundPrefix Cryptopals.MD4.initial block 12)[1]
    block[14] mask ones

/-- The four final first-round outputs rejoin the complete register state,
    irrespective of the intentional b3 change. -/
theorem naito_candidate_preserves_first_round (block : Vector Word 16)
    (mask : Word)
    (same : mask &&& (firstRoundPrefix Cryptopals.MD4.initial block 11)[1] =
      mask &&& (firstRoundPrefix Cryptopals.MD4.initial block 11)[2])
    (zero : mask &&& (firstRoundPrefix Cryptopals.MD4.initial block 13)[1] = 0)
    (ones : mask &&& (firstRoundPrefix Cryptopals.MD4.initial block 14)[1] = mask) :
    firstRoundPrefix Cryptopals.MD4.initial
      (naitoMaskedCandidate block mask) 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16 := by
  simpa only [Nat.reduceAdd] using
    first_four_rejoin Cryptopals.MD4.initial
      (naitoMaskedCandidate block mask) block 12
      (naito_candidate_preserves_a4 block mask same)
      (naito_candidate_preserves_d4 block mask same zero)
      (naito_candidate_preserves_c4 block mask same zero ones)
      (naito_candidate_restores_b4 block mask)

theorem naito_candidate_preserves_b5 (block : Vector Word 16)
    (mask : Word)
    (same : mask &&& (firstRoundPrefix Cryptopals.MD4.initial block 11)[1] =
      mask &&& (firstRoundPrefix Cryptopals.MD4.initial block 11)[2])
    (zero : mask &&& (firstRoundPrefix Cryptopals.MD4.initial block 13)[1] = 0)
    (ones : mask &&& (firstRoundPrefix Cryptopals.MD4.initial block 14)[1] = mask) :
    Cryptopals.MD4SecondRound55.secondPrefix
      (naitoMaskedCandidate block mask) 4 =
      Cryptopals.MD4SecondRound55.secondPrefix block 4 := by
  exact naito_candidate_preserves_through_b5 block mask
    (naito_candidate_preserves_first_round block mask same zero ones)

/-- m11 and m15 are not read by the first seven second-round steps.
    Thus any successful first-round rejoin preserves the state through c6. -/
theorem naito_candidate_preserves_through_c6 (block : Vector Word 16)
    (mask : Word)
    (sameFirst : firstRoundPrefix Cryptopals.MD4.initial
      (naitoMaskedCandidate block mask) 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16) :
    Cryptopals.MD4SecondRound55.secondPrefix
      (naitoMaskedCandidate block mask) 7 =
        Cryptopals.MD4SecondRound55.secondPrefix block 7 := by
  apply Cryptopals.MD4SecondRound55.second_prefix_eq_of_same_first_and_words
    _ _ 7 sameFirst
  intro step within
  have cases : step = 0 ∨ step = 1 ∨ step = 2 ∨ step = 3 ∨
      step = 4 ∨ step = 5 ∨ step = 6 := by omega
  rcases cases with h | h | h | h | h | h | h
  all_goals subst step
  all_goals first
    | simpa [inputWord, Cryptopals.MD4.wordIndex] using
        (naito_candidate_keeps_other_word block mask
          ⟨0, by decide⟩ (by decide) (by decide))
    | simpa [inputWord, Cryptopals.MD4.wordIndex] using
        (naito_candidate_keeps_other_word block mask
          ⟨4, by decide⟩ (by decide) (by decide))
    | simpa [inputWord, Cryptopals.MD4.wordIndex] using
        (naito_candidate_keeps_other_word block mask
          ⟨8, by decide⟩ (by decide) (by decide))
    | simpa [inputWord, Cryptopals.MD4.wordIndex] using
        (naito_candidate_keeps_other_word block mask
          ⟨12, by decide⟩ (by decide) (by decide))
    | simpa [inputWord, Cryptopals.MD4.wordIndex] using
        (naito_candidate_keeps_other_word block mask
          ⟨1, by decide⟩ (by decide) (by decide))
    | simpa [inputWord, Cryptopals.MD4.wordIndex] using
        (naito_candidate_keeps_other_word block mask
          ⟨5, by decide⟩ (by decide) (by decide))
    | simpa [inputWord, Cryptopals.MD4.wordIndex] using
        (naito_candidate_keeps_other_word block mask
          ⟨9, by decide⟩ (by decide) (by decide))

set_option maxRecDepth 4096 in
set_option maxHeartbeats 0 in
theorem generated_prefix_free_mask_conditions :
    let block := Cryptopals.MD4Path55.generatedBlock
    let before := firstRoundPrefix Cryptopals.MD4.initial block 11
    freeB3Mask &&& before[1] = freeB3Mask &&& before[2] ∧
      freeB3Mask &&& (firstRoundPrefix Cryptopals.MD4.initial block 13)[1] = 0 ∧
      freeB3Mask &&& (firstRoundPrefix Cryptopals.MD4.initial block 14)[1] =
        freeB3Mask := by
  decide +kernel

/-- Every one of the 2^19 submasks is an actual MD4 block whose final
    first-round state and second-round state through b5 match the original. -/
theorem generated_all_submask_blocks_preserve_b5 (mask : Word)
    (subset : mask &&& freeB3Mask = mask) :
    let block := Cryptopals.MD4Path55.generatedBlock
    firstRoundPrefix Cryptopals.MD4.initial (naitoMaskedCandidate block mask) 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16 ∧
    Cryptopals.MD4SecondRound55.secondPrefix
      (naitoMaskedCandidate block mask) 4 =
      Cryptopals.MD4SecondRound55.secondPrefix block 4 := by
  have base := generated_prefix_free_mask_conditions
  have conditions := free_conditions_for_submask mask freeB3Mask
    (firstRoundPrefix Cryptopals.MD4.initial
      Cryptopals.MD4Path55.generatedBlock 11)[1]
    (firstRoundPrefix Cryptopals.MD4.initial
      Cryptopals.MD4Path55.generatedBlock 11)[2]
    (firstRoundPrefix Cryptopals.MD4.initial
      Cryptopals.MD4Path55.generatedBlock 13)[1]
    (firstRoundPrefix Cryptopals.MD4.initial
      Cryptopals.MD4Path55.generatedBlock 14)[1]
    subset base.1 base.2.1 base.2.2
  dsimp at conditions ⊢
  exact ⟨naito_candidate_preserves_first_round
      Cryptopals.MD4Path55.generatedBlock mask
      conditions.1 conditions.2.1 conditions.2.2,
    naito_candidate_preserves_b5
      Cryptopals.MD4Path55.generatedBlock mask
      conditions.1 conditions.2.1 conditions.2.2⟩

set_option maxRecDepth 4096 in
set_option maxHeartbeats 0 in
/-- Byte-for-byte parity with the handwritten Python/C# full-mask candidate. -/
theorem generated_full_mask_candidate_words :
    (naitoMaskedCandidate Cryptopals.MD4Path55.generatedBlock
      freeB3Mask).toList =
      [0x244f9d37, 0x6e4dfc60, 0x37b88fcb, 0xa08fbe5e,
       0x9776632d, 0x9e4a3caa, 0xc873a2c8, 0xc4b6925f,
       0x0a12cac8, 0x4be6d8d9, 0x052b6d9b, 0xd91c3bfc,
       0xe25ca961, 0x2e6424af, 0x3086fc02, 0xbfebdb45] := by
  decide +kernel

private theorem or_eq_xor_of_and_eq_zero (x y : Word)
    (h : x &&& y = 0) : x ||| y = x ^^^ y := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro i hi
  have hb := congrArg (fun z : Word => z.getLsbD i) h
  simp only [BitVec.getLsbD_and] at hb
  simp only [BitVec.getLsbD_or, BitVec.getLsbD_xor]
  cases hx : x.getLsbD i <;> cases hy : y.getLsbD i <;> simp_all

private theorem xor_then_add_one_hot (value : Word) (bit : BitVec 5)
    (h : value.getLsbD bit.toNat = true) :
    (value ^^^ ((1 : Word) <<< bit.toNat)) +
      ((1 : Word) <<< bit.toNat) = value := by
  let delta : Word := (1 : Word) <<< bit.toNat
  have hd : value &&& delta = delta := by
    change value &&& BitVec.twoPow 32 bit.toNat = BitVec.twoPow 32 bit.toNat
    simpa [h] using BitVec.and_twoPow value bit.toNat
  have hdis : (value ^^^ delta) &&& delta = 0 := by
    apply BitVec.eq_of_getLsbD_eq_iff.mpr
    intro i hi
    have hb := congrArg (fun z : Word => z.getLsbD i) hd
    simp only [BitVec.getLsbD_and] at hb
    simp only [BitVec.getLsbD_and, BitVec.getLsbD_xor]
    cases hv : value.getLsbD i <;> cases hdelta : delta.getLsbD i <;>
      simp_all
  rw [BitVec.add_eq_or_of_and_eq_zero _ _ hdis]
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro i hi
  have hb := congrArg (fun z : Word => z.getLsbD i) hd
  simp only [BitVec.getLsbD_and] at hb
  simp only [BitVec.getLsbD_or, BitVec.getLsbD_xor]
  cases hv : value.getLsbD i <;> cases hdelta : delta.getLsbD i <;>
    simp_all

/-- A paper-style conditional addition/subtraction toggles exactly one bit
    of the unrotated MD4 step input, even at the 32-bit wraparound boundary. -/
theorem incremental_toggle_bit (value : BitVec 32) (bit : BitVec 5) :
    let delta : BitVec 32 := (1 : BitVec 32) <<< bit.toNat
    (if value.getLsbD bit.toNat then value - delta else value + delta) =
      value ^^^ delta := by
  let delta : Word := (1 : Word) <<< bit.toNat
  by_cases h : value.getLsbD bit.toNat = true
  · have hadd := xor_then_add_one_hot value bit h
    have hsub : value - delta = value ^^^ delta := by
      calc
        value - delta = ((value ^^^ delta) + delta) - delta := by rw [hadd]
        _ = value ^^^ delta := BitVec.add_sub_cancel _ _
    simpa [delta, h] using hsub
  · have hf : value.getLsbD bit.toNat = false := by
      cases hb : value.getLsbD bit.toNat <;> simp_all
    have hd : value &&& delta = 0 := by
      change value &&& BitVec.twoPow 32 bit.toNat = 0
      simpa [hf] using BitVec.and_twoPow value bit.toNat
    have hadd := BitVec.add_eq_or_of_and_eq_zero value delta hd
    have hxor := or_eq_xor_of_and_eq_zero value delta hd
    simpa [delta, hf] using hadd.trans hxor

private theorem rotateLeft_xor_19 (x y : Word) :
    (x ^^^ y).rotateLeft 19 = x.rotateLeft 19 ^^^ y.rotateLeft 19 := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro i hi
  simp [BitVec.getLsbD_rotateLeft, BitVec.getLsbD_xor,
    Bool.and_xor_distrib_left]
  by_cases h : i < 19 <;> simp [h, hi]

private theorem rotateLeft_onehot_19 (bit : BitVec 5) :
    (((1 : Word) <<< bit.toNat).rotateLeft 19) =
      ((1 : Word) <<< (bit + 19).toNat) := by
  decide +kernel +revert

private theorem rotateLeft_bit_19 (value : Word) (bit : BitVec 5) :
    (value.rotateLeft 19).getLsbD (bit + 19).toNat =
      value.getLsbD bit.toNat := by
  have hbound : bit.toNat < 32 := bit.isLt
  have hidx : (bit + 19).toNat = (bit.toNat + 19) % 32 := by
    simp [BitVec.toNat_add]
  rw [hidx, BitVec.getLsbD_rotateLeft]
  norm_num
  by_cases hlow : (bit.toNat + 19) % 32 < 19
  · simp only [hlow, ↓reduceIte]
    have heq : 32 - 19 + (bit.toNat + 19) % 32 = bit.toNat := by omega
    rw [heq]
  · simp only [hlow, ↓reduceIte]
    have hlt : (bit.toNat + 19) % 32 < 32 := Nat.mod_lt _ (by omega)
    have heq : (bit.toNat + 19) % 32 - 19 = bit.toNat := by omega
    simp [hlt, heq]

private theorem incremental_step_exact_raw (a b c d word : Word)
    (bit : BitVec 5) :
    let s := a + choose b c d + word
    let delta : Word := (1 : Word) <<< bit.toNat
    (a + choose b c d +
      (if (s.rotateLeft 19).getLsbD (bit + 19).toNat then
        word - delta else word + delta)).rotateLeft 19 =
      s.rotateLeft 19 ^^^ ((1 : Word) <<< (bit + 19).toNat) := by
  let f := choose b c d
  let s := a + f + word
  let delta : Word := (1 : Word) <<< bit.toNat
  have hselect := rotateLeft_bit_19 s bit
  have hchange : a + f +
      (if s.getLsbD bit.toNat then word - delta else word + delta) =
      (if s.getLsbD bit.toNat then s - delta else s + delta) := by
    split <;> simp [s, BitVec.sub_eq_add_neg, BitVec.add_assoc]
  change (a + f +
      (if (s.rotateLeft 19).getLsbD (bit + 19).toNat then
        word - delta else word + delta)).rotateLeft 19 =
      s.rotateLeft 19 ^^^ ((1 : Word) <<< (bit + 19).toNat)
  rw [hselect, hchange, incremental_toggle_bit s bit,
    rotateLeft_xor_19, rotateLeft_onehot_19]

def incrementalStep (state : Cryptopals.MD4.State)
    (word : Word) (bit : BitVec 5) : Word :=
  let b3 := forwardFirst state[0] state[1] state[2] state[3] word 19
  let delta : Word := (1 : Word) <<< bit.toNat
  if b3.getLsbD (bit + 19).toNat then word - delta else word + delta

def outputMask (bit : BitVec 5) : Word :=
  (1 : Word) <<< (bit + 19).toNat

/-- Rotating the updated input proves the precise b3 bit changed by one
    incremental m11 correction, with no carry into any other bit. -/
theorem incremental_step_exact (state : Cryptopals.MD4.State)
    (word : Word) (bit : BitVec 5) :
    forwardFirst state[0] state[1] state[2] state[3]
      (incrementalStep state word bit) 19 =
      forwardFirst state[0] state[1] state[2] state[3] word 19 ^^^
        outputMask bit := by
  exact incremental_step_exact_raw state[0] state[1] state[2] state[3]
    word bit

def incrementalWord (state : Cryptopals.MD4.State) :
    List (BitVec 5) → Word → Word
  | [], word => word
  | bit :: rest, word => incrementalWord state rest
      (incrementalStep state word bit)

def maskOfBits : List (BitVec 5) → Word
  | [] => 0
  | bit :: rest => outputMask bit ^^^ maskOfBits rest

/-- For any sequence of selected positions, including repeated positions,
    the incremental paper route realizes the XOR of precisely those b3 bits. -/
theorem incremental_word_exact (state : Cryptopals.MD4.State)
    (word : Word) (bits : List (BitVec 5)) :
    forwardFirst state[0] state[1] state[2] state[3]
      (incrementalWord state bits word) 19 =
      forwardFirst state[0] state[1] state[2] state[3] word 19 ^^^
        maskOfBits bits := by
  induction bits generalizing word with
  | nil => simp [incrementalWord, maskOfBits]
  | cons bit rest ih =>
      change forwardFirst state[0] state[1] state[2] state[3]
          (incrementalWord state rest (incrementalStep state word bit)) 19 =
        forwardFirst state[0] state[1] state[2] state[3] word 19 ^^^
          (outputMask bit ^^^ maskOfBits rest)
      rw [ih (incrementalStep state word bit),
        incremental_step_exact state word bit]
      exact BitVec.xor_assoc _ _ _

/-- Invertibility makes the whole incremental sequence equal to one direct
    m11 inverse, not merely equivalent in its visible b3 output. -/
theorem incremental_word_eq_inverse (state : Cryptopals.MD4.State)
    (word : Word) (bits : List (BitVec 5)) :
    incrementalWord state bits word =
      recoverFirstWord state[0] state[1] state[2] state[3]
        (forwardFirst state[0] state[1] state[2] state[3] word 19 ^^^
          maskOfBits bits) 19 := by
  rw [← incremental_word_exact state word bits]
  symm
  exact recover_first_word state[0] state[1] state[2] state[3]
    (incrementalWord state bits word) 19 (by simp [validRotation])

/-- The actual block construction using any list of incremental m11 bit
    changes, followed by inverse m15 repair. -/
def naitoIncrementalCandidate (block : Vector Word 16)
    (bits : List (BitVec 5)) : Vector Word 16 :=
  let before := firstRoundPrefix Cryptopals.MD4.initial block 11
  let changed := rewriteWord block ⟨0, by decide⟩ ⟨11, by decide⟩
    (incrementalWord before bits block[11])
  forceFirstRoundStep Cryptopals.MD4.initial changed ⟨15, by decide⟩
    (firstRoundPrefix Cryptopals.MD4.initial block 16)[1]

/-- All intermediate `±2^k` updates and the final m15 repair produce
    exactly the same 16-word block as one direct inverse for their XOR mask. -/
theorem naito_incremental_candidate_eq_direct (block : Vector Word 16)
    (bits : List (BitVec 5)) :
    naitoIncrementalCandidate block bits =
      naitoMaskedCandidate block (maskOfBits bits) := by
  let before := firstRoundPrefix Cryptopals.MD4.initial block 11
  have b3eq : forwardFirst before[0] before[1] before[2] before[3]
      block[11] 19 =
      (firstRoundPrefix Cryptopals.MD4.initial block 12)[1] := by
    change forwardFirst before[0] before[1] before[2] before[3]
      block[11] 19 =
      (Cryptopals.MD4.roundStep before 0 11 block)[1]
    simpa [first_round_read, Cryptopals.MD4.shift] using
      (first_round_step_output before block 11).symm
  have wordEq := incremental_word_eq_inverse before block[11] bits
  rw [b3eq] at wordEq
  simpa only [naitoIncrementalCandidate, naitoMaskedCandidate, maskedB3Block]
    using congrArg
      (fun word : Word =>
        forceFirstRoundStep Cryptopals.MD4.initial
          (rewriteWord block ⟨0, by decide⟩ ⟨11, by decide⟩ word)
          ⟨15, by decide⟩
          (firstRoundPrefix Cryptopals.MD4.initial block 16)[1]) wordEq

/-- Zero-based m11 positions from the Naito search in the Python and C# code. -/
def freeInputBits : List (BitVec 5) :=
  [4, 5, 11, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 30]

theorem free_input_bits_match_output_mask :
    maskOfBits freeInputBits = freeB3Mask := by
  decide +kernel

theorem generated_incremental_full_mask_candidate_words :
    (naitoIncrementalCandidate Cryptopals.MD4Path55.generatedBlock
      freeInputBits).toList =
      [0x244f9d37, 0x6e4dfc60, 0x37b88fcb, 0xa08fbe5e,
       0x9776632d, 0x9e4a3caa, 0xc873a2c8, 0xc4b6925f,
       0x0a12cac8, 0x4be6d8d9, 0x052b6d9b, 0xd91c3bfc,
       0xe25ca961, 0x2e6424af, 0x3086fc02, 0xbfebdb45] := by
  rw [naito_incremental_candidate_eq_direct,
    free_input_bits_match_output_mask]
  exact generated_full_mask_candidate_words

/-- Select the fixed 19 positions whose rotated b3 output bits are requested
    by a mask, matching the Python and C# loop's modulo-32 indexing. -/
def selectedFreeBits (mask : Word) : List (BitVec 5) :=
  freeInputBits.filter (fun bit => mask.getLsbD ((bit.toNat + 19) % 32))

theorem mask_of_selected_free_bits (bits : List (BitVec 5)) (mask : Word) :
    maskOfBits (bits.filter (fun bit =>
      mask.getLsbD ((bit.toNat + 19) % 32))) =
      bits.foldr (fun bit acc =>
        if mask.getLsbD ((bit.toNat + 19) % 32) then
          outputMask bit ^^^ acc else acc) 0 := by
  induction bits with
  | nil => rfl
  | cons bit rest ih =>
      cases h : mask.getLsbD ((bit.toNat + 19) % 32) <;>
        simp [maskOfBits, h, ih]

theorem selected_one_hot (mask : Word) (bit : BitVec 5) :
    (if mask.getLsbD ((bit.toNat + 19) % 32) then outputMask bit else 0) =
      mask &&& outputMask bit := by
  have indexEq : (bit.toNat + 19) % 32 = (bit + 19).toNat := by rfl
  rw [indexEq]
  change (if mask.getLsbD (bit + 19).toNat then
      BitVec.twoPow 32 (bit + 19).toNat else 0#32) =
    mask &&& BitVec.twoPow 32 (bit + 19).toNat
  exact (BitVec.and_twoPow mask (bit + 19).toNat).symm

theorem mask_and_xor_distrib (a b c : Word) :
    a &&& (b ^^^ c) = (a &&& b) ^^^ (a &&& c) := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index within
  simp [BitVec.getLsbD_and, BitVec.getLsbD_xor,
    Bool.and_xor_distrib_left]

theorem filtered_mask_eq_and (bits : List (BitVec 5)) (mask : Word) :
    maskOfBits (bits.filter (fun bit =>
      mask.getLsbD ((bit.toNat + 19) % 32))) =
      mask &&& maskOfBits bits := by
  rw [mask_of_selected_free_bits]
  induction bits with
  | nil => simp [maskOfBits]
  | cons bit rest ih =>
      change (if mask.getLsbD ((bit.toNat + 19) % 32) then
          outputMask bit ^^^
            List.foldr (fun bit acc =>
              if mask.getLsbD ((bit.toNat + 19) % 32) then
                outputMask bit ^^^ acc else acc) 0 rest
        else List.foldr (fun bit acc =>
          if mask.getLsbD ((bit.toNat + 19) % 32) then
            outputMask bit ^^^ acc else acc) 0 rest) =
        mask &&& (outputMask bit ^^^ maskOfBits rest)
      rw [mask_and_xor_distrib, ← selected_one_hot]
      by_cases h : mask.getLsbD ((bit.toNat + 19) % 32) <;>
        simp [h, ← ih]

theorem selected_free_bits_exact_mask (mask : Word) :
    maskOfBits (selectedFreeBits mask) = mask &&& freeB3Mask := by
  rw [selectedFreeBits, filtered_mask_eq_and,
    free_input_bits_match_output_mask]

/-- The actual fixed-list incremental search selects the requested submask,
    yields exactly the inverse candidate block, and preserves the MD4 state
    through b5 for every submask of the certified 19-bit free mask. -/
theorem generated_selected_incremental_candidates_preserve_b5
    (mask : Word) (subset : mask &&& freeB3Mask = mask) :
    let block := Cryptopals.MD4Path55.generatedBlock
    naitoIncrementalCandidate block (selectedFreeBits mask) =
      naitoMaskedCandidate block mask ∧
    firstRoundPrefix Cryptopals.MD4.initial
      (naitoIncrementalCandidate block (selectedFreeBits mask)) 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16 ∧
    Cryptopals.MD4SecondRound55.secondPrefix
      (naitoIncrementalCandidate block (selectedFreeBits mask)) 4 =
      Cryptopals.MD4SecondRound55.secondPrefix block 4 := by
  have exactMask : maskOfBits (selectedFreeBits mask) = mask := by
    rw [selected_free_bits_exact_mask, subset]
  have sameBlock := naito_incremental_candidate_eq_direct
    Cryptopals.MD4Path55.generatedBlock (selectedFreeBits mask)
  rw [exactMask] at sameBlock
  have preserved := generated_all_submask_blocks_preserve_b5 mask subset
  dsimp at preserved ⊢
  rw [sameBlock]
  exact ⟨rfl, preserved.1, preserved.2⟩

end Cryptopals.MD4NaitoThird55
