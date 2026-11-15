import MD4WangEleventhDifference55
import MD4Paper124Path55
import MD4Paper124SeventhDifference55
import MD4Paper124NinthDifference55
import MD4Paper124TenthDifference55

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 5000000
set_option maxRecDepth 4096

/-! Weaker corrected-paper path. Public word algebra is reused from
MD4WangEleventhDifference55; only path-dependent results and private support are rechecked.
Generated candidates require source/name acceptance. -/
namespace Cryptopals.MD4Paper124EleventhDifference55

open Cryptopals.MD4TailTrace55
open Cryptopals.MD4WangTenthDifference55
open Cryptopals.MD4WangEleventhDifference55

abbrev Word := @Cryptopals.MD4WangEleventhDifference55.Word

abbrev WordBlock := @Cryptopals.MD4WangEleventhDifference55.WordBlock

private theorem eleventh_state_words (block : WordBlock) :
    (traceAt block 10)[1] = Cryptopals.MD4Path55.stepWord block 9 ∧
    (traceAt block 10)[2] = Cryptopals.MD4Path55.stepWord block 8 ∧
    (traceAt block 10)[3] = Cryptopals.MD4Path55.stepWord block 7 := by
  refine ⟨(step_word_eq_trace_at block 9 (by decide)).symm, ?_, ?_⟩
  · rw [trace_step_two block 9]
    exact (step_word_eq_trace_at block 8 (by decide)).symm
  · rw [trace_step_three block 9, trace_step_two block 8]
    exact (step_word_eq_trace_at block 7 (by decide)).symm

theorem full_path_eleventh_state_differences (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 10
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 10
    right[0] = left[0] ^^^ 0x003c0000 ∧
    right[1] = left[1] ^^^ 0x02780000 ∧
    right[2] = left[2] ^^^ 0x00010000 ∧
    right[3] = left[3] ^^^ 0x00007000 := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ :=
    Cryptopals.MD4Paper124TenthDifference55.full_path_tenth_state_differences block path
  refine ⟨?_, ?_, ?_, ?_⟩
  · rw [trace_step_zero, trace_step_zero]
    exact h3
  · simpa only [step_word_eq_trace_at
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 9 (by decide),
      step_word_eq_trace_at block 9 (by decide)] using
      Cryptopals.MD4Paper124TenthDifference55.full_path_tenth_output_toggle block path
  · rw [trace_step_two, trace_step_two]
    exact h1
  · rw [trace_step_three, trace_step_three]
    exact h2


theorem full_path_eleventh_d3_guards (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 9).getLsbD 12 = true ∧
    (Cryptopals.MD4Path55.stepWord block 9).getLsbD 13 = true ∧
    (Cryptopals.MD4Path55.stepWord block 9).getLsbD 14 = true ∧
    (Cryptopals.MD4Path55.stepWord block 9).getLsbD 16 = false := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · have selected := (List.all_eq_true.mp path)
      (⟨9, 12, false, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by decide)
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := (List.all_eq_true.mp path)
      (⟨9, 13, false, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by decide)
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := (List.all_eq_true.mp path)
      (⟨9, 14, false, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by decide)
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := (List.all_eq_true.mp path)
      (⟨9, 16, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by decide)
    simpa [Cryptopals.MD4Path55.holds] using selected

theorem full_path_eleventh_equal_selector_data (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 8).getLsbD 22 =
      (Cryptopals.MD4Path55.stepWord block 7).getLsbD 22 ∧
    (Cryptopals.MD4Path55.stepWord block 8).getLsbD 25 =
      (Cryptopals.MD4Path55.stepWord block 7).getLsbD 25 := by
  have h22 := (List.all_eq_true.mp path)
    (⟨8, 22, true, 7, 22⟩ : Cryptopals.MD4Path55.BitCondition)
    (by decide)
  have h25 := (List.all_eq_true.mp path)
    (⟨8, 25, true, 7, 25⟩ : Cryptopals.MD4Path55.BitCondition)
    (by decide)
  exact ⟨by simpa [Cryptopals.MD4Path55.holds] using h22,
    by simpa [Cryptopals.MD4Path55.holds] using h25⟩

theorem full_path_eleventh_choice_difference (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 10
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 10
    Cryptopals.MD4ModificationCore.choose right[1] right[2] right[3] =
      Cryptopals.MD4ModificationCore.choose left[1] left[2] left[3] ^^^
        0x00200000 := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ :=
    Cryptopals.MD4Paper124EleventhDifference55.full_path_eleventh_state_differences block path
  rw [h1, h2, h3]
  obtain ⟨d3, a3, b2⟩ := eleventh_state_words block
  rw [d3, a3, b2]
  obtain ⟨d12, d13, d14, d16⟩ :=
    Cryptopals.MD4Paper124EleventhDifference55.full_path_eleventh_d3_guards block path
  obtain ⟨_, _, _, a18, a19, a20, a21⟩ :=
    Cryptopals.MD4Paper124TenthDifference55.full_path_tenth_selector_guards block path
  obtain ⟨_, b19, b20, b21⟩ :=
    Cryptopals.MD4Paper124NinthDifference55.full_path_b2_high_bits_clear
      block path
  obtain ⟨same22, same25⟩ :=
    Cryptopals.MD4Paper124EleventhDifference55.full_path_eleventh_equal_selector_data block path
  exact Cryptopals.MD4WangEleventhDifference55.choose_c3_bit_21_effect
    (Cryptopals.MD4Path55.stepWord block 9)
    (Cryptopals.MD4Path55.stepWord block 8)
    (Cryptopals.MD4Path55.stepWord block 7)
    d12 d13 d14 d16 a19 a20 a21 b19 b20 b21
    same22 same25

theorem full_path_eleventh_choice_bit_21_set (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4ModificationCore.choose
      (traceAt block 10)[1] (traceAt block 10)[2]
      (traceAt block 10)[3]).getLsbD 21 = true := by
  obtain ⟨d3, a3, _⟩ := eleventh_state_words block
  rw [d3, a3]
  have d21 := (Cryptopals.MD4Paper124TenthDifference55.full_path_tenth_output_bits block path).2.2.1
  have a21 := (Cryptopals.MD4Paper124TenthDifference55.full_path_tenth_selector_guards block path).2.2.2.2.2.2
  simp [Cryptopals.MD4ModificationCore.choose, d21, a21]

theorem full_path_eleventh_choice_signed_difference (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 10
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 10
    Cryptopals.MD4ModificationCore.choose right[1] right[2] right[3] =
      Cryptopals.MD4ModificationCore.choose left[1] left[2] left[3] -
        0x00200000 := by
  dsimp only
  rw [Cryptopals.MD4Paper124EleventhDifference55.full_path_eleventh_choice_difference block path]
  change Cryptopals.MD4ModificationCore.choose
      (traceAt block 10)[1] (traceAt block 10)[2]
      (traceAt block 10)[3] ^^^ ((1 : Word) <<< (21 : BitVec 5).toNat) =
    Cryptopals.MD4ModificationCore.choose
      (traceAt block 10)[1] (traceAt block 10)[2]
      (traceAt block 10)[3] -
        ((1 : Word) <<< (21 : BitVec 5).toNat)
  exact (Cryptopals.MD4WangSeventhDifference55.subtract_onehot_eq_xor_of_set
    _ 21 (Cryptopals.MD4Paper124EleventhDifference55.full_path_eleventh_choice_bit_21_set block path)).symm

private theorem eleventh_state_zero_word (block : WordBlock) :
    (traceAt block 10)[0] = Cryptopals.MD4Path55.stepWord block 6 := by
  rw [trace_step_zero block 9, trace_step_three block 8,
    trace_step_two block 7]
  exact (step_word_eq_trace_at block 6 (by decide)).symm

theorem full_path_eleventh_first_word_signed_difference
    (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (traceAt (Cryptopals.MD4WordEncoding55.differentialBlock block) 10)[0] =
      (traceAt block 10)[0] - 0x00040000 + 0x00200000 := by
  rw [eleventh_state_zero_word, eleventh_state_zero_word block]
  exact Cryptopals.MD4Paper124SeventhDifference55.full_path_seventh_signed_difference
    block path

private def eleventhStepInput (block : WordBlock) : Word :=
  let state := traceAt block 10
  state[0] + Cryptopals.MD4ModificationCore.choose
    state[1] state[2] state[3] + block[10]

theorem full_path_eleventh_input_difference (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    eleventhStepInput (Cryptopals.MD4WordEncoding55.differentialBlock block) =
      eleventhStepInput block - 0x00040000 := by
  have first := Cryptopals.MD4Paper124EleventhDifference55.full_path_eleventh_first_word_signed_difference block path
  have choice := Cryptopals.MD4Paper124EleventhDifference55.full_path_eleventh_choice_signed_difference block path
  dsimp only at choice
  simp only [eleventhStepInput]
  rw [first, choice, Cryptopals.MD4WangEleventhDifference55.wang_word_ten_unchanged]
  ring

private theorem eleventh_step_from_state (state : Cryptopals.MD4.State)
    (block : WordBlock) :
    (Cryptopals.MD4.roundStep state 0 10 block)[1] =
      (state[0] + Cryptopals.MD4ModificationCore.choose
        state[1] state[2] state[3] + block[10]).rotateLeft 11 := by
  simp only [Cryptopals.MD4.roundStep, Vector.getElem_mk]
  simp only [Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift,
    ite_true]
  change (state[0] +
      (state[1] &&& state[2] ||| ~~~state[1] &&& state[3]) +
      block.toList.getD 10 0 + 0).rotateLeft 11 =
    (state[0] + Cryptopals.MD4ModificationCore.choose
      state[1] state[2] state[3] + block[10]).rotateLeft 11
  rw [List.getD_eq_getElem block.toList 0 (by simp)]
  rw [Vector.getElem_toList]
  simp only [add_zero, Cryptopals.MD4ModificationCore.choose]

private theorem eleventh_step_word_is_rotated_input (block : WordBlock) :
    Cryptopals.MD4Path55.stepWord block 10 =
      (eleventhStepInput block).rotateLeft 11 := by
  rw [step_word_eq_trace_at block 10 (by decide), trace_at_succ]
  exact eleventh_step_from_state (traceAt block 10) block

theorem full_path_eleventh_c3_bit_29_set (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 10).getLsbD 29 = true := by
  have selected := (List.all_eq_true.mp path)
    (⟨10, 29, false, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
    (by decide)
  simpa [Cryptopals.MD4Path55.holds] using selected

theorem full_path_eleventh_input_bit_18_set (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (eleventhStepInput block).getLsbD 18 = true := by
  have h29 := Cryptopals.MD4Paper124EleventhDifference55.full_path_eleventh_c3_bit_29_set block path
  rw [eleventh_step_word_is_rotated_input,
    BitVec.getLsbD_rotateLeft] at h29
  simpa using h29

theorem full_path_eleventh_output_toggle (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 10 =
      Cryptopals.MD4Path55.stepWord block 10 ^^^ 0x20000000 := by
  have sub18 : eleventhStepInput block - 0x00040000 =
      eleventhStepInput block ^^^ 0x00040000 := by
    change eleventhStepInput block -
      ((1 : Word) <<< (18 : BitVec 5).toNat) =
      eleventhStepInput block ^^^
        ((1 : Word) <<< (18 : BitVec 5).toNat)
    exact Cryptopals.MD4WangSeventhDifference55.subtract_onehot_eq_xor_of_set
      _ 18 (Cryptopals.MD4Paper124EleventhDifference55.full_path_eleventh_input_bit_18_set block path)
  rw [eleventh_step_word_is_rotated_input,
    eleventh_step_word_is_rotated_input block,
    Cryptopals.MD4Paper124EleventhDifference55.full_path_eleventh_input_difference block path,
    sub18, Cryptopals.MD4C6Bit32Correction55.rotateLeft_xor_11]
  congr 1

/-- Wang Table 5, operation 11 (zero-indexed 10): c3 loses bit 29. -/
theorem full_path_eleventh_negative_difference (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 10 =
      Cryptopals.MD4Path55.stepWord block 10 - 0x20000000 := by
  rw [Cryptopals.MD4Paper124EleventhDifference55.full_path_eleventh_output_toggle block path]
  change Cryptopals.MD4Path55.stepWord block 10 ^^^
      ((1 : Word) <<< (29 : BitVec 5).toNat) =
    Cryptopals.MD4Path55.stepWord block 10 -
      ((1 : Word) <<< (29 : BitVec 5).toNat)
  exact (Cryptopals.MD4WangSeventhDifference55.subtract_onehot_eq_xor_of_set
    _ 29 (Cryptopals.MD4Paper124EleventhDifference55.full_path_eleventh_c3_bit_29_set block path)).symm


end Cryptopals.MD4Paper124EleventhDifference55
