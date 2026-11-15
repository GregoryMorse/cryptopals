import MD4WangEighteenthDifference55
import MD4Paper124Path55
import MD4Paper124FourteenthDifference55
import MD4Paper124SeventeenthDifference55

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 5000000
set_option maxRecDepth 4096

/-! Weaker corrected-paper path. Public word algebra is reused from
MD4WangEighteenthDifference55; only path-dependent results and private support are rechecked.
Generated candidates require source/name acceptance. -/
namespace Cryptopals.MD4Paper124EighteenthDifference55

open Cryptopals.MD4TailTrace55
open Cryptopals.MD4WangEighteenthDifference55

abbrev Word := @Cryptopals.MD4WangEighteenthDifference55.Word

abbrev WordBlock := @Cryptopals.MD4WangEighteenthDifference55.WordBlock

private theorem later_guard (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true)
    (condition : Cryptopals.MD4Path55.BitCondition)
    (member : condition ∈ Cryptopals.MD4Paper124Path55.conditions) :
    Cryptopals.MD4Path55.holds block condition = true :=
  (List.all_eq_true.mp path) condition member

theorem full_path_a5_output_toggle (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 16 =
      Cryptopals.MD4Path55.stepWord block 16 ^^^ 0x96000000 := by
  rw [Cryptopals.MD4Paper124SeventeenthDifference55.full_path_seventeenth_positive_difference
    block path]
  apply Cryptopals.MD4WangEighteenthDifference55.a5_signed_difference_is_xor
  · have h := later_guard block path ⟨16, 25, false, 49, 0⟩
      (by decide)
    simpa [Cryptopals.MD4Path55.holds] using h
  · have h := later_guard block path ⟨16, 26, true, 49, 0⟩
      (by decide)
    simpa [Cryptopals.MD4Path55.holds] using h
  · have h := later_guard block path ⟨16, 28, false, 49, 0⟩
      (by decide)
    simpa [Cryptopals.MD4Path55.holds] using h
  · have h := later_guard block path ⟨16, 31, false, 49, 0⟩
      (by decide)
    simpa [Cryptopals.MD4Path55.holds] using h

theorem full_path_eighteenth_state_differences (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 17
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 17
    right[0] = left[0] ^^^ 0x34000000 ∧
    right[1] = left[1] ^^^ 0x96000000 ∧
    right[2] = left[2] ^^^ 0x00040000 ∧
    right[3] = left[3] := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ :=
    Cryptopals.MD4Paper124SeventeenthDifference55.full_path_second_round_entry_differences
      block path
  refine ⟨?_, ?_, ?_, ?_⟩
  · rw [trace_step_zero, trace_step_zero]
    exact h3
  · simpa only [step_word_eq_trace_at
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 16 (by decide),
      step_word_eq_trace_at block 16 (by decide)] using
      Cryptopals.MD4Paper124EighteenthDifference55.full_path_a5_output_toggle block path
  · rw [trace_step_two, trace_step_two]
    exact h1
  · rw [trace_step_three, trace_step_three]
    exact h2

/-- The `d5` majority change cancels the signed `d4` change after
    bits 18, 25 and 31 are shielded by the path relations. -/
private theorem eighteenth_state_words (block : WordBlock) :
    (traceAt block 17)[1] = Cryptopals.MD4Path55.stepWord block 16 ∧
    (traceAt block 17)[2] = Cryptopals.MD4Path55.stepWord block 15 ∧
    (traceAt block 17)[3] = Cryptopals.MD4Path55.stepWord block 14 := by
  refine ⟨(step_word_eq_trace_at block 16 (by decide)).symm, ?_, ?_⟩
  · rw [trace_step_two block 16]
    exact (step_word_eq_trace_at block 15 (by decide)).symm
  · rw [trace_step_three block 16, trace_step_two block 15]
    exact (step_word_eq_trace_at block 14 (by decide)).symm

private theorem path_guard (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true)
    (condition : Cryptopals.MD4Path55.BitCondition)
    (member : condition ∈ Cryptopals.MD4Paper124Path55.conditions) :
    Cryptopals.MD4Path55.holds block condition = true :=
  (List.all_eq_true.mp path) condition member

theorem full_path_d5_majority_toggle (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 17
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 17
    Cryptopals.MD4ModificationCore.majority right[1] right[2] right[3] =
      Cryptopals.MD4ModificationCore.majority left[1] left[2] left[3] ^^^
        0x14000000 := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ :=
    Cryptopals.MD4Paper124EighteenthDifference55.full_path_eighteenth_state_differences block path
  rw [h1, h2, h3]
  obtain ⟨a5, b4, c4⟩ := eighteenth_state_words block
  rw [a5, b4, c4]
  apply Cryptopals.MD4WangEighteenthDifference55.majority_d5_effect
  · have h := path_guard block path ⟨16, 18, true, 14, 18⟩
      (by decide)
    simpa [Cryptopals.MD4Path55.holds] using h
  · have h := path_guard block path ⟨15, 25, false, 49, 0⟩
      (by decide)
    simpa [Cryptopals.MD4Path55.holds] using h
  · have h := path_guard block path ⟨14, 25, false, 49, 0⟩
      (by decide)
    simpa [Cryptopals.MD4Path55.holds] using h
  · have h := path_guard block path ⟨16, 26, true, 49, 0⟩
      (by decide)
    simpa [Cryptopals.MD4Path55.holds] using h
  · have h := path_guard block path ⟨15, 26, false, 49, 0⟩
      (by decide)
    simpa [Cryptopals.MD4Path55.holds] using h
  · have h := path_guard block path ⟨14, 26, true, 49, 0⟩
      (by decide)
    simpa [Cryptopals.MD4Path55.holds] using h
  · have h := path_guard block path ⟨16, 28, false, 49, 0⟩
      (by decide)
    simpa [Cryptopals.MD4Path55.holds] using h
  · have h := path_guard block path ⟨15, 28, false, 49, 0⟩
      (by decide)
    simpa [Cryptopals.MD4Path55.holds] using h
  · have h := path_guard block path ⟨14, 28, true, 49, 0⟩
      (by decide)
    simpa [Cryptopals.MD4Path55.holds] using h
  · have h := path_guard block path ⟨15, 31, true, 14, 31⟩
      (by decide)
    simpa [Cryptopals.MD4Path55.holds] using h

theorem full_path_d5_majority_bits (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let state := traceAt block 17
    (Cryptopals.MD4ModificationCore.majority
      state[1] state[2] state[3]).getLsbD 26 = false ∧
    (Cryptopals.MD4ModificationCore.majority
      state[1] state[2] state[3]).getLsbD 28 = true := by
  dsimp only
  obtain ⟨a5, b4, c4⟩ := eighteenth_state_words block
  rw [a5, b4, c4]
  have a26 := path_guard block path ⟨16, 26, true, 49, 0⟩
    (by decide)
  have c26 := path_guard block path ⟨14, 26, true, 49, 0⟩
    (by decide)
  have a28 := path_guard block path ⟨16, 28, false, 49, 0⟩
    (by decide)
  have b28 := path_guard block path ⟨15, 28, false, 49, 0⟩
    (by decide)
  simp [Cryptopals.MD4Path55.holds] at a26 c26 a28 b28
  simp [Cryptopals.MD4ModificationCore.majority, a26, c26, a28, b28]

theorem full_path_d5_majority_signed_difference (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 17
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 17
    Cryptopals.MD4ModificationCore.majority right[1] right[2] right[3] =
      Cryptopals.MD4ModificationCore.majority left[1] left[2] left[3] +
        0x04000000 - 0x10000000 := by
  dsimp only
  rw [Cryptopals.MD4Paper124EighteenthDifference55.full_path_d5_majority_toggle block path]
  obtain ⟨h26, h28⟩ := Cryptopals.MD4Paper124EighteenthDifference55.full_path_d5_majority_bits block path
  exact Cryptopals.MD4WangEighteenthDifference55.clear_set_majority_xor_signed _ h26 h28

private theorem d5_state_zero_word (block : WordBlock) :
    (traceAt block 17)[0] = Cryptopals.MD4Path55.stepWord block 13 := by
  rw [trace_step_zero block 16, trace_step_three block 15,
    trace_step_two block 14]
  exact (step_word_eq_trace_at block 13 (by decide)).symm

theorem full_path_d5_first_word_signed_difference (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (traceAt (Cryptopals.MD4WordEncoding55.differentialBlock block) 17)[0] =
      (traceAt block 17)[0] - 0x04000000 + 0x10000000 := by
  rw [d5_state_zero_word, d5_state_zero_word block]
  exact Cryptopals.MD4Paper124FourteenthDifference55.full_path_fourteenth_signed_difference
    block path

private def d5StepInput (block : WordBlock) : Word :=
  let state := traceAt block 17
  state[0] + Cryptopals.MD4ModificationCore.majority
    state[1] state[2] state[3] + block[4] + 0x5a827999

theorem full_path_d5_input_equal (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    d5StepInput (Cryptopals.MD4WordEncoding55.differentialBlock block) =
      d5StepInput block := by
  have first := Cryptopals.MD4Paper124EighteenthDifference55.full_path_d5_first_word_signed_difference block path
  have majority := Cryptopals.MD4Paper124EighteenthDifference55.full_path_d5_majority_signed_difference block path
  dsimp only at majority
  simp only [d5StepInput]
  rw [first, majority]
  have word4 := Cryptopals.MD4DifferentialSuffix55.wang_unchanged_word
    block 4 (by decide) (by decide) (by decide) (by decide)
  rw [word4]
  ring

private theorem d5_step_word_is_rotated_input (block : WordBlock) :
    Cryptopals.MD4Path55.stepWord block 17 =
      (d5StepInput block).rotateLeft 5 := by
  rw [step_word_eq_trace_at block 17 (by decide), trace_at_succ]
  simp only [show 17 / 16 = 1 by decide,
    show 17 % 16 = 1 by decide]
  rw [Cryptopals.MD4ModificationCore.second_round_step_output]
  simp only [Cryptopals.MD4ModificationCore.forwardSecond,
    Cryptopals.MD4ModificationCore.forwardWord,
    Cryptopals.MD4ModificationCore.inputWord,
    show Cryptopals.MD4.wordIndex 1 1 = 4 by decide,
    show Cryptopals.MD4.shift 1 1 = 5 by decide]
  rw [List.getD_eq_getElem block.toList 0 (by simp),
    Vector.getElem_toList]
  rfl

/-- The second round's `d5` output is identical for the paired blocks;
    its two signed input changes cancel before rotation. -/
theorem full_path_eighteenth_output_equal (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 17 =
      Cryptopals.MD4Path55.stepWord block 17 := by
  rw [d5_step_word_is_rotated_input,
    d5_step_word_is_rotated_input block,
    Cryptopals.MD4Paper124EighteenthDifference55.full_path_d5_input_equal block path]


end Cryptopals.MD4Paper124EighteenthDifference55
