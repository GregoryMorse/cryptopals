import MD4WangFifteenthDifference55
import Mathlib.Tactic.IntervalCases
import Mathlib.Tactic.Ring

set_option autoImplicit false

namespace Cryptopals.MD4WangSixteenthDifference55

open Cryptopals.MD4TailTrace55
open Cryptopals.MD4WangFifteenthDifference55

abbrev Word := BitVec 32
abbrev WordBlock := Cryptopals.MD4WordEncoding55.WordBlock

/-- The c4 selector rejects all changed d4 bits and selects unchanged
    data at the two changed a4 bits. -/
theorem choose_b4_shielded (c4 d4 a4 : Word)
    (c22 : c4.getLsbD 22 = true)
    (c25 : c4.getLsbD 25 = true)
    (c26 : c4.getLsbD 26 = false)
    (c28 : c4.getLsbD 28 = false)
    (c29 : c4.getLsbD 29 = false) :
    Cryptopals.MD4ModificationCore.choose
      c4 (d4 ^^^ 0x34000000) (a4 ^^^ 0x02400000) =
    Cryptopals.MD4ModificationCore.choose c4 d4 a4 := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro i hi
  simp only [Cryptopals.MD4ModificationCore.choose,
    BitVec.getLsbD_or, BitVec.getLsbD_and, BitVec.getLsbD_not,
    BitVec.getLsbD_xor]
  interval_cases i <;> simp_all

private theorem sixteenth_state_words (block : WordBlock) :
    (traceAt block 15)[1] = Cryptopals.MD4Path55.stepWord block 14 ∧
    (traceAt block 15)[2] = Cryptopals.MD4Path55.stepWord block 13 ∧
    (traceAt block 15)[3] = Cryptopals.MD4Path55.stepWord block 12 := by
  refine ⟨(step_word_eq_trace_at block 14 (by decide)).symm, ?_, ?_⟩
  · rw [trace_step_two block 14]
    exact (step_word_eq_trace_at block 13 (by decide)).symm
  · rw [trace_step_three block 14, trace_step_two block 13]
    exact (step_word_eq_trace_at block 12 (by decide)).symm

theorem full_path_sixteenth_state_differences (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 15
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 15
    right[0] = left[0] ^^^ 0x80000000 ∧
    right[1] = left[1] ∧
    right[2] = left[2] ^^^ 0x34000000 ∧
    right[3] = left[3] ^^^ 0x02400000 := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ :=
    full_path_fifteenth_state_differences block path
  refine ⟨?_, ?_, ?_, ?_⟩
  · rw [trace_step_zero, trace_step_zero]
    exact h3
  · simpa only [step_word_eq_trace_at
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 14 (by decide),
      step_word_eq_trace_at block 14 (by decide)] using
      full_path_fifteenth_output_equal block path
  · rw [trace_step_two, trace_step_two]
    exact h1
  · rw [trace_step_three, trace_step_three]
    exact h2


theorem full_path_sixteenth_c4_guards (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 14).getLsbD 22 = true ∧
    (Cryptopals.MD4Path55.stepWord block 14).getLsbD 25 = true ∧
    (Cryptopals.MD4Path55.stepWord block 14).getLsbD 26 = false ∧
    (Cryptopals.MD4Path55.stepWord block 14).getLsbD 28 = false ∧
    (Cryptopals.MD4Path55.stepWord block 14).getLsbD 29 = false := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · have selected := (List.all_eq_true.mp path)
      (⟨14, 22, false, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by simp [Cryptopals.MD4Path55.allConditions,
        Cryptopals.MD4Path55.firstConditions5])
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := (List.all_eq_true.mp path)
      (⟨14, 25, false, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by simp [Cryptopals.MD4Path55.allConditions,
        Cryptopals.MD4Path55.firstConditions5])
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := (List.all_eq_true.mp path)
      (⟨14, 26, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by simp [Cryptopals.MD4Path55.allConditions,
        Cryptopals.MD4Path55.firstConditions5])
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := (List.all_eq_true.mp path)
      (⟨14, 28, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by simp [Cryptopals.MD4Path55.allConditions,
        Cryptopals.MD4Path55.firstConditions5])
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := (List.all_eq_true.mp path)
      (⟨14, 29, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by simp [Cryptopals.MD4Path55.allConditions,
        Cryptopals.MD4Path55.firstConditions5])
    simpa [Cryptopals.MD4Path55.holds] using selected

theorem full_path_sixteenth_choice_unchanged (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 15
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 15
    Cryptopals.MD4ModificationCore.choose right[1] right[2] right[3] =
      Cryptopals.MD4ModificationCore.choose left[1] left[2] left[3] := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ :=
    full_path_sixteenth_state_differences block path
  rw [h1, h2, h3]
  obtain ⟨c4, d4, a4⟩ := sixteenth_state_words block
  rw [c4, d4, a4]
  obtain ⟨c22, c25, c26, c28, c29⟩ :=
    full_path_sixteenth_c4_guards block path
  exact choose_b4_shielded
    (Cryptopals.MD4Path55.stepWord block 14)
    (Cryptopals.MD4Path55.stepWord block 13)
    (Cryptopals.MD4Path55.stepWord block 12)
    c22 c25 c26 c28 c29

private theorem sixteenth_state_zero_word (block : WordBlock) :
    (traceAt block 15)[0] = Cryptopals.MD4Path55.stepWord block 11 := by
  rw [trace_step_zero block 14, trace_step_three block 13,
    trace_step_two block 12]
  exact (step_word_eq_trace_at block 11 (by decide)).symm

theorem full_path_sixteenth_first_word_positive_difference
    (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (traceAt (Cryptopals.MD4WordEncoding55.differentialBlock block) 15)[0] =
      (traceAt block 15)[0] + 0x80000000 := by
  rw [sixteenth_state_zero_word, sixteenth_state_zero_word block]
  exact Cryptopals.MD4WangTwelfthDifference55.full_path_twelfth_positive_difference
    block path

theorem wang_word_fifteen_unchanged (block : WordBlock) :
    (Cryptopals.MD4WordEncoding55.differentialBlock block)[15] =
      block[15] := by
  exact Cryptopals.MD4DifferentialSuffix55.wang_unchanged_word
    block 15 (by decide) (by decide) (by decide) (by decide)

private def sixteenthStepInput (block : WordBlock) : Word :=
  let state := traceAt block 15
  state[0] + Cryptopals.MD4ModificationCore.choose
    state[1] state[2] state[3] + block[15]

theorem full_path_sixteenth_input_difference (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    sixteenthStepInput (Cryptopals.MD4WordEncoding55.differentialBlock block) =
      sixteenthStepInput block + 0x80000000 := by
  have first := full_path_sixteenth_first_word_positive_difference block path
  have choice := full_path_sixteenth_choice_unchanged block path
  dsimp only at choice
  simp only [sixteenthStepInput]
  rw [first, choice, wang_word_fifteen_unchanged]
  ring

private theorem sixteenth_step_from_state (state : Cryptopals.MD4.State)
    (block : WordBlock) :
    (Cryptopals.MD4.roundStep state 0 15 block)[1] =
      (state[0] + Cryptopals.MD4ModificationCore.choose
        state[1] state[2] state[3] + block[15]).rotateLeft 19 := by
  simp only [Cryptopals.MD4.roundStep, Vector.getElem_mk]
  simp only [Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift,
    ite_true]
  change (state[0] +
      (state[1] &&& state[2] ||| ~~~state[1] &&& state[3]) +
      block.toList.getD 15 0 + 0).rotateLeft 19 =
    (state[0] + Cryptopals.MD4ModificationCore.choose
      state[1] state[2] state[3] + block[15]).rotateLeft 19
  rw [List.getD_eq_getElem block.toList 0 (by simp)]
  rw [Vector.getElem_toList]
  simp only [add_zero, Cryptopals.MD4ModificationCore.choose]

theorem sixteenth_step_word_is_rotated_input (block : WordBlock) :
    Cryptopals.MD4Path55.stepWord block 15 =
      (sixteenthStepInput block).rotateLeft 19 := by
  rw [step_word_eq_trace_at block 15 (by decide), trace_at_succ]
  exact sixteenth_step_from_state (traceAt block 15) block

theorem full_path_sixteenth_b4_bit_18_clear (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 15).getLsbD 18 = false := by
  have selected := (List.all_eq_true.mp path)
    (⟨15, 18, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.firstConditions5])
  simpa [Cryptopals.MD4Path55.holds] using selected

theorem full_path_sixteenth_output_toggle (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 15 =
      Cryptopals.MD4Path55.stepWord block 15 ^^^ 0x00040000 := by
  rw [sixteenth_step_word_is_rotated_input,
    sixteenth_step_word_is_rotated_input block,
    full_path_sixteenth_input_difference block path,
    Cryptopals.MD4WangFirstDifference55.high_bit_add_eq_xor,
    Cryptopals.MD4WangFourthDifference55.rotateLeft_xor_19]
  congr 1

/-- Wang Table 5, operation 16 (zero-indexed 15): b4 gains bit 18. -/
theorem full_path_sixteenth_positive_difference (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 15 =
      Cryptopals.MD4Path55.stepWord block 15 + 0x00040000 := by
  rw [full_path_sixteenth_output_toggle block path]
  change Cryptopals.MD4Path55.stepWord block 15 ^^^
      BitVec.twoPow 32 18 =
    Cryptopals.MD4Path55.stepWord block 15 +
      BitVec.twoPow 32 18
  exact (Cryptopals.MD4WangSeventhDifference55.add_onehot_eq_xor_of_clear
    _ 18 (full_path_sixteenth_b4_bit_18_clear block path)).symm

end Cryptopals.MD4WangSixteenthDifference55
