import MD4WangEleventhDifference55
import Mathlib.Tactic.IntervalCases

set_option autoImplicit false

namespace Cryptopals.MD4WangTwelfthDifference55

open Cryptopals.MD4TailTrace55
open Cryptopals.MD4WangEleventhDifference55

abbrev Word := BitVec 32
abbrev WordBlock := Cryptopals.MD4WordEncoding55.WordBlock

/-- At b3, c3 selects unchanged data at bit 16 and rejects every changed
    d3 bit. Its changed bit-29 selector sees equal d3 and a3 data. -/
theorem choose_b3_shielded (c3 d3 a3 : Word)
    (c16 : c3.getLsbD 16 = true)
    (c19 : c3.getLsbD 19 = false)
    (c20 : c3.getLsbD 20 = false)
    (c21 : c3.getLsbD 21 = false)
    (c22 : c3.getLsbD 22 = false)
    (c25 : c3.getLsbD 25 = false)
    (same29 : d3.getLsbD 29 = a3.getLsbD 29) :
    Cryptopals.MD4ModificationCore.choose
      (c3 ^^^ 0x20000000) (d3 ^^^ 0x02780000)
      (a3 ^^^ 0x00010000) =
    Cryptopals.MD4ModificationCore.choose c3 d3 a3 := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro i hi
  simp only [Cryptopals.MD4ModificationCore.choose,
    BitVec.getLsbD_or, BitVec.getLsbD_and, BitVec.getLsbD_not,
    BitVec.getLsbD_xor]
  interval_cases i <;> simp_all
  case «29» => exact Bool.or_comm _ _

private theorem twelfth_state_words (block : WordBlock) :
    (traceAt block 11)[1] = Cryptopals.MD4Path55.stepWord block 10 ∧
    (traceAt block 11)[2] = Cryptopals.MD4Path55.stepWord block 9 ∧
    (traceAt block 11)[3] = Cryptopals.MD4Path55.stepWord block 8 := by
  refine ⟨(step_word_eq_trace_at block 10 (by decide)).symm, ?_, ?_⟩
  · rw [trace_step_two block 10]
    exact (step_word_eq_trace_at block 9 (by decide)).symm
  · rw [trace_step_three block 10, trace_step_two block 9]
    exact (step_word_eq_trace_at block 8 (by decide)).symm

theorem full_path_twelfth_state_differences (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 11
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 11
    right[0] = left[0] ^^^ 0x00007000 ∧
    right[1] = left[1] ^^^ 0x20000000 ∧
    right[2] = left[2] ^^^ 0x02780000 ∧
    right[3] = left[3] ^^^ 0x00010000 := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ :=
    full_path_eleventh_state_differences block path
  refine ⟨?_, ?_, ?_, ?_⟩
  · rw [trace_step_zero, trace_step_zero]
    exact h3
  · simpa only [step_word_eq_trace_at
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 10 (by decide),
      step_word_eq_trace_at block 10 (by decide)] using
      full_path_eleventh_output_toggle block path
  · rw [trace_step_two, trace_step_two]
    exact h1
  · rw [trace_step_three, trace_step_three]
    exact h2


theorem full_path_twelfth_c3_guards (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 10).getLsbD 16 = true ∧
    (Cryptopals.MD4Path55.stepWord block 10).getLsbD 19 = false ∧
    (Cryptopals.MD4Path55.stepWord block 10).getLsbD 20 = false ∧
    (Cryptopals.MD4Path55.stepWord block 10).getLsbD 21 = false ∧
    (Cryptopals.MD4Path55.stepWord block 10).getLsbD 22 = false ∧
    (Cryptopals.MD4Path55.stepWord block 10).getLsbD 25 = false := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
  · have selected := (List.all_eq_true.mp path)
      (⟨10, 16, false, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by simp [Cryptopals.MD4Path55.allConditions,
        Cryptopals.MD4Path55.firstConditions3])
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := (List.all_eq_true.mp path)
      (⟨10, 19, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by simp [Cryptopals.MD4Path55.allConditions,
        Cryptopals.MD4Path55.firstConditions3])
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := (List.all_eq_true.mp path)
      (⟨10, 20, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by simp [Cryptopals.MD4Path55.allConditions,
        Cryptopals.MD4Path55.firstConditions3])
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := (List.all_eq_true.mp path)
      (⟨10, 21, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by simp [Cryptopals.MD4Path55.allConditions,
        Cryptopals.MD4Path55.firstConditions3])
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := (List.all_eq_true.mp path)
      (⟨10, 22, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by simp [Cryptopals.MD4Path55.allConditions,
        Cryptopals.MD4Path55.firstConditions3])
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := (List.all_eq_true.mp path)
      (⟨10, 25, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by simp [Cryptopals.MD4Path55.allConditions,
        Cryptopals.MD4Path55.firstConditions3])
    simpa [Cryptopals.MD4Path55.holds] using selected

theorem full_path_twelfth_d3_a3_same29 (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 9).getLsbD 29 =
      (Cryptopals.MD4Path55.stepWord block 8).getLsbD 29 := by
  have selected := (List.all_eq_true.mp path)
    (⟨9, 29, true, 8, 29⟩ : Cryptopals.MD4Path55.BitCondition)
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.firstConditions3])
  simpa [Cryptopals.MD4Path55.holds] using selected

theorem full_path_twelfth_choice_unchanged (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 11
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 11
    Cryptopals.MD4ModificationCore.choose right[1] right[2] right[3] =
      Cryptopals.MD4ModificationCore.choose left[1] left[2] left[3] := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ :=
    full_path_twelfth_state_differences block path
  rw [h1, h2, h3]
  obtain ⟨c3, d3, a3⟩ := twelfth_state_words block
  rw [c3, d3, a3]
  obtain ⟨c16, c19, c20, c21, c22, c25⟩ :=
    full_path_twelfth_c3_guards block path
  exact choose_b3_shielded
    (Cryptopals.MD4Path55.stepWord block 10)
    (Cryptopals.MD4Path55.stepWord block 9)
    (Cryptopals.MD4Path55.stepWord block 8)
    c16 c19 c20 c21 c22 c25
    (full_path_twelfth_d3_a3_same29 block path)

private theorem twelfth_state_zero_word (block : WordBlock) :
    (traceAt block 11)[0] = Cryptopals.MD4Path55.stepWord block 7 := by
  rw [trace_step_zero block 10, trace_step_three block 9,
    trace_step_two block 8]
  exact (step_word_eq_trace_at block 7 (by decide)).symm

theorem full_path_twelfth_first_word_positive_difference
    (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (traceAt (Cryptopals.MD4WordEncoding55.differentialBlock block) 11)[0] =
      (traceAt block 11)[0] + 0x00001000 := by
  rw [twelfth_state_zero_word, twelfth_state_zero_word block]
  exact Cryptopals.MD4WangEighthDifference55.full_path_eighth_positive_difference
    block path

theorem wang_word_eleven_unchanged (block : WordBlock) :
    (Cryptopals.MD4WordEncoding55.differentialBlock block)[11] =
      block[11] := by
  exact Cryptopals.MD4DifferentialSuffix55.wang_unchanged_word
    block 11 (by decide) (by decide) (by decide) (by decide)

private def twelfthStepInput (block : WordBlock) : Word :=
  let state := traceAt block 11
  state[0] + Cryptopals.MD4ModificationCore.choose
    state[1] state[2] state[3] + block[11]

theorem full_path_twelfth_input_difference (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    twelfthStepInput (Cryptopals.MD4WordEncoding55.differentialBlock block) =
      twelfthStepInput block + 0x00001000 := by
  have first := full_path_twelfth_first_word_positive_difference block path
  have choice := full_path_twelfth_choice_unchanged block path
  dsimp only at choice
  simp only [twelfthStepInput]
  rw [first, choice, wang_word_eleven_unchanged]
  ring

private theorem twelfth_step_from_state (state : Cryptopals.MD4.State)
    (block : WordBlock) :
    (Cryptopals.MD4.roundStep state 0 11 block)[1] =
      (state[0] + Cryptopals.MD4ModificationCore.choose
        state[1] state[2] state[3] + block[11]).rotateLeft 19 := by
  simp only [Cryptopals.MD4.roundStep, Vector.getElem_mk]
  simp only [Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift,
    ite_true]
  change (state[0] +
      (state[1] &&& state[2] ||| ~~~state[1] &&& state[3]) +
      block.toList.getD 11 0 + 0).rotateLeft 19 =
    (state[0] + Cryptopals.MD4ModificationCore.choose
      state[1] state[2] state[3] + block[11]).rotateLeft 19
  rw [List.getD_eq_getElem block.toList 0 (by simp)]
  rw [Vector.getElem_toList]
  simp only [add_zero, Cryptopals.MD4ModificationCore.choose]

theorem twelfth_step_word_is_rotated_input (block : WordBlock) :
    Cryptopals.MD4Path55.stepWord block 11 =
      (twelfthStepInput block).rotateLeft 19 := by
  rw [step_word_eq_trace_at block 11 (by decide), trace_at_succ]
  exact twelfth_step_from_state (traceAt block 11) block

theorem full_path_twelfth_b3_bit_31_clear (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 11).getLsbD 31 = false := by
  have selected := (List.all_eq_true.mp path)
    (⟨11, 31, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.firstConditions4])
  simpa [Cryptopals.MD4Path55.holds] using selected

theorem full_path_twelfth_input_bit_12_clear (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (twelfthStepInput block).getLsbD 12 = false := by
  have h31 := full_path_twelfth_b3_bit_31_clear block path
  rw [twelfth_step_word_is_rotated_input,
    BitVec.getLsbD_rotateLeft] at h31
  simpa using h31

theorem full_path_twelfth_output_toggle (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 11 =
      Cryptopals.MD4Path55.stepWord block 11 ^^^ 0x80000000 := by
  have add12 : twelfthStepInput block + 0x00001000 =
      twelfthStepInput block ^^^ 0x00001000 := by
    change twelfthStepInput block + BitVec.twoPow 32 12 =
      twelfthStepInput block ^^^ BitVec.twoPow 32 12
    exact Cryptopals.MD4WangSeventhDifference55.add_onehot_eq_xor_of_clear
      _ 12 (full_path_twelfth_input_bit_12_clear block path)
  rw [twelfth_step_word_is_rotated_input,
    twelfth_step_word_is_rotated_input block,
    full_path_twelfth_input_difference block path,
    add12, Cryptopals.MD4WangFourthDifference55.rotateLeft_xor_19]
  congr 1

/-- Wang Table 5, operation 12 (zero-indexed 11): b3 gains bit 31. -/
theorem full_path_twelfth_positive_difference (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 11 =
      Cryptopals.MD4Path55.stepWord block 11 + 0x80000000 := by
  rw [full_path_twelfth_output_toggle block path]
  change Cryptopals.MD4Path55.stepWord block 11 ^^^
      BitVec.twoPow 32 31 =
    Cryptopals.MD4Path55.stepWord block 11 +
      BitVec.twoPow 32 31
  exact (Cryptopals.MD4WangSeventhDifference55.add_onehot_eq_xor_of_clear
    _ 31 (full_path_twelfth_b3_bit_31_clear block path)).symm

end Cryptopals.MD4WangTwelfthDifference55
