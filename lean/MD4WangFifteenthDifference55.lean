import MD4WangFourteenthDifference55
import Mathlib.Tactic.IntervalCases
import Mathlib.Tactic.Ring

set_option autoImplicit false

namespace Cryptopals.MD4WangFifteenthDifference55

open Cryptopals.MD4TailTrace55
open Cryptopals.MD4WangFourteenthDifference55

abbrev Word := BitVec 32
abbrev WordBlock := Cryptopals.MD4WordEncoding55.WordBlock

/-- At c4, the a4 and b3 data changes are shielded by d4; the d4
    selector changes reach the chooser only at bit 29. -/
theorem choose_c4_bit_29_effect (d4 a4 b3 : Word)
    (d22 : d4.getLsbD 22 = false)
    (d25 : d4.getLsbD 25 = false)
    (d31 : d4.getLsbD 31 = true)
    (same26 : a4.getLsbD 26 = b3.getLsbD 26)
    (same28 : a4.getLsbD 28 = b3.getLsbD 28)
    (a29 : a4.getLsbD 29 = true)
    (b29 : b3.getLsbD 29 = false) :
    Cryptopals.MD4ModificationCore.choose
      (d4 ^^^ 0x34000000) (a4 ^^^ 0x02400000)
      (b3 ^^^ 0x80000000) =
    Cryptopals.MD4ModificationCore.choose d4 a4 b3 ^^^
      0x20000000 := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro i hi
  simp only [Cryptopals.MD4ModificationCore.choose,
    BitVec.getLsbD_or, BitVec.getLsbD_and, BitVec.getLsbD_not,
    BitVec.getLsbD_xor]
  interval_cases i <;> simp_all
  case «26» => exact Bool.or_comm _ _
  case «28» => exact Bool.or_comm _ _

private theorem fifteenth_state_words (block : WordBlock) :
    (traceAt block 14)[1] = Cryptopals.MD4Path55.stepWord block 13 ∧
    (traceAt block 14)[2] = Cryptopals.MD4Path55.stepWord block 12 ∧
    (traceAt block 14)[3] = Cryptopals.MD4Path55.stepWord block 11 := by
  refine ⟨(step_word_eq_trace_at block 13 (by decide)).symm, ?_, ?_⟩
  · rw [trace_step_two block 13]
    exact (step_word_eq_trace_at block 12 (by decide)).symm
  · rw [trace_step_three block 13, trace_step_two block 12]
    exact (step_word_eq_trace_at block 11 (by decide)).symm

theorem full_path_fifteenth_state_differences (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 14
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 14
    right[0] = left[0] ^^^ 0x20000000 ∧
    right[1] = left[1] ^^^ 0x34000000 ∧
    right[2] = left[2] ^^^ 0x02400000 ∧
    right[3] = left[3] ^^^ 0x80000000 := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ :=
    full_path_fourteenth_state_differences block path
  refine ⟨?_, ?_, ?_, ?_⟩
  · rw [trace_step_zero, trace_step_zero]
    exact h3
  · simpa only [step_word_eq_trace_at
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 13 (by decide),
      step_word_eq_trace_at block 13 (by decide)] using
      full_path_fourteenth_output_toggle block path
  · rw [trace_step_two, trace_step_two]
    exact h1
  · rw [trace_step_three, trace_step_three]
    exact h2


theorem full_path_fifteenth_d4_shields (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 13).getLsbD 22 = false ∧
    (Cryptopals.MD4Path55.stepWord block 13).getLsbD 25 = false ∧
    (Cryptopals.MD4Path55.stepWord block 13).getLsbD 31 = true := by
  refine ⟨?_, ?_, ?_⟩
  · have selected := (List.all_eq_true.mp path)
      (⟨13, 22, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by simp [Cryptopals.MD4Path55.allConditions,
        Cryptopals.MD4Path55.firstConditions4])
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := (List.all_eq_true.mp path)
      (⟨13, 25, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by simp [Cryptopals.MD4Path55.allConditions,
        Cryptopals.MD4Path55.firstConditions4])
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := (List.all_eq_true.mp path)
      (⟨13, 31, false, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by simp [Cryptopals.MD4Path55.allConditions,
        Cryptopals.MD4Path55.firstConditions5])
    simpa [Cryptopals.MD4Path55.holds] using selected

theorem full_path_fifteenth_a4_b3_same_bits (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 12).getLsbD 26 =
      (Cryptopals.MD4Path55.stepWord block 11).getLsbD 26 ∧
    (Cryptopals.MD4Path55.stepWord block 12).getLsbD 28 =
      (Cryptopals.MD4Path55.stepWord block 11).getLsbD 28 := by
  have h26 := (List.all_eq_true.mp path)
    (⟨12, 26, true, 11, 26⟩ : Cryptopals.MD4Path55.BitCondition)
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.firstConditions4])
  have h28 := (List.all_eq_true.mp path)
    (⟨12, 28, true, 11, 28⟩ : Cryptopals.MD4Path55.BitCondition)
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.firstConditions4])
  exact ⟨by simpa [Cryptopals.MD4Path55.holds] using h26,
    by simpa [Cryptopals.MD4Path55.holds] using h28⟩

theorem full_path_fifteenth_choice_difference (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 14
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 14
    Cryptopals.MD4ModificationCore.choose right[1] right[2] right[3] =
      Cryptopals.MD4ModificationCore.choose left[1] left[2] left[3] ^^^
        0x20000000 := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ :=
    full_path_fifteenth_state_differences block path
  rw [h1, h2, h3]
  obtain ⟨d4, a4, b3⟩ := fifteenth_state_words block
  rw [d4, a4, b3]
  obtain ⟨d22, d25, d31⟩ := full_path_fifteenth_d4_shields block path
  obtain ⟨same26, same28⟩ := full_path_fifteenth_a4_b3_same_bits block path
  have a29 := (full_path_fourteenth_a4_high_guards block path).1
  have b29 :=
    (Cryptopals.MD4WangThirteenthDifference55.full_path_thirteenth_b3_guards
      block path).2.2.2.2
  exact choose_c4_bit_29_effect
    (Cryptopals.MD4Path55.stepWord block 13)
    (Cryptopals.MD4Path55.stepWord block 12)
    (Cryptopals.MD4Path55.stepWord block 11)
    d22 d25 d31 same26 same28 a29 b29

theorem full_path_fifteenth_choice_bit_29_clear (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4ModificationCore.choose
      (traceAt block 14)[1] (traceAt block 14)[2]
      (traceAt block 14)[3]).getLsbD 29 = false := by
  obtain ⟨d4, _, b3⟩ := fifteenth_state_words block
  rw [d4, b3]
  have d29 := (full_path_fourteenth_d4_bits block path).2.2
  have b29 :=
    (Cryptopals.MD4WangThirteenthDifference55.full_path_thirteenth_b3_guards
      block path).2.2.2.2
  simp only [Cryptopals.MD4ModificationCore.choose,
    BitVec.getLsbD_or, BitVec.getLsbD_and, BitVec.getLsbD_not]
  simp_all

theorem full_path_fifteenth_choice_positive_difference (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 14
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 14
    Cryptopals.MD4ModificationCore.choose right[1] right[2] right[3] =
      Cryptopals.MD4ModificationCore.choose left[1] left[2] left[3] +
        0x20000000 := by
  dsimp only
  rw [full_path_fifteenth_choice_difference block path]
  change Cryptopals.MD4ModificationCore.choose
      (traceAt block 14)[1] (traceAt block 14)[2]
      (traceAt block 14)[3] ^^^ BitVec.twoPow 32 29 =
    Cryptopals.MD4ModificationCore.choose
      (traceAt block 14)[1] (traceAt block 14)[2]
      (traceAt block 14)[3] + BitVec.twoPow 32 29
  exact (Cryptopals.MD4WangSeventhDifference55.add_onehot_eq_xor_of_clear
    _ 29 (full_path_fifteenth_choice_bit_29_clear block path)).symm

private theorem fifteenth_state_zero_word (block : WordBlock) :
    (traceAt block 14)[0] = Cryptopals.MD4Path55.stepWord block 10 := by
  rw [trace_step_zero block 13, trace_step_three block 12,
    trace_step_two block 11]
  exact (step_word_eq_trace_at block 10 (by decide)).symm

theorem full_path_fifteenth_first_word_negative_difference
    (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (traceAt (Cryptopals.MD4WordEncoding55.differentialBlock block) 14)[0] =
      (traceAt block 14)[0] - 0x20000000 := by
  rw [fifteenth_state_zero_word, fifteenth_state_zero_word block]
  exact Cryptopals.MD4WangEleventhDifference55.full_path_eleventh_negative_difference
    block path

theorem wang_word_fourteen_unchanged (block : WordBlock) :
    (Cryptopals.MD4WordEncoding55.differentialBlock block)[14] =
      block[14] := by
  exact Cryptopals.MD4DifferentialSuffix55.wang_unchanged_word
    block 14 (by decide) (by decide) (by decide) (by decide)

private def fifteenthStepInput (block : WordBlock) : Word :=
  let state := traceAt block 14
  state[0] + Cryptopals.MD4ModificationCore.choose
    state[1] state[2] state[3] + block[14]

theorem full_path_fifteenth_input_equal (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    fifteenthStepInput (Cryptopals.MD4WordEncoding55.differentialBlock block) =
      fifteenthStepInput block := by
  have first := full_path_fifteenth_first_word_negative_difference block path
  have choice := full_path_fifteenth_choice_positive_difference block path
  dsimp only at choice
  simp only [fifteenthStepInput]
  rw [first, choice, wang_word_fourteen_unchanged]
  ring

private theorem fifteenth_step_from_state (state : Cryptopals.MD4.State)
    (block : WordBlock) :
    (Cryptopals.MD4.roundStep state 0 14 block)[1] =
      (state[0] + Cryptopals.MD4ModificationCore.choose
        state[1] state[2] state[3] + block[14]).rotateLeft 11 := by
  simp only [Cryptopals.MD4.roundStep, Vector.getElem_mk]
  simp only [Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift,
    ite_true]
  change (state[0] +
      (state[1] &&& state[2] ||| ~~~state[1] &&& state[3]) +
      block.toList.getD 14 0 + 0).rotateLeft 11 =
    (state[0] + Cryptopals.MD4ModificationCore.choose
      state[1] state[2] state[3] + block[14]).rotateLeft 11
  rw [List.getD_eq_getElem block.toList 0 (by simp)]
  rw [Vector.getElem_toList]
  simp only [add_zero, Cryptopals.MD4ModificationCore.choose]

theorem fifteenth_step_word_is_rotated_input (block : WordBlock) :
    Cryptopals.MD4Path55.stepWord block 14 =
      (fifteenthStepInput block).rotateLeft 11 := by
  rw [step_word_eq_trace_at block 14 (by decide), trace_at_succ]
  exact fifteenth_step_from_state (traceAt block 14) block

/-- Wang Table 5, operation 15 (zero-indexed 14): c4 is equal. -/
theorem full_path_fifteenth_output_equal (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 14 =
      Cryptopals.MD4Path55.stepWord block 14 := by
  rw [fifteenth_step_word_is_rotated_input,
    fifteenth_step_word_is_rotated_input block,
    full_path_fifteenth_input_equal block path]

end Cryptopals.MD4WangFifteenthDifference55
