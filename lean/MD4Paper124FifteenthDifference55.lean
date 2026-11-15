import MD4WangFifteenthDifference55
import MD4Paper124Path55
import MD4Paper124EleventhDifference55
import MD4Paper124ThirteenthDifference55
import MD4Paper124FourteenthDifference55

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 5000000
set_option maxRecDepth 4096

/-! Weaker corrected-paper path. Public word algebra is reused from
MD4WangFifteenthDifference55; only path-dependent results and private support are rechecked.
Generated candidates require source/name acceptance. -/
namespace Cryptopals.MD4Paper124FifteenthDifference55

open Cryptopals.MD4TailTrace55
open Cryptopals.MD4WangFourteenthDifference55
open Cryptopals.MD4WangFifteenthDifference55

abbrev Word := @Cryptopals.MD4WangFifteenthDifference55.Word

abbrev WordBlock := @Cryptopals.MD4WangFifteenthDifference55.WordBlock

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
    (path : Cryptopals.MD4Paper124Path55.conditions.all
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
    Cryptopals.MD4Paper124FourteenthDifference55.full_path_fourteenth_state_differences block path
  refine ⟨?_, ?_, ?_, ?_⟩
  · rw [trace_step_zero, trace_step_zero]
    exact h3
  · simpa only [step_word_eq_trace_at
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 13 (by decide),
      step_word_eq_trace_at block 13 (by decide)] using
      Cryptopals.MD4Paper124FourteenthDifference55.full_path_fourteenth_output_toggle block path
  · rw [trace_step_two, trace_step_two]
    exact h1
  · rw [trace_step_three, trace_step_three]
    exact h2


theorem full_path_fifteenth_d4_shields (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 13).getLsbD 22 = false ∧
    (Cryptopals.MD4Path55.stepWord block 13).getLsbD 25 = false ∧
    (Cryptopals.MD4Path55.stepWord block 13).getLsbD 31 = true := by
  refine ⟨?_, ?_, ?_⟩
  · have selected := (List.all_eq_true.mp path)
      (⟨13, 22, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by decide)
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := (List.all_eq_true.mp path)
      (⟨13, 25, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by decide)
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := (List.all_eq_true.mp path)
      (⟨13, 31, false, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by decide)
    simpa [Cryptopals.MD4Path55.holds] using selected

theorem full_path_fifteenth_a4_b3_same_bits (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 12).getLsbD 26 =
      (Cryptopals.MD4Path55.stepWord block 11).getLsbD 26 ∧
    (Cryptopals.MD4Path55.stepWord block 12).getLsbD 28 =
      (Cryptopals.MD4Path55.stepWord block 11).getLsbD 28 := by
  have h26 := (List.all_eq_true.mp path)
    (⟨12, 26, true, 11, 26⟩ : Cryptopals.MD4Path55.BitCondition)
    (by decide)
  have h28 := (List.all_eq_true.mp path)
    (⟨12, 28, true, 11, 28⟩ : Cryptopals.MD4Path55.BitCondition)
    (by decide)
  exact ⟨by simpa [Cryptopals.MD4Path55.holds] using h26,
    by simpa [Cryptopals.MD4Path55.holds] using h28⟩

theorem full_path_fifteenth_choice_difference (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 14
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 14
    Cryptopals.MD4ModificationCore.choose right[1] right[2] right[3] =
      Cryptopals.MD4ModificationCore.choose left[1] left[2] left[3] ^^^
        0x20000000 := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ :=
    Cryptopals.MD4Paper124FifteenthDifference55.full_path_fifteenth_state_differences block path
  rw [h1, h2, h3]
  obtain ⟨d4, a4, b3⟩ := fifteenth_state_words block
  rw [d4, a4, b3]
  obtain ⟨d22, d25, d31⟩ := Cryptopals.MD4Paper124FifteenthDifference55.full_path_fifteenth_d4_shields block path
  obtain ⟨same26, same28⟩ := Cryptopals.MD4Paper124FifteenthDifference55.full_path_fifteenth_a4_b3_same_bits block path
  have a29 := (Cryptopals.MD4Paper124FourteenthDifference55.full_path_fourteenth_a4_high_guards block path).1
  have b29 :=
    (Cryptopals.MD4Paper124ThirteenthDifference55.full_path_thirteenth_b3_guards
      block path).2.2.2.2
  exact Cryptopals.MD4WangFifteenthDifference55.choose_c4_bit_29_effect
    (Cryptopals.MD4Path55.stepWord block 13)
    (Cryptopals.MD4Path55.stepWord block 12)
    (Cryptopals.MD4Path55.stepWord block 11)
    d22 d25 d31 same26 same28 a29 b29

theorem full_path_fifteenth_choice_bit_29_clear (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4ModificationCore.choose
      (traceAt block 14)[1] (traceAt block 14)[2]
      (traceAt block 14)[3]).getLsbD 29 = false := by
  obtain ⟨d4, _, b3⟩ := fifteenth_state_words block
  rw [d4, b3]
  have d29 := (Cryptopals.MD4Paper124FourteenthDifference55.full_path_fourteenth_d4_bits block path).2.2
  have b29 :=
    (Cryptopals.MD4Paper124ThirteenthDifference55.full_path_thirteenth_b3_guards
      block path).2.2.2.2
  simp only [Cryptopals.MD4ModificationCore.choose,
    BitVec.getLsbD_or, BitVec.getLsbD_and, BitVec.getLsbD_not]
  simp_all

theorem full_path_fifteenth_choice_positive_difference (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 14
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 14
    Cryptopals.MD4ModificationCore.choose right[1] right[2] right[3] =
      Cryptopals.MD4ModificationCore.choose left[1] left[2] left[3] +
        0x20000000 := by
  dsimp only
  rw [Cryptopals.MD4Paper124FifteenthDifference55.full_path_fifteenth_choice_difference block path]
  change Cryptopals.MD4ModificationCore.choose
      (traceAt block 14)[1] (traceAt block 14)[2]
      (traceAt block 14)[3] ^^^ BitVec.twoPow 32 29 =
    Cryptopals.MD4ModificationCore.choose
      (traceAt block 14)[1] (traceAt block 14)[2]
      (traceAt block 14)[3] + BitVec.twoPow 32 29
  exact (Cryptopals.MD4WangSeventhDifference55.add_onehot_eq_xor_of_clear
    _ 29 (Cryptopals.MD4Paper124FifteenthDifference55.full_path_fifteenth_choice_bit_29_clear block path)).symm

private theorem fifteenth_state_zero_word (block : WordBlock) :
    (traceAt block 14)[0] = Cryptopals.MD4Path55.stepWord block 10 := by
  rw [trace_step_zero block 13, trace_step_three block 12,
    trace_step_two block 11]
  exact (step_word_eq_trace_at block 10 (by decide)).symm

theorem full_path_fifteenth_first_word_negative_difference
    (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (traceAt (Cryptopals.MD4WordEncoding55.differentialBlock block) 14)[0] =
      (traceAt block 14)[0] - 0x20000000 := by
  rw [fifteenth_state_zero_word, fifteenth_state_zero_word block]
  exact Cryptopals.MD4Paper124EleventhDifference55.full_path_eleventh_negative_difference
    block path

private def fifteenthStepInput (block : WordBlock) : Word :=
  let state := traceAt block 14
  state[0] + Cryptopals.MD4ModificationCore.choose
    state[1] state[2] state[3] + block[14]

theorem full_path_fifteenth_input_equal (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    fifteenthStepInput (Cryptopals.MD4WordEncoding55.differentialBlock block) =
      fifteenthStepInput block := by
  have first := Cryptopals.MD4Paper124FifteenthDifference55.full_path_fifteenth_first_word_negative_difference block path
  have choice := Cryptopals.MD4Paper124FifteenthDifference55.full_path_fifteenth_choice_positive_difference block path
  dsimp only at choice
  simp only [fifteenthStepInput]
  rw [first, choice, Cryptopals.MD4WangFifteenthDifference55.wang_word_fourteen_unchanged]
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

private theorem fifteenth_step_word_is_rotated_input (block : WordBlock) :
    Cryptopals.MD4Path55.stepWord block 14 =
      (fifteenthStepInput block).rotateLeft 11 := by
  rw [step_word_eq_trace_at block 14 (by decide), trace_at_succ]
  exact fifteenth_step_from_state (traceAt block 14) block

/-- Wang Table 5, operation 15 (zero-indexed 14): c4 is equal. -/
theorem full_path_fifteenth_output_equal (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 14 =
      Cryptopals.MD4Path55.stepWord block 14 := by
  rw [fifteenth_step_word_is_rotated_input,
    fifteenth_step_word_is_rotated_input block,
    Cryptopals.MD4Paper124FifteenthDifference55.full_path_fifteenth_input_equal block path]


end Cryptopals.MD4Paper124FifteenthDifference55
