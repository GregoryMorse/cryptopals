import MD4WangTwentyFourthDifference55
import MD4Paper124Path55
import MD4Paper124TwentiethDifference55
import MD4Paper124TwentyThirdDifference55

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 5000000
set_option maxRecDepth 4096

/-! Weaker corrected-paper path. Public word algebra is reused from
MD4WangTwentyFourthDifference55; only path-dependent results and private support are rechecked.
Generated candidates require source/name acceptance. -/
namespace Cryptopals.MD4Paper124TwentyFourthDifference55

open Cryptopals.MD4TailTrace55
open Cryptopals.MD4WangTwentyFourthDifference55

abbrev Word := @Cryptopals.MD4WangTwentyFourthDifference55.Word

abbrev WordBlock := @Cryptopals.MD4WangTwentyFourthDifference55.WordBlock

theorem full_path_twenty_fourth_state_differences (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 23
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 23
    right[0] = left[0] ^^^ 0xa0000000 ∧
    right[1] = left[1] ∧
    right[2] = left[2] ∧
    right[3] = left[3] ^^^ 0xb0000000 := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ :=
    Cryptopals.MD4Paper124TwentyThirdDifference55.full_path_twenty_third_state_differences
      block path
  refine ⟨?_, ?_, ?_, ?_⟩
  · rw [trace_step_zero, trace_step_zero]
    exact h3
  · simpa only [step_word_eq_trace_at
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 22 (by decide),
      step_word_eq_trace_at block 22 (by decide)] using
      Cryptopals.MD4Paper124TwentyThirdDifference55.full_path_twenty_third_output_equal
        block path
  · rw [trace_step_two, trace_step_two]
    exact h1
  · rw [trace_step_three, trace_step_three]
    exact h2

private theorem twenty_fourth_state_words (block : WordBlock) :
    (traceAt block 23)[1] = Cryptopals.MD4Path55.stepWord block 22 ∧
    (traceAt block 23)[2] = Cryptopals.MD4Path55.stepWord block 21 ∧
    (traceAt block 23)[3] = Cryptopals.MD4Path55.stepWord block 20 := by
  refine ⟨(step_word_eq_trace_at block 22 (by decide)).symm, ?_, ?_⟩
  · rw [trace_step_two block 22]
    exact (step_word_eq_trace_at block 21 (by decide)).symm
  · rw [trace_step_three block 22, trace_step_two block 21]
    exact (step_word_eq_trace_at block 20 (by decide)).symm

private theorem later_guard (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true)
    (condition : Cryptopals.MD4Path55.BitCondition)
    (member : condition ∈ Cryptopals.MD4Paper124Path55.conditions) :
    Cryptopals.MD4Path55.holds block condition = true :=
  (List.all_eq_true.mp path) condition member

theorem full_path_b6_majority_toggle (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 23
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 23
    Cryptopals.MD4ModificationCore.majority right[1] right[2] right[3] =
      Cryptopals.MD4ModificationCore.majority left[1] left[2] left[3] ^^^
        0xa0000000 := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ :=
    Cryptopals.MD4Paper124TwentyFourthDifference55.full_path_twenty_fourth_state_differences block path
  rw [h1, h2, h3]
  obtain ⟨c6, d6, a6⟩ := twenty_fourth_state_words block
  rw [c6, d6, a6]
  apply Cryptopals.MD4WangTwentyFourthDifference55.majority_b6_effect
  · have h := later_guard block path ⟨22, 28, true, 21, 28⟩
      (by decide)
    simpa [Cryptopals.MD4Path55.holds] using h
  · have h := later_guard block path ⟨22, 29, false, 21, 29⟩
      (by decide)
    simpa [Cryptopals.MD4Path55.holds] using h
  · have h := later_guard block path ⟨22, 31, false, 21, 31⟩
      (by decide)
    simpa [Cryptopals.MD4Path55.holds] using h

theorem full_path_b6_majority_bits (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let state := traceAt block 23
    (Cryptopals.MD4ModificationCore.majority
      state[1] state[2] state[3]).getLsbD 29 = false ∧
    (Cryptopals.MD4ModificationCore.majority
      state[1] state[2] state[3]).getLsbD 31 = true := by
  dsimp only
  obtain ⟨c6, d6, a6⟩ := twenty_fourth_state_words block
  rw [c6, d6, a6]
  have different29 := later_guard block path ⟨22, 29, false, 21, 29⟩
    (by decide)
  have different31 := later_guard block path ⟨22, 31, false, 21, 31⟩
    (by decide)
  have a29 := later_guard block path ⟨20, 29, true, 49, 0⟩
    (by decide)
  have a31 := later_guard block path ⟨20, 31, false, 49, 0⟩
    (by decide)
  have distinct29 :
      (Cryptopals.MD4Path55.stepWord block 22).getLsbD 29 ≠
        (Cryptopals.MD4Path55.stepWord block 21).getLsbD 29 := by
    simpa [Cryptopals.MD4Path55.holds] using different29
  have distinct31 :
      (Cryptopals.MD4Path55.stepWord block 22).getLsbD 31 ≠
        (Cryptopals.MD4Path55.stepWord block 21).getLsbD 31 := by
    simpa [Cryptopals.MD4Path55.holds] using different31
  constructor
  · rw [Cryptopals.MD4WangTwentyFourthDifference55.majority_selects_third_of_different _ _ _ 29 distinct29]
    simpa [Cryptopals.MD4Path55.holds] using a29
  · rw [Cryptopals.MD4WangTwentyFourthDifference55.majority_selects_third_of_different _ _ _ 31 distinct31]
    simpa [Cryptopals.MD4Path55.holds] using a31

theorem full_path_b6_majority_signed_difference (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 23
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 23
    Cryptopals.MD4ModificationCore.majority right[1] right[2] right[3] =
      Cryptopals.MD4ModificationCore.majority left[1] left[2] left[3] -
        0x60000000 := by
  dsimp only
  rw [Cryptopals.MD4Paper124TwentyFourthDifference55.full_path_b6_majority_toggle block path]
  obtain ⟨h29, h31⟩ := Cryptopals.MD4Paper124TwentyFourthDifference55.full_path_b6_majority_bits block path
  exact Cryptopals.MD4WangTwentyFourthDifference55.clear29_set31_xor_signed _ h29 h31

private theorem b6_state_zero_word (block : WordBlock) :
    (traceAt block 23)[0] = Cryptopals.MD4Path55.stepWord block 19 := by
  rw [trace_step_zero block 22, trace_step_three block 21,
    trace_step_two block 20]
  exact (step_word_eq_trace_at block 19 (by decide)).symm

theorem full_path_b6_first_word_difference (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (traceAt (Cryptopals.MD4WordEncoding55.differentialBlock block) 23)[0] =
      (traceAt block 23)[0] + 0x60000000 := by
  rw [b6_state_zero_word, b6_state_zero_word block]
  exact Cryptopals.MD4Paper124TwentiethDifference55.full_path_twentieth_positive_difference
    block path

private def b6StepInput (block : WordBlock) : Word :=
  let state := traceAt block 23
  state[0] + Cryptopals.MD4ModificationCore.majority
    state[1] state[2] state[3] + block[13] + 0x5a827999

theorem full_path_b6_input_equal (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    b6StepInput (Cryptopals.MD4WordEncoding55.differentialBlock block) =
      b6StepInput block := by
  have first := Cryptopals.MD4Paper124TwentyFourthDifference55.full_path_b6_first_word_difference block path
  have majority := Cryptopals.MD4Paper124TwentyFourthDifference55.full_path_b6_majority_signed_difference block path
  dsimp only at majority
  simp only [b6StepInput]
  rw [first, majority]
  have word13 := Cryptopals.MD4DifferentialSuffix55.wang_unchanged_word
    block 13 (by decide) (by decide) (by decide) (by decide)
  rw [word13]
  ring

private theorem b6_step_word_is_rotated_input (block : WordBlock) :
    Cryptopals.MD4Path55.stepWord block 23 =
      (b6StepInput block).rotateLeft 13 := by
  rw [step_word_eq_trace_at block 23 (by decide), trace_at_succ]
  simp only [show 23 / 16 = 1 by decide,
    show 23 % 16 = 7 by decide]
  rw [Cryptopals.MD4ModificationCore.second_round_step_output]
  simp only [Cryptopals.MD4ModificationCore.forwardSecond,
    Cryptopals.MD4ModificationCore.forwardWord,
    Cryptopals.MD4ModificationCore.inputWord,
    show Cryptopals.MD4.wordIndex 1 7 = 13 by decide,
    show Cryptopals.MD4.shift 1 7 = 13 by decide]
  rw [List.getD_eq_getElem block.toList 0 (by simp),
    Vector.getElem_toList]
  rfl

/-- The signed `b5` and majority changes cancel before rotation 13. -/
theorem full_path_twenty_fourth_output_equal (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 23 =
      Cryptopals.MD4Path55.stepWord block 23 := by
  rw [b6_step_word_is_rotated_input,
    b6_step_word_is_rotated_input block,
    Cryptopals.MD4Paper124TwentyFourthDifference55.full_path_b6_input_equal block path]


end Cryptopals.MD4Paper124TwentyFourthDifference55
