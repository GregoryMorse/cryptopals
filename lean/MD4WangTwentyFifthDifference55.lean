import MD4WangTwentyFourthDifference55
import Mathlib.Tactic.Ring

set_option autoImplicit false

namespace Cryptopals.MD4WangTwentyFifthDifference55

open Cryptopals.MD4TailTrace55

abbrev Word := BitVec 32
abbrev WordBlock := Cryptopals.MD4WordEncoding55.WordBlock

theorem full_path_twenty_fifth_state_differences (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 24
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 24
    right[0] = left[0] ^^^ 0xb0000000 ∧
    right[1] = left[1] ∧
    right[2] = left[2] ∧
    right[3] = left[3] := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ :=
    Cryptopals.MD4WangTwentyFourthDifference55.full_path_twenty_fourth_state_differences
      block path
  refine ⟨?_, ?_, ?_, ?_⟩
  · rw [trace_step_zero, trace_step_zero]
    exact h3
  · simpa only [step_word_eq_trace_at
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 23 (by decide),
      step_word_eq_trace_at block 23 (by decide)] using
      Cryptopals.MD4WangTwentyFourthDifference55.full_path_twenty_fourth_output_equal
        block path
  · rw [trace_step_two, trace_step_two]
    exact h1
  · rw [trace_step_three, trace_step_three]
    exact h2

private theorem a7_state_zero_word (block : WordBlock) :
    (traceAt block 24)[0] = Cryptopals.MD4Path55.stepWord block 20 := by
  rw [trace_step_zero block 23, trace_step_three block 22,
    trace_step_two block 21]
  exact (step_word_eq_trace_at block 20 (by decide)).symm

theorem full_path_a7_first_word_difference (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (traceAt (Cryptopals.MD4WordEncoding55.differentialBlock block) 24)[0] =
      (traceAt block 24)[0] + 0x90000000 := by
  rw [a7_state_zero_word, a7_state_zero_word block]
  exact Cryptopals.MD4WangTwentyFirstDifference55.full_path_twenty_first_positive_difference
    block path

private def a7StepInput (block : WordBlock) : Word :=
  let state := traceAt block 24
  state[0] + Cryptopals.MD4ModificationCore.majority
    state[1] state[2] state[3] + block[2] + 0x5a827999

theorem full_path_a7_input_equal (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    a7StepInput (Cryptopals.MD4WordEncoding55.differentialBlock block) =
      a7StepInput block := by
  obtain ⟨_, h1, h2, h3⟩ := full_path_twenty_fifth_state_differences block path
  have first := full_path_a7_first_word_difference block path
  simp only [a7StepInput]
  rw [first, h1, h2, h3,
    Cryptopals.MD4WangThirdDifference55.wang_word_two_difference]
  rw [show (0x90000000 : Word) = -0x70000000 by decide]
  ring

theorem a7_step_word_is_rotated_input (block : WordBlock) :
    Cryptopals.MD4Path55.stepWord block 24 =
      (a7StepInput block).rotateLeft 3 := by
  rw [step_word_eq_trace_at block 24 (by decide), trace_at_succ]
  simp only [show 24 / 16 = 1 by decide,
    show 24 % 16 = 8 by decide]
  rw [Cryptopals.MD4ModificationCore.second_round_step_output]
  simp only [Cryptopals.MD4ModificationCore.forwardSecond,
    Cryptopals.MD4ModificationCore.forwardWord,
    Cryptopals.MD4ModificationCore.inputWord,
    show Cryptopals.MD4.wordIndex 1 8 = 2 by decide,
    show Cryptopals.MD4.shift 1 8 = 3 by decide]
  rw [List.getD_eq_getElem block.toList 0 (by simp),
    Vector.getElem_toList]
  rfl

theorem full_path_twenty_fifth_output_equal (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 24 =
      Cryptopals.MD4Path55.stepWord block 24 := by
  rw [a7_step_word_is_rotated_input,
    a7_step_word_is_rotated_input block,
    full_path_a7_input_equal block path]

/-- The a7 cancellation reunites all four MD4 state words. -/
theorem full_path_equal_after_a7 (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    traceAt (Cryptopals.MD4WordEncoding55.differentialBlock block) 25 =
      traceAt block 25 := by
  obtain ⟨_, h1, h2, h3⟩ := full_path_twenty_fifth_state_differences
    block path
  apply Vector.ext
  intro index within
  have cases : index = 0 ∨ index = 1 ∨ index = 2 ∨ index = 3 := by omega
  rcases cases with rfl | rfl | rfl | rfl
  · rw [trace_step_zero, trace_step_zero]
    exact h3
  · simpa only [step_word_eq_trace_at
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 24 (by decide),
      step_word_eq_trace_at block 24 (by decide)] using
      full_path_twenty_fifth_output_equal block path
  · rw [trace_step_two, trace_step_two]
    exact h1
  · rw [trace_step_three, trace_step_three]
    exact h2

theorem middle_word_index_untouched (step : Nat)
    (lower : 25 ≤ step) (upper : step < 35) :
    let index := Cryptopals.MD4.wordIndex (step / 16) (step % 16)
    index < 16 ∧ index ≠ 1 ∧ index ≠ 2 ∧ index ≠ 12 := by
  have cases : step = 25 ∨ step = 26 ∨ step = 27 ∨ step = 28 ∨
      step = 29 ∨ step = 30 ∨ step = 31 ∨ step = 32 ∨
      step = 33 ∨ step = 34 := by omega
  rcases cases with rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl <;> decide

theorem middle_word_matches (block : WordBlock) (step : Nat)
    (lower : 25 ≤ step) (upper : step < 35) :
    block.toList.getD (Cryptopals.MD4.wordIndex (step / 16) (step % 16)) 0 =
      (Cryptopals.MD4WordEncoding55.differentialBlock block).toList.getD
        (Cryptopals.MD4.wordIndex (step / 16) (step % 16)) 0 := by
  obtain ⟨within, notOne, notTwo, notTwelve⟩ :=
    middle_word_index_untouched step lower upper
  let index := Cryptopals.MD4.wordIndex (step / 16) (step % 16)
  rw [List.getD_eq_getElem block.toList 0 (by simpa using within),
    List.getD_eq_getElem
      (Cryptopals.MD4WordEncoding55.differentialBlock block).toList 0
      (by simpa using within)]
  exact (Cryptopals.MD4DifferentialSuffix55.wang_unchanged_word
    block index within notOne notTwo notTwelve).symm

theorem equal_state_survives_middle_step (block : WordBlock) (step : Nat)
    (lower : 25 ≤ step) (upper : step < 35)
    (same : traceAt (Cryptopals.MD4WordEncoding55.differentialBlock block) step =
      traceAt block step) :
    traceAt (Cryptopals.MD4WordEncoding55.differentialBlock block)
        (step + 1) = traceAt block (step + 1) := by
  rw [trace_at_succ, trace_at_succ, same]
  exact (Cryptopals.MD4DifferentialSuffix55.round_step_matches_of_word
    (traceAt block step) block
    (Cryptopals.MD4WordEncoding55.differentialBlock block)
    (step / 16) (step % 16)
    (middle_word_matches block step lower upper)).symm

/-- From the equal state after a7, every following operation through
    index 34 reads an unchanged word; the paired states stay equal
    immediately before operation 35 reads m12 again. -/
theorem full_path_equal_between_25_and_35 (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true)
    (step : Nat) (lower : 25 ≤ step) (upper : step ≤ 35) :
    traceAt (Cryptopals.MD4WordEncoding55.differentialBlock block) step =
      traceAt block step := by
  induction step, lower using Nat.le_induction with
  | base => exact full_path_equal_after_a7 block path
  | succ n h ih =>
      exact equal_state_survives_middle_step block n (by omega) (by omega)
        (ih (by omega))

end Cryptopals.MD4WangTwentyFifthDifference55
