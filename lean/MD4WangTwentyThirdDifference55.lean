import MD4WangTwentySecondDifference55
import Mathlib.Tactic.Ring

set_option autoImplicit false

namespace Cryptopals.MD4WangTwentyThirdDifference55

open Cryptopals.MD4TailTrace55

abbrev Word := BitVec 32
abbrev WordBlock := Cryptopals.MD4WordEncoding55.WordBlock

/-- MD4's round-two majority is invariant under cycling its arguments. -/
theorem majority_cycle (x y z : Word) :
    Cryptopals.MD4ModificationCore.majority z x y =
      Cryptopals.MD4ModificationCore.majority x y z := by
  simp only [Cryptopals.MD4ModificationCore.majority]
  ac_rfl

theorem full_path_twenty_third_state_differences (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 22
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 22
    right[0] = left[0] ∧
    right[1] = left[1] ∧
    right[2] = left[2] ^^^ 0xb0000000 ∧
    right[3] = left[3] ^^^ 0xa0000000 := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ :=
    Cryptopals.MD4WangTwentySecondDifference55.full_path_twenty_second_state_differences
      block path
  refine ⟨?_, ?_, ?_, ?_⟩
  · rw [trace_step_zero, trace_step_zero]
    exact h3
  · simpa only [step_word_eq_trace_at
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 21 (by decide),
      step_word_eq_trace_at block 21 (by decide)] using
      Cryptopals.MD4WangTwentySecondDifference55.full_path_twenty_second_output_equal
        block path
  · rw [trace_step_two, trace_step_two]
    exact h1
  · rw [trace_step_three, trace_step_three]
    exact h2

private theorem twenty_third_state_words (block : WordBlock) :
    (traceAt block 22)[1] = Cryptopals.MD4Path55.stepWord block 21 ∧
    (traceAt block 22)[2] = Cryptopals.MD4Path55.stepWord block 20 ∧
    (traceAt block 22)[3] = Cryptopals.MD4Path55.stepWord block 19 := by
  refine ⟨(step_word_eq_trace_at block 21 (by decide)).symm, ?_, ?_⟩
  · rw [trace_step_two block 21]
    exact (step_word_eq_trace_at block 20 (by decide)).symm
  · rw [trace_step_three block 21, trace_step_two block 20]
    exact (step_word_eq_trace_at block 19 (by decide)).symm

private theorem later_guard (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true)
    (condition : Cryptopals.MD4Path55.BitCondition)
    (member : condition ∈ Cryptopals.MD4Path55.laterConditions1) :
    Cryptopals.MD4Path55.holds block condition = true :=
  (List.all_eq_true.mp path) condition
    (by simp [Cryptopals.MD4Path55.allConditions, member])

theorem full_path_c6_majority_unchanged (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 22
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 22
    Cryptopals.MD4ModificationCore.majority right[1] right[2] right[3] =
      Cryptopals.MD4ModificationCore.majority left[1] left[2] left[3] := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ :=
    full_path_twenty_third_state_differences block path
  rw [h1, h2, h3]
  obtain ⟨d6, a6, b5⟩ := twenty_third_state_words block
  rw [d6, a6, b5]
  rw [majority_cycle
      (Cryptopals.MD4Path55.stepWord block 20 ^^^ 0xb0000000)
      (Cryptopals.MD4Path55.stepWord block 19 ^^^ 0xa0000000)
      (Cryptopals.MD4Path55.stepWord block 21),
    majority_cycle
      (Cryptopals.MD4Path55.stepWord block 20)
      (Cryptopals.MD4Path55.stepWord block 19)
      (Cryptopals.MD4Path55.stepWord block 21)]
  apply Cryptopals.MD4WangTwentySecondDifference55.majority_d6_shielded
  · have h := later_guard block path ⟨21, 28, true, 19, 28⟩
      (by simp [Cryptopals.MD4Path55.laterConditions1])
    have same : (Cryptopals.MD4Path55.stepWord block 21).getLsbD 28 =
        (Cryptopals.MD4Path55.stepWord block 19).getLsbD 28 := by
      simpa [Cryptopals.MD4Path55.holds] using h
    exact same.symm
  · have h := later_guard block path ⟨20, 29, true, 49, 0⟩
      (by simp [Cryptopals.MD4Path55.laterConditions1])
    simpa [Cryptopals.MD4Path55.holds] using h
  · have h := later_guard block path ⟨19, 29, false, 49, 0⟩
      (by simp [Cryptopals.MD4Path55.laterConditions1])
    simpa [Cryptopals.MD4Path55.holds] using h
  · have h := later_guard block path ⟨20, 31, false, 49, 0⟩
      (by simp [Cryptopals.MD4Path55.laterConditions1])
    simpa [Cryptopals.MD4Path55.holds] using h
  · have h := later_guard block path ⟨19, 31, true, 49, 0⟩
      (by simp [Cryptopals.MD4Path55.laterConditions1])
    simpa [Cryptopals.MD4Path55.holds] using h

private def c6StepInput (block : WordBlock) : Word :=
  let state := traceAt block 22
  state[0] + Cryptopals.MD4ModificationCore.majority
    state[1] state[2] state[3] + block[9] + 0x5a827999

theorem full_path_c6_input_equal (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    c6StepInput (Cryptopals.MD4WordEncoding55.differentialBlock block) =
      c6StepInput block := by
  have first := (full_path_twenty_third_state_differences block path).1
  have majority := full_path_c6_majority_unchanged block path
  dsimp only at first majority
  simp only [c6StepInput]
  rw [first, majority]
  have word9 := Cryptopals.MD4DifferentialSuffix55.wang_unchanged_word
    block 9 (by decide) (by decide) (by decide) (by decide)
  rw [word9]

theorem c6_step_word_is_rotated_input (block : WordBlock) :
    Cryptopals.MD4Path55.stepWord block 22 =
      (c6StepInput block).rotateLeft 9 := by
  rw [step_word_eq_trace_at block 22 (by decide), trace_at_succ]
  simp only [show 22 / 16 = 1 by decide,
    show 22 % 16 = 6 by decide]
  rw [Cryptopals.MD4ModificationCore.second_round_step_output]
  simp only [Cryptopals.MD4ModificationCore.forwardSecond,
    Cryptopals.MD4ModificationCore.forwardWord,
    Cryptopals.MD4ModificationCore.inputWord,
    show Cryptopals.MD4.wordIndex 1 6 = 9 by decide,
    show Cryptopals.MD4.shift 1 6 = 9 by decide]
  rw [List.getD_eq_getElem block.toList 0 (by simp),
    Vector.getElem_toList]
  rfl

/-- The paired `c6` outputs agree under the complete implemented path. -/
theorem full_path_twenty_third_output_equal (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 22 =
      Cryptopals.MD4Path55.stepWord block 22 := by
  rw [c6_step_word_is_rotated_input,
    c6_step_word_is_rotated_input block,
    full_path_c6_input_equal block path]

end Cryptopals.MD4WangTwentyThirdDifference55
