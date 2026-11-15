import MD4WangNineteenthDifference55
import MD4Paper124Path55
import MD4Paper124EighteenthDifference55

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 5000000
set_option maxRecDepth 4096

/-! Weaker corrected-paper path. Public word algebra is reused from
MD4WangNineteenthDifference55; only path-dependent results and private support are rechecked.
Generated candidates require source/name acceptance. -/
namespace Cryptopals.MD4Paper124NineteenthDifference55

open Cryptopals.MD4TailTrace55
open Cryptopals.MD4WangNineteenthDifference55

abbrev Word := @Cryptopals.MD4WangNineteenthDifference55.Word

abbrev WordBlock := @Cryptopals.MD4WangNineteenthDifference55.WordBlock

theorem full_path_nineteenth_state_differences (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 18
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 18
    right[0] = left[0] ∧
    right[1] = left[1] ∧
    right[2] = left[2] ^^^ 0x96000000 ∧
    right[3] = left[3] ^^^ 0x00040000 := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ :=
    Cryptopals.MD4Paper124EighteenthDifference55.full_path_eighteenth_state_differences
      block path
  refine ⟨?_, ?_, ?_, ?_⟩
  · rw [trace_step_zero, trace_step_zero]
    exact h3
  · simpa only [step_word_eq_trace_at
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 17 (by decide),
      step_word_eq_trace_at block 17 (by decide)] using
      Cryptopals.MD4Paper124EighteenthDifference55.full_path_eighteenth_output_equal
        block path
  · rw [trace_step_two, trace_step_two]
    exact h1
  · rw [trace_step_three, trace_step_three]
    exact h2

private theorem nineteenth_state_words (block : WordBlock) :
    (traceAt block 18)[1] = Cryptopals.MD4Path55.stepWord block 17 ∧
    (traceAt block 18)[2] = Cryptopals.MD4Path55.stepWord block 16 ∧
    (traceAt block 18)[3] = Cryptopals.MD4Path55.stepWord block 15 := by
  refine ⟨(step_word_eq_trace_at block 17 (by decide)).symm, ?_, ?_⟩
  · rw [trace_step_two block 17]
    exact (step_word_eq_trace_at block 16 (by decide)).symm
  · rw [trace_step_three block 17, trace_step_two block 16]
    exact (step_word_eq_trace_at block 15 (by decide)).symm

private theorem later_guard (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true)
    (condition : Cryptopals.MD4Path55.BitCondition)
    (member : condition ∈ Cryptopals.MD4Paper124Path55.conditions) :
    Cryptopals.MD4Path55.holds block condition = true :=
  (List.all_eq_true.mp path) condition member

theorem full_path_c5_majority_unchanged (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 18
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 18
    Cryptopals.MD4ModificationCore.majority right[1] right[2] right[3] =
      Cryptopals.MD4ModificationCore.majority left[1] left[2] left[3] := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ :=
    Cryptopals.MD4Paper124NineteenthDifference55.full_path_nineteenth_state_differences block path
  rw [h1, h2, h3]
  obtain ⟨d5, a5, b4⟩ := nineteenth_state_words block
  rw [d5, a5, b4]
  apply Cryptopals.MD4WangNineteenthDifference55.majority_c5_shielded
  · have h := later_guard block path ⟨17, 18, true, 16, 18⟩
      (by decide)
    simpa [Cryptopals.MD4Path55.holds] using h
  · have h := later_guard block path ⟨17, 25, true, 15, 25⟩
      (by decide)
    simpa [Cryptopals.MD4Path55.holds] using h
  · have h := later_guard block path ⟨17, 26, true, 15, 26⟩
      (by decide)
    simpa [Cryptopals.MD4Path55.holds] using h
  · have h := later_guard block path ⟨17, 28, true, 15, 28⟩
      (by decide)
    simpa [Cryptopals.MD4Path55.holds] using h
  · have h := later_guard block path ⟨17, 31, true, 15, 31⟩
      (by decide)
    simpa [Cryptopals.MD4Path55.holds] using h

private def c5StepInput (block : WordBlock) : Word :=
  let state := traceAt block 18
  state[0] + Cryptopals.MD4ModificationCore.majority
    state[1] state[2] state[3] + block[8] + 0x5a827999

theorem full_path_c5_input_equal (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    c5StepInput (Cryptopals.MD4WordEncoding55.differentialBlock block) =
      c5StepInput block := by
  have first := (Cryptopals.MD4Paper124NineteenthDifference55.full_path_nineteenth_state_differences block path).1
  have majority := Cryptopals.MD4Paper124NineteenthDifference55.full_path_c5_majority_unchanged block path
  dsimp only at first majority
  simp only [c5StepInput]
  rw [first, majority]
  have word8 := Cryptopals.MD4DifferentialSuffix55.wang_unchanged_word
    block 8 (by decide) (by decide) (by decide) (by decide)
  rw [word8]

private theorem c5_step_word_is_rotated_input (block : WordBlock) :
    Cryptopals.MD4Path55.stepWord block 18 =
      (c5StepInput block).rotateLeft 9 := by
  rw [step_word_eq_trace_at block 18 (by decide), trace_at_succ]
  simp only [show 18 / 16 = 1 by decide,
    show 18 % 16 = 2 by decide]
  rw [Cryptopals.MD4ModificationCore.second_round_step_output]
  simp only [Cryptopals.MD4ModificationCore.forwardSecond,
    Cryptopals.MD4ModificationCore.forwardWord,
    Cryptopals.MD4ModificationCore.inputWord,
    show Cryptopals.MD4.wordIndex 1 2 = 8 by decide,
    show Cryptopals.MD4.shift 1 2 = 9 by decide]
  rw [List.getD_eq_getElem block.toList 0 (by simp),
    Vector.getElem_toList]
  rfl

/-- At `c5`, the majority value, prior word and message word all agree. -/
theorem full_path_nineteenth_output_equal (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 18 =
      Cryptopals.MD4Path55.stepWord block 18 := by
  rw [c5_step_word_is_rotated_input,
    c5_step_word_is_rotated_input block,
    Cryptopals.MD4Paper124NineteenthDifference55.full_path_c5_input_equal block path]


end Cryptopals.MD4Paper124NineteenthDifference55
