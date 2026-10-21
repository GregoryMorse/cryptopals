import MD4WangEighteenthDifference55
import Mathlib.Tactic.IntervalCases

set_option autoImplicit false

namespace Cryptopals.MD4WangNineteenthDifference55

open Cryptopals.MD4TailTrace55

abbrev Word := BitVec 32
abbrev WordBlock := Cryptopals.MD4WordEncoding55.WordBlock

/-- At `c5`, the changed `b4` bit 18 is shielded by `d5=a5`;
    each changed `a5` bit is shielded by `d5=b4`. -/
theorem majority_c5_shielded (d5 a5 b4 : Word)
    (same18 : d5.getLsbD 18 = a5.getLsbD 18)
    (same25 : d5.getLsbD 25 = b4.getLsbD 25)
    (same26 : d5.getLsbD 26 = b4.getLsbD 26)
    (same28 : d5.getLsbD 28 = b4.getLsbD 28)
    (same31 : d5.getLsbD 31 = b4.getLsbD 31) :
    Cryptopals.MD4ModificationCore.majority
      d5 (a5 ^^^ 0x96000000) (b4 ^^^ 0x00040000) =
    Cryptopals.MD4ModificationCore.majority d5 a5 b4 := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro i hi
  simp only [Cryptopals.MD4ModificationCore.majority,
    BitVec.getLsbD_or, BitVec.getLsbD_and, BitVec.getLsbD_xor]
  interval_cases i <;> simp_all
  case «18» =>
    cases h : d5.getLsbD 18 <;> simp_all
  case «25» =>
    cases h : d5.getLsbD 25 <;> simp_all
  case «26» =>
    cases h : d5.getLsbD 26 <;> simp_all
  case «28» =>
    cases h : d5.getLsbD 28 <;> simp_all
  case «31» =>
    cases h : d5.getLsbD 31 <;> simp_all

theorem full_path_nineteenth_state_differences (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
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
    Cryptopals.MD4WangEighteenthDifference55.full_path_eighteenth_state_differences
      block path
  refine ⟨?_, ?_, ?_, ?_⟩
  · rw [trace_step_zero, trace_step_zero]
    exact h3
  · simpa only [step_word_eq_trace_at
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 17 (by decide),
      step_word_eq_trace_at block 17 (by decide)] using
      Cryptopals.MD4WangEighteenthDifference55.full_path_eighteenth_output_equal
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
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true)
    (condition : Cryptopals.MD4Path55.BitCondition)
    (member : condition ∈ Cryptopals.MD4Path55.laterConditions0) :
    Cryptopals.MD4Path55.holds block condition = true :=
  (List.all_eq_true.mp path) condition
    (by simp [Cryptopals.MD4Path55.allConditions, member])

theorem full_path_c5_majority_unchanged (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 18
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 18
    Cryptopals.MD4ModificationCore.majority right[1] right[2] right[3] =
      Cryptopals.MD4ModificationCore.majority left[1] left[2] left[3] := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ :=
    full_path_nineteenth_state_differences block path
  rw [h1, h2, h3]
  obtain ⟨d5, a5, b4⟩ := nineteenth_state_words block
  rw [d5, a5, b4]
  apply majority_c5_shielded
  · have h := later_guard block path ⟨17, 18, true, 16, 18⟩
      (by simp [Cryptopals.MD4Path55.laterConditions0])
    simpa [Cryptopals.MD4Path55.holds] using h
  · have h := later_guard block path ⟨17, 25, true, 15, 25⟩
      (by simp [Cryptopals.MD4Path55.laterConditions0])
    simpa [Cryptopals.MD4Path55.holds] using h
  · have h := later_guard block path ⟨17, 26, true, 15, 26⟩
      (by simp [Cryptopals.MD4Path55.laterConditions0])
    simpa [Cryptopals.MD4Path55.holds] using h
  · have h := later_guard block path ⟨17, 28, true, 15, 28⟩
      (by simp [Cryptopals.MD4Path55.laterConditions0])
    simpa [Cryptopals.MD4Path55.holds] using h
  · have h := later_guard block path ⟨17, 31, true, 15, 31⟩
      (by simp [Cryptopals.MD4Path55.laterConditions0])
    simpa [Cryptopals.MD4Path55.holds] using h

private def c5StepInput (block : WordBlock) : Word :=
  let state := traceAt block 18
  state[0] + Cryptopals.MD4ModificationCore.majority
    state[1] state[2] state[3] + block[8] + 0x5a827999

theorem full_path_c5_input_equal (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    c5StepInput (Cryptopals.MD4WordEncoding55.differentialBlock block) =
      c5StepInput block := by
  have first := (full_path_nineteenth_state_differences block path).1
  have majority := full_path_c5_majority_unchanged block path
  dsimp only at first majority
  simp only [c5StepInput]
  rw [first, majority]
  have word8 := Cryptopals.MD4DifferentialSuffix55.wang_unchanged_word
    block 8 (by decide) (by decide) (by decide) (by decide)
  rw [word8]

theorem c5_step_word_is_rotated_input (block : WordBlock) :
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
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 18 =
      Cryptopals.MD4Path55.stepWord block 18 := by
  rw [c5_step_word_is_rotated_input,
    c5_step_word_is_rotated_input block,
    full_path_c5_input_equal block path]

end Cryptopals.MD4WangNineteenthDifference55
