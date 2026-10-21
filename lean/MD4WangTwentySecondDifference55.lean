import MD4WangTwentyFirstDifference55
import Mathlib.Tactic.IntervalCases
import Mathlib.Tactic.Ring

set_option autoImplicit false

namespace Cryptopals.MD4WangTwentySecondDifference55

open Cryptopals.MD4TailTrace55

abbrev Word := BitVec 32
abbrev WordBlock := Cryptopals.MD4WordEncoding55.WordBlock

/-- The path-controlled `a6` signed difference toggles bits 28, 29
    and 31, independent of bit 30. -/
theorem a6_signed_difference_is_xor (word : Word)
    (h28 : word.getLsbD 28 = true)
    (h29 : word.getLsbD 29 = false)
    (h31 : word.getLsbD 31 = true) :
    word + 0x90000000 = word ^^^ 0xb0000000 := by
  have sub28 : word ^^^ 0x10000000 = word - 0x10000000 := by
    change word ^^^ ((1 : Word) <<< (28 : BitVec 5).toNat) =
      word - ((1 : Word) <<< (28 : BitVec 5).toNat)
    exact (Cryptopals.MD4WangSeventhDifference55.subtract_onehot_eq_xor_of_set
      word 28 h28).symm
  have clear29 : (word ^^^ 0x10000000).getLsbD 29 = false := by
    simpa using h29
  have add29 : (word ^^^ 0x10000000) ^^^ 0x20000000 =
      (word ^^^ 0x10000000) + 0x20000000 := by
    change (word ^^^ 0x10000000) ^^^ BitVec.twoPow 32 29 =
      (word ^^^ 0x10000000) + BitVec.twoPow 32 29
    exact (Cryptopals.MD4WangSeventhDifference55.add_onehot_eq_xor_of_clear
      _ 29 clear29).symm
  have set31 : ((word ^^^ 0x10000000) ^^^
      0x20000000).getLsbD 31 = true := by
    simpa using h31
  have sub31 : ((word ^^^ 0x10000000) ^^^ 0x20000000) ^^^
      0x80000000 =
      ((word ^^^ 0x10000000) ^^^ 0x20000000) - 0x80000000 := by
    change ((word ^^^ 0x10000000) ^^^ 0x20000000) ^^^
        ((1 : Word) <<< (31 : BitVec 5).toNat) =
      ((word ^^^ 0x10000000) ^^^ 0x20000000) -
        ((1 : Word) <<< (31 : BitVec 5).toNat)
    exact (Cryptopals.MD4WangSeventhDifference55.subtract_onehot_eq_xor_of_set
      _ 31 set31).symm
  calc
    word + 0x90000000 =
        word - 0x10000000 + 0x20000000 - 0x80000000 := by
          rw [show (0x90000000 : Word) =
            -0x10000000 + 0x20000000 - 0x80000000 by decide]
          ring
    _ = ((word ^^^ 0x10000000) ^^^ 0x20000000) ^^^
          0x80000000 := by
            rw [sub31, add29, sub28]
    _ = word ^^^ 0xb0000000 := by
      rw [BitVec.xor_assoc, BitVec.xor_assoc]
      congr 1

private theorem later_guard (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true)
    (condition : Cryptopals.MD4Path55.BitCondition)
    (member : condition ∈ Cryptopals.MD4Path55.laterConditions1) :
    Cryptopals.MD4Path55.holds block condition = true :=
  (List.all_eq_true.mp path) condition
    (by simp [Cryptopals.MD4Path55.allConditions, member])

theorem full_path_a6_output_toggle (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 20 =
      Cryptopals.MD4Path55.stepWord block 20 ^^^ 0xb0000000 := by
  rw [Cryptopals.MD4WangTwentyFirstDifference55.full_path_twenty_first_positive_difference
    block path]
  apply a6_signed_difference_is_xor
  · have h := later_guard block path ⟨20, 28, false, 49, 0⟩
      (by simp [Cryptopals.MD4Path55.laterConditions1])
    simpa [Cryptopals.MD4Path55.holds] using h
  · have h := later_guard block path ⟨20, 29, true, 49, 0⟩
      (by simp [Cryptopals.MD4Path55.laterConditions1])
    simpa [Cryptopals.MD4Path55.holds] using h
  · have h := later_guard block path ⟨20, 31, false, 49, 0⟩
      (by simp [Cryptopals.MD4Path55.laterConditions1])
    simpa [Cryptopals.MD4Path55.holds] using h

theorem full_path_twenty_second_state_differences (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 21
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 21
    right[0] = left[0] ∧
    right[1] = left[1] ^^^ 0xb0000000 ∧
    right[2] = left[2] ^^^ 0xa0000000 ∧
    right[3] = left[3] := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ :=
    Cryptopals.MD4WangTwentyFirstDifference55.full_path_twenty_first_state_differences
      block path
  refine ⟨?_, ?_, ?_, ?_⟩
  · rw [trace_step_zero, trace_step_zero]
    exact h3
  · simpa only [step_word_eq_trace_at
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 20 (by decide),
      step_word_eq_trace_at block 20 (by decide)] using
      full_path_a6_output_toggle block path
  · rw [trace_step_two, trace_step_two]
    exact h1
  · rw [trace_step_three, trace_step_three]
    exact h2

/-- At bit 28 the unchanged b5/c5 values shield a6. At bits 29 and
    31, a6 and b5 start opposite and both toggle, leaving the majority
    equal to c5. -/
theorem majority_d6_shielded (a6 b5 c5 : Word)
    (same28 : b5.getLsbD 28 = c5.getLsbD 28)
    (a29 : a6.getLsbD 29 = false)
    (b29 : b5.getLsbD 29 = true)
    (a31 : a6.getLsbD 31 = true)
    (b31 : b5.getLsbD 31 = false) :
    Cryptopals.MD4ModificationCore.majority
      (a6 ^^^ 0xb0000000) (b5 ^^^ 0xa0000000) c5 =
    Cryptopals.MD4ModificationCore.majority a6 b5 c5 := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro i hi
  simp only [Cryptopals.MD4ModificationCore.majority,
    BitVec.getLsbD_or, BitVec.getLsbD_and, BitVec.getLsbD_xor]
  interval_cases i <;> simp_all
  case «28» => cases h : c5.getLsbD 28 <;> simp_all

private theorem twenty_second_state_words (block : WordBlock) :
    (traceAt block 21)[1] = Cryptopals.MD4Path55.stepWord block 20 ∧
    (traceAt block 21)[2] = Cryptopals.MD4Path55.stepWord block 19 ∧
    (traceAt block 21)[3] = Cryptopals.MD4Path55.stepWord block 18 := by
  refine ⟨(step_word_eq_trace_at block 20 (by decide)).symm, ?_, ?_⟩
  · rw [trace_step_two block 20]
    exact (step_word_eq_trace_at block 19 (by decide)).symm
  · rw [trace_step_three block 20, trace_step_two block 19]
    exact (step_word_eq_trace_at block 18 (by decide)).symm

theorem full_path_d6_majority_unchanged (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 21
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 21
    Cryptopals.MD4ModificationCore.majority right[1] right[2] right[3] =
      Cryptopals.MD4ModificationCore.majority left[1] left[2] left[3] := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ :=
    full_path_twenty_second_state_differences block path
  rw [h1, h2, h3]
  obtain ⟨a6, b5, c5⟩ := twenty_second_state_words block
  rw [a6, b5, c5]
  apply majority_d6_shielded
  · have h := later_guard block path ⟨19, 28, true, 18, 28⟩
      (by simp [Cryptopals.MD4Path55.laterConditions1])
    simpa [Cryptopals.MD4Path55.holds] using h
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

private def d6StepInput (block : WordBlock) : Word :=
  let state := traceAt block 21
  state[0] + Cryptopals.MD4ModificationCore.majority
    state[1] state[2] state[3] + block[5] + 0x5a827999

theorem full_path_d6_input_equal (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    d6StepInput (Cryptopals.MD4WordEncoding55.differentialBlock block) =
      d6StepInput block := by
  have first := (full_path_twenty_second_state_differences block path).1
  have majority := full_path_d6_majority_unchanged block path
  dsimp only at first majority
  simp only [d6StepInput]
  rw [first, majority]
  have word5 := Cryptopals.MD4DifferentialSuffix55.wang_unchanged_word
    block 5 (by decide) (by decide) (by decide) (by decide)
  rw [word5]

theorem d6_step_word_is_rotated_input (block : WordBlock) :
    Cryptopals.MD4Path55.stepWord block 21 =
      (d6StepInput block).rotateLeft 5 := by
  rw [step_word_eq_trace_at block 21 (by decide), trace_at_succ]
  simp only [show 21 / 16 = 1 by decide,
    show 21 % 16 = 5 by decide]
  rw [Cryptopals.MD4ModificationCore.second_round_step_output]
  simp only [Cryptopals.MD4ModificationCore.forwardSecond,
    Cryptopals.MD4ModificationCore.forwardWord,
    Cryptopals.MD4ModificationCore.inputWord,
    show Cryptopals.MD4.wordIndex 1 5 = 5 by decide,
    show Cryptopals.MD4.shift 1 5 = 5 by decide]
  rw [List.getD_eq_getElem block.toList 0 (by simp),
    Vector.getElem_toList]
  rfl

/-- Under the implemented path, paired `d6` words are identical. -/
theorem full_path_twenty_second_output_equal (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 21 =
      Cryptopals.MD4Path55.stepWord block 21 := by
  rw [d6_step_word_is_rotated_input,
    d6_step_word_is_rotated_input block,
    full_path_d6_input_equal block path]

end Cryptopals.MD4WangTwentySecondDifference55
