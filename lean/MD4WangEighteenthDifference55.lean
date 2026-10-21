import MD4WangSeventeenthDifference55
import Mathlib.Tactic.IntervalCases
import Mathlib.Tactic.Ring

set_option autoImplicit false

namespace Cryptopals.MD4WangEighteenthDifference55

open Cryptopals.MD4TailTrace55

abbrev Word := BitVec 32
abbrev WordBlock := Cryptopals.MD4WordEncoding55.WordBlock

/-- The signed `a5` difference has a fixed XOR mask under the four
    output-bit guards. Bits 29 and 30 need no assumptions. -/
theorem a5_signed_difference_is_xor (word : Word)
    (h25 : word.getLsbD 25 = true)
    (h26 : word.getLsbD 26 = false)
    (h28 : word.getLsbD 28 = true)
    (h31 : word.getLsbD 31 = true) :
    word + 0x72000000 = word ^^^ 0x96000000 := by
  have step25 : word ^^^ 0x02000000 = word - 0x02000000 := by
    change word ^^^ ((1 : Word) <<< (25 : BitVec 5).toNat) =
      word - ((1 : Word) <<< (25 : BitVec 5).toNat)
    exact (Cryptopals.MD4WangSeventhDifference55.subtract_onehot_eq_xor_of_set
      word 25 h25).symm
  have step26 : (word ^^^ 0x02000000) ^^^ 0x04000000 =
      (word ^^^ 0x02000000) + 0x04000000 := by
    change (word ^^^ 0x02000000) ^^^ BitVec.twoPow 32 26 =
      (word ^^^ 0x02000000) + BitVec.twoPow 32 26
    exact (Cryptopals.MD4WangSeventhDifference55.add_onehot_eq_xor_of_clear
      _ 26 (by simpa [BitVec.getLsbD_xor, h26])).symm
  have step28 : ((word ^^^ 0x02000000) ^^^ 0x04000000) ^^^
      0x10000000 =
      ((word ^^^ 0x02000000) ^^^ 0x04000000) - 0x10000000 := by
    change ((word ^^^ 0x02000000) ^^^ 0x04000000) ^^^
        ((1 : Word) <<< (28 : BitVec 5).toNat) =
      ((word ^^^ 0x02000000) ^^^ 0x04000000) -
        ((1 : Word) <<< (28 : BitVec 5).toNat)
    exact (Cryptopals.MD4WangSeventhDifference55.subtract_onehot_eq_xor_of_set
      _ 28 (by simp [h28])).symm
  have step31 : (((word ^^^ 0x02000000) ^^^ 0x04000000) ^^^
      0x10000000) ^^^ 0x80000000 =
      (((word ^^^ 0x02000000) ^^^ 0x04000000) ^^^
        0x10000000) - 0x80000000 := by
    change (((word ^^^ 0x02000000) ^^^ 0x04000000) ^^^
        0x10000000) ^^^ ((1 : Word) <<< (31 : BitVec 5).toNat) =
      (((word ^^^ 0x02000000) ^^^ 0x04000000) ^^^
        0x10000000) - ((1 : Word) <<< (31 : BitVec 5).toNat)
    exact (Cryptopals.MD4WangSeventhDifference55.subtract_onehot_eq_xor_of_set
      _ 31 (by simp [h31])).symm
  calc
    word + 0x72000000 =
        word - 0x02000000 + 0x04000000 -
          0x10000000 - 0x80000000 := by
            rw [show (0x72000000 : Word) =
              -0x02000000 + 0x04000000 -
                0x10000000 - 0x80000000 by decide]
            ring
    _ = (((word ^^^ 0x02000000) ^^^ 0x04000000) ^^^
          0x10000000) ^^^ 0x80000000 := by
            rw [step31, step28, step26, step25]
    _ = word ^^^ 0x96000000 := by
      rw [BitVec.xor_assoc, BitVec.xor_assoc, BitVec.xor_assoc]
      congr 1

private theorem later_guard (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true)
    (condition : Cryptopals.MD4Path55.BitCondition)
    (member : condition ∈ Cryptopals.MD4Path55.laterConditions0) :
    Cryptopals.MD4Path55.holds block condition = true :=
  (List.all_eq_true.mp path) condition
    (by simp [Cryptopals.MD4Path55.allConditions, member])

theorem full_path_a5_output_toggle (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 16 =
      Cryptopals.MD4Path55.stepWord block 16 ^^^ 0x96000000 := by
  rw [Cryptopals.MD4WangSeventeenthDifference55.full_path_seventeenth_positive_difference
    block path]
  apply a5_signed_difference_is_xor
  · have h := later_guard block path ⟨16, 25, false, 49, 0⟩
      (by simp [Cryptopals.MD4Path55.laterConditions0])
    simpa [Cryptopals.MD4Path55.holds] using h
  · have h := later_guard block path ⟨16, 26, true, 49, 0⟩
      (by simp [Cryptopals.MD4Path55.laterConditions0])
    simpa [Cryptopals.MD4Path55.holds] using h
  · have h := later_guard block path ⟨16, 28, false, 49, 0⟩
      (by simp [Cryptopals.MD4Path55.laterConditions0])
    simpa [Cryptopals.MD4Path55.holds] using h
  · have h := later_guard block path ⟨16, 31, false, 49, 0⟩
      (by simp [Cryptopals.MD4Path55.laterConditions0])
    simpa [Cryptopals.MD4Path55.holds] using h

theorem full_path_eighteenth_state_differences (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 17
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 17
    right[0] = left[0] ^^^ 0x34000000 ∧
    right[1] = left[1] ^^^ 0x96000000 ∧
    right[2] = left[2] ^^^ 0x00040000 ∧
    right[3] = left[3] := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ :=
    Cryptopals.MD4WangSeventeenthDifference55.full_path_second_round_entry_differences
      block path
  refine ⟨?_, ?_, ?_, ?_⟩
  · rw [trace_step_zero, trace_step_zero]
    exact h3
  · simpa only [step_word_eq_trace_at
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 16 (by decide),
      step_word_eq_trace_at block 16 (by decide)] using
      full_path_a5_output_toggle block path
  · rw [trace_step_two, trace_step_two]
    exact h1
  · rw [trace_step_three, trace_step_three]
    exact h2

/-- The `d5` majority change cancels the signed `d4` change after
    bits 18, 25 and 31 are shielded by the path relations. -/
theorem majority_d5_effect (a5 b4 c4 : Word)
    (same18 : a5.getLsbD 18 = c4.getLsbD 18)
    (b25 : b4.getLsbD 25 = true)
    (c25 : c4.getLsbD 25 = true)
    (a26 : a5.getLsbD 26 = false)
    (b26 : b4.getLsbD 26 = true)
    (c26 : c4.getLsbD 26 = false)
    (a28 : a5.getLsbD 28 = true)
    (b28 : b4.getLsbD 28 = true)
    (c28 : c4.getLsbD 28 = false)
    (same31 : b4.getLsbD 31 = c4.getLsbD 31) :
    Cryptopals.MD4ModificationCore.majority
      (a5 ^^^ 0x96000000) (b4 ^^^ 0x00040000) c4 =
    Cryptopals.MD4ModificationCore.majority a5 b4 c4 ^^^
      0x14000000 := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro i hi
  simp only [Cryptopals.MD4ModificationCore.majority,
    BitVec.getLsbD_or, BitVec.getLsbD_and, BitVec.getLsbD_xor]
  interval_cases i <;> simp_all
  case «18» =>
    cases h : c4.getLsbD 18 <;> simp_all
  case «31» =>
    cases h : c4.getLsbD 31 <;> simp_all

private theorem eighteenth_state_words (block : WordBlock) :
    (traceAt block 17)[1] = Cryptopals.MD4Path55.stepWord block 16 ∧
    (traceAt block 17)[2] = Cryptopals.MD4Path55.stepWord block 15 ∧
    (traceAt block 17)[3] = Cryptopals.MD4Path55.stepWord block 14 := by
  refine ⟨(step_word_eq_trace_at block 16 (by decide)).symm, ?_, ?_⟩
  · rw [trace_step_two block 16]
    exact (step_word_eq_trace_at block 15 (by decide)).symm
  · rw [trace_step_three block 16, trace_step_two block 15]
    exact (step_word_eq_trace_at block 14 (by decide)).symm

private theorem path_guard (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true)
    (condition : Cryptopals.MD4Path55.BitCondition)
    (member : condition ∈ Cryptopals.MD4Path55.allConditions) :
    Cryptopals.MD4Path55.holds block condition = true :=
  (List.all_eq_true.mp path) condition member

theorem full_path_d5_majority_toggle (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 17
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 17
    Cryptopals.MD4ModificationCore.majority right[1] right[2] right[3] =
      Cryptopals.MD4ModificationCore.majority left[1] left[2] left[3] ^^^
        0x14000000 := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ :=
    full_path_eighteenth_state_differences block path
  rw [h1, h2, h3]
  obtain ⟨a5, b4, c4⟩ := eighteenth_state_words block
  rw [a5, b4, c4]
  apply majority_d5_effect
  · have h := path_guard block path ⟨16, 18, true, 14, 18⟩
      (by simp [Cryptopals.MD4Path55.allConditions,
        Cryptopals.MD4Path55.laterConditions0])
    simpa [Cryptopals.MD4Path55.holds] using h
  · have h := path_guard block path ⟨15, 25, false, 49, 0⟩
      (by simp [Cryptopals.MD4Path55.allConditions,
        Cryptopals.MD4Path55.firstConditions5])
    simpa [Cryptopals.MD4Path55.holds] using h
  · have h := path_guard block path ⟨14, 25, false, 49, 0⟩
      (by simp [Cryptopals.MD4Path55.allConditions,
        Cryptopals.MD4Path55.firstConditions5])
    simpa [Cryptopals.MD4Path55.holds] using h
  · have h := path_guard block path ⟨16, 26, true, 49, 0⟩
      (by simp [Cryptopals.MD4Path55.allConditions,
        Cryptopals.MD4Path55.laterConditions0])
    simpa [Cryptopals.MD4Path55.holds] using h
  · have h := path_guard block path ⟨15, 26, false, 49, 0⟩
      (by simp [Cryptopals.MD4Path55.allConditions,
        Cryptopals.MD4Path55.firstConditions5])
    simpa [Cryptopals.MD4Path55.holds] using h
  · have h := path_guard block path ⟨14, 26, true, 49, 0⟩
      (by simp [Cryptopals.MD4Path55.allConditions,
        Cryptopals.MD4Path55.firstConditions5])
    simpa [Cryptopals.MD4Path55.holds] using h
  · have h := path_guard block path ⟨16, 28, false, 49, 0⟩
      (by simp [Cryptopals.MD4Path55.allConditions,
        Cryptopals.MD4Path55.laterConditions0])
    simpa [Cryptopals.MD4Path55.holds] using h
  · have h := path_guard block path ⟨15, 28, false, 49, 0⟩
      (by simp [Cryptopals.MD4Path55.allConditions,
        Cryptopals.MD4Path55.firstConditions5])
    simpa [Cryptopals.MD4Path55.holds] using h
  · have h := path_guard block path ⟨14, 28, true, 49, 0⟩
      (by simp [Cryptopals.MD4Path55.allConditions,
        Cryptopals.MD4Path55.firstConditions5])
    simpa [Cryptopals.MD4Path55.holds] using h
  · have h := path_guard block path ⟨15, 31, true, 14, 31⟩
      (by simp [Cryptopals.MD4Path55.allConditions,
        Cryptopals.MD4Path55.firstConditions6])
    simpa [Cryptopals.MD4Path55.holds] using h

theorem clear_set_majority_xor_signed (word : Word)
    (h26 : word.getLsbD 26 = false)
    (h28 : word.getLsbD 28 = true) :
    word ^^^ 0x14000000 =
      word + 0x04000000 - 0x10000000 := by
  have add26 : word ^^^ 0x04000000 = word + 0x04000000 := by
    change word ^^^ BitVec.twoPow 32 26 =
      word + BitVec.twoPow 32 26
    exact (Cryptopals.MD4WangSeventhDifference55.add_onehot_eq_xor_of_clear
      word 26 h26).symm
  have set28 : (word ^^^ 0x04000000).getLsbD 28 = true := by
    simp [h28]
  have sub28 : (word ^^^ 0x04000000) ^^^ 0x10000000 =
      (word ^^^ 0x04000000) - 0x10000000 := by
    change (word ^^^ 0x04000000) ^^^
        ((1 : Word) <<< (28 : BitVec 5).toNat) =
      (word ^^^ 0x04000000) -
        ((1 : Word) <<< (28 : BitVec 5).toNat)
    exact (Cryptopals.MD4WangSeventhDifference55.subtract_onehot_eq_xor_of_set
      _ 28 set28).symm
  calc
    word ^^^ 0x14000000 =
        (word ^^^ 0x04000000) ^^^ 0x10000000 := by
          rw [BitVec.xor_assoc]
          congr 1
    _ = word + 0x04000000 - 0x10000000 := by
      rw [sub28, add26]

theorem full_path_d5_majority_bits (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let state := traceAt block 17
    (Cryptopals.MD4ModificationCore.majority
      state[1] state[2] state[3]).getLsbD 26 = false ∧
    (Cryptopals.MD4ModificationCore.majority
      state[1] state[2] state[3]).getLsbD 28 = true := by
  dsimp only
  obtain ⟨a5, b4, c4⟩ := eighteenth_state_words block
  rw [a5, b4, c4]
  have a26 := path_guard block path ⟨16, 26, true, 49, 0⟩
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.laterConditions0])
  have c26 := path_guard block path ⟨14, 26, true, 49, 0⟩
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.firstConditions5])
  have a28 := path_guard block path ⟨16, 28, false, 49, 0⟩
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.laterConditions0])
  have b28 := path_guard block path ⟨15, 28, false, 49, 0⟩
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.firstConditions5])
  simp [Cryptopals.MD4Path55.holds] at a26 c26 a28 b28
  simp [Cryptopals.MD4ModificationCore.majority, a26, c26, a28, b28]

theorem full_path_d5_majority_signed_difference (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 17
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 17
    Cryptopals.MD4ModificationCore.majority right[1] right[2] right[3] =
      Cryptopals.MD4ModificationCore.majority left[1] left[2] left[3] +
        0x04000000 - 0x10000000 := by
  dsimp only
  rw [full_path_d5_majority_toggle block path]
  obtain ⟨h26, h28⟩ := full_path_d5_majority_bits block path
  exact clear_set_majority_xor_signed _ h26 h28

private theorem d5_state_zero_word (block : WordBlock) :
    (traceAt block 17)[0] = Cryptopals.MD4Path55.stepWord block 13 := by
  rw [trace_step_zero block 16, trace_step_three block 15,
    trace_step_two block 14]
  exact (step_word_eq_trace_at block 13 (by decide)).symm

theorem full_path_d5_first_word_signed_difference (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (traceAt (Cryptopals.MD4WordEncoding55.differentialBlock block) 17)[0] =
      (traceAt block 17)[0] - 0x04000000 + 0x10000000 := by
  rw [d5_state_zero_word, d5_state_zero_word block]
  exact Cryptopals.MD4WangFourteenthDifference55.full_path_fourteenth_signed_difference
    block path

private def d5StepInput (block : WordBlock) : Word :=
  let state := traceAt block 17
  state[0] + Cryptopals.MD4ModificationCore.majority
    state[1] state[2] state[3] + block[4] + 0x5a827999

theorem full_path_d5_input_equal (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    d5StepInput (Cryptopals.MD4WordEncoding55.differentialBlock block) =
      d5StepInput block := by
  have first := full_path_d5_first_word_signed_difference block path
  have majority := full_path_d5_majority_signed_difference block path
  dsimp only at majority
  simp only [d5StepInput]
  rw [first, majority]
  have word4 := Cryptopals.MD4DifferentialSuffix55.wang_unchanged_word
    block 4 (by decide) (by decide) (by decide) (by decide)
  rw [word4]
  ring

theorem d5_step_word_is_rotated_input (block : WordBlock) :
    Cryptopals.MD4Path55.stepWord block 17 =
      (d5StepInput block).rotateLeft 5 := by
  rw [step_word_eq_trace_at block 17 (by decide), trace_at_succ]
  simp only [show 17 / 16 = 1 by decide,
    show 17 % 16 = 1 by decide]
  rw [Cryptopals.MD4ModificationCore.second_round_step_output]
  simp only [Cryptopals.MD4ModificationCore.forwardSecond,
    Cryptopals.MD4ModificationCore.forwardWord,
    Cryptopals.MD4ModificationCore.inputWord,
    show Cryptopals.MD4.wordIndex 1 1 = 4 by decide,
    show Cryptopals.MD4.shift 1 1 = 5 by decide]
  rw [List.getD_eq_getElem block.toList 0 (by simp),
    Vector.getElem_toList]
  rfl

/-- The second round's `d5` output is identical for the paired blocks;
    its two signed input changes cancel before rotation. -/
theorem full_path_eighteenth_output_equal (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 17 =
      Cryptopals.MD4Path55.stepWord block 17 := by
  rw [d5_step_word_is_rotated_input,
    d5_step_word_is_rotated_input block,
    full_path_d5_input_equal block path]

end Cryptopals.MD4WangEighteenthDifference55
