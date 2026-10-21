import MD4WangThirteenthDifference55
import Mathlib.Tactic.IntervalCases
import Mathlib.Tactic.Ring

set_option autoImplicit false

namespace Cryptopals.MD4WangFourteenthDifference55

open Cryptopals.MD4TailTrace55
open Cryptopals.MD4WangThirteenthDifference55

abbrev Word := BitVec 32
abbrev WordBlock := Cryptopals.MD4WordEncoding55.WordBlock

/-- The a4 selector change reaches the d4 chooser only at bit 25.
    The b3 and c3 changes are shielded by a4. -/
theorem choose_d4_bit_25_effect (a4 b3 c3 : Word)
    (a22 : a4.getLsbD 22 = false)
    (a25 : a4.getLsbD 25 = false)
    (a29 : a4.getLsbD 29 = true)
    (a31 : a4.getLsbD 31 = false)
    (b22 : b3.getLsbD 22 = false)
    (b25 : b3.getLsbD 25 = true)
    (c22 : c3.getLsbD 22 = false)
    (c25 : c3.getLsbD 25 = false) :
    Cryptopals.MD4ModificationCore.choose
      (a4 ^^^ 0x02400000) (b3 ^^^ 0x80000000)
      (c3 ^^^ 0x20000000) =
    Cryptopals.MD4ModificationCore.choose a4 b3 c3 ^^^
      0x02000000 := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro i hi
  simp only [Cryptopals.MD4ModificationCore.choose,
    BitVec.getLsbD_or, BitVec.getLsbD_and, BitVec.getLsbD_not,
    BitVec.getLsbD_xor]
  interval_cases i <;> simp_all

private theorem fourteenth_state_words (block : WordBlock) :
    (traceAt block 13)[1] = Cryptopals.MD4Path55.stepWord block 12 ∧
    (traceAt block 13)[2] = Cryptopals.MD4Path55.stepWord block 11 ∧
    (traceAt block 13)[3] = Cryptopals.MD4Path55.stepWord block 10 := by
  refine ⟨(step_word_eq_trace_at block 12 (by decide)).symm, ?_, ?_⟩
  · rw [trace_step_two block 12]
    exact (step_word_eq_trace_at block 11 (by decide)).symm
  · rw [trace_step_three block 12, trace_step_two block 11]
    exact (step_word_eq_trace_at block 10 (by decide)).symm

theorem full_path_fourteenth_state_differences (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 13
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 13
    right[0] = left[0] ^^^ 0x02780000 ∧
    right[1] = left[1] ^^^ 0x02400000 ∧
    right[2] = left[2] ^^^ 0x80000000 ∧
    right[3] = left[3] ^^^ 0x20000000 := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ :=
    full_path_thirteenth_state_differences block path
  refine ⟨?_, ?_, ?_, ?_⟩
  · rw [trace_step_zero, trace_step_zero]
    exact h3
  · simpa only [step_word_eq_trace_at
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 12 (by decide),
      step_word_eq_trace_at block 12 (by decide)] using
      full_path_thirteenth_output_toggle block path
  · rw [trace_step_two, trace_step_two]
    exact h1
  · rw [trace_step_three, trace_step_three]
    exact h2

theorem full_path_fourteenth_a4_high_guards (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 12).getLsbD 29 = true ∧
    (Cryptopals.MD4Path55.stepWord block 12).getLsbD 31 = false := by
  have h29 := (List.all_eq_true.mp path)
    (⟨12, 29, false, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.firstConditions4])
  have h31 := (List.all_eq_true.mp path)
    (⟨12, 31, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.firstConditions4])
  exact ⟨by simpa [Cryptopals.MD4Path55.holds] using h29,
    by simpa [Cryptopals.MD4Path55.holds] using h31⟩

theorem full_path_fourteenth_choice_difference (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 13
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 13
    Cryptopals.MD4ModificationCore.choose right[1] right[2] right[3] =
      Cryptopals.MD4ModificationCore.choose left[1] left[2] left[3] ^^^
        0x02000000 := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ :=
    full_path_fourteenth_state_differences block path
  rw [h1, h2, h3]
  obtain ⟨a4, b3, c3⟩ := fourteenth_state_words block
  rw [a4, b3, c3]
  obtain ⟨a22, a25⟩ := full_path_thirteenth_a4_bits_clear block path
  obtain ⟨a29, a31⟩ := full_path_fourteenth_a4_high_guards block path
  obtain ⟨_, _, _, b25, _⟩ :=
    full_path_thirteenth_b3_guards
      block path
  obtain ⟨_, _, _, _, c22, c25⟩ :=
    Cryptopals.MD4WangTwelfthDifference55.full_path_twelfth_c3_guards
      block path
  exact choose_d4_bit_25_effect
    (Cryptopals.MD4Path55.stepWord block 12)
    (Cryptopals.MD4Path55.stepWord block 11)
    (Cryptopals.MD4Path55.stepWord block 10)
    a22 a25 a29 a31
    (full_path_thirteenth_b3_bit_22_clear block path)
    b25 c22 c25

theorem full_path_fourteenth_choice_bit_25_clear (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4ModificationCore.choose
      (traceAt block 13)[1] (traceAt block 13)[2]
      (traceAt block 13)[3]).getLsbD 25 = false := by
  obtain ⟨a4, _, c3⟩ := fourteenth_state_words block
  rw [a4, c3]
  have a25 := (full_path_thirteenth_a4_bits_clear block path).2
  have c25 :=
    (Cryptopals.MD4WangTwelfthDifference55.full_path_twelfth_c3_guards
      block path).2.2.2.2.2
  simp only [Cryptopals.MD4ModificationCore.choose,
    BitVec.getLsbD_or, BitVec.getLsbD_and, BitVec.getLsbD_not]
  simp_all

theorem full_path_fourteenth_choice_positive_difference (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 13
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 13
    Cryptopals.MD4ModificationCore.choose right[1] right[2] right[3] =
      Cryptopals.MD4ModificationCore.choose left[1] left[2] left[3] +
        0x02000000 := by
  dsimp only
  rw [full_path_fourteenth_choice_difference block path]
  change Cryptopals.MD4ModificationCore.choose
      (traceAt block 13)[1] (traceAt block 13)[2]
      (traceAt block 13)[3] ^^^ BitVec.twoPow 32 25 =
    Cryptopals.MD4ModificationCore.choose
      (traceAt block 13)[1] (traceAt block 13)[2]
      (traceAt block 13)[3] + BitVec.twoPow 32 25
  exact (Cryptopals.MD4WangSeventhDifference55.add_onehot_eq_xor_of_clear
    _ 25 (full_path_fourteenth_choice_bit_25_clear block path)).symm

private theorem fourteenth_state_zero_word (block : WordBlock) :
    (traceAt block 13)[0] = Cryptopals.MD4Path55.stepWord block 9 := by
  rw [trace_step_zero block 12, trace_step_three block 11,
    trace_step_two block 10]
  exact (step_word_eq_trace_at block 9 (by decide)).symm

theorem full_path_fourteenth_first_word_signed_difference
    (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (traceAt (Cryptopals.MD4WordEncoding55.differentialBlock block) 13)[0] =
      (traceAt block 13)[0] + 0x00080000 + 0x00100000 -
        0x02000000 := by
  rw [fourteenth_state_zero_word, fourteenth_state_zero_word block]
  exact Cryptopals.MD4WangTenthDifference55.full_path_tenth_signed_difference
    block path

theorem wang_word_thirteen_unchanged (block : WordBlock) :
    (Cryptopals.MD4WordEncoding55.differentialBlock block)[13] =
      block[13] := by
  exact Cryptopals.MD4DifferentialSuffix55.wang_unchanged_word
    block 13 (by decide) (by decide) (by decide) (by decide)

private def fourteenthStepInput (block : WordBlock) : Word :=
  let state := traceAt block 13
  state[0] + Cryptopals.MD4ModificationCore.choose
    state[1] state[2] state[3] + block[13]

theorem full_path_fourteenth_input_difference (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    fourteenthStepInput (Cryptopals.MD4WordEncoding55.differentialBlock block) =
      fourteenthStepInput block + 0x00080000 + 0x00100000 := by
  have first := full_path_fourteenth_first_word_signed_difference block path
  have choice := full_path_fourteenth_choice_positive_difference block path
  dsimp only at choice
  simp only [fourteenthStepInput]
  rw [first, choice, wang_word_thirteen_unchanged]
  ring

private theorem fourteenth_step_from_state (state : Cryptopals.MD4.State)
    (block : WordBlock) :
    (Cryptopals.MD4.roundStep state 0 13 block)[1] =
      (state[0] + Cryptopals.MD4ModificationCore.choose
        state[1] state[2] state[3] + block[13]).rotateLeft 7 := by
  simp only [Cryptopals.MD4.roundStep, Vector.getElem_mk]
  simp only [Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift,
    ite_true]
  change (state[0] +
      (state[1] &&& state[2] ||| ~~~state[1] &&& state[3]) +
      block.toList.getD 13 0 + 0).rotateLeft 7 =
    (state[0] + Cryptopals.MD4ModificationCore.choose
      state[1] state[2] state[3] + block[13]).rotateLeft 7
  rw [List.getD_eq_getElem block.toList 0 (by simp)]
  rw [Vector.getElem_toList]
  simp only [add_zero, Cryptopals.MD4ModificationCore.choose]

theorem fourteenth_step_word_is_rotated_input (block : WordBlock) :
    Cryptopals.MD4Path55.stepWord block 13 =
      (fourteenthStepInput block).rotateLeft 7 := by
  rw [step_word_eq_trace_at block 13 (by decide), trace_at_succ]
  exact fourteenth_step_from_state (traceAt block 13) block


theorem full_path_fourteenth_d4_bits (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 13).getLsbD 26 = true ∧
    (Cryptopals.MD4Path55.stepWord block 13).getLsbD 28 = true ∧
    (Cryptopals.MD4Path55.stepWord block 13).getLsbD 29 = false := by
  refine ⟨?_, ?_, ?_⟩
  · have selected := (List.all_eq_true.mp path)
      (⟨13, 26, false, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by simp [Cryptopals.MD4Path55.allConditions,
        Cryptopals.MD4Path55.firstConditions5])
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := (List.all_eq_true.mp path)
      (⟨13, 28, false, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by simp [Cryptopals.MD4Path55.allConditions,
        Cryptopals.MD4Path55.firstConditions5])
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := (List.all_eq_true.mp path)
      (⟨13, 29, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by simp [Cryptopals.MD4Path55.allConditions,
        Cryptopals.MD4Path55.firstConditions5])
    simpa [Cryptopals.MD4Path55.holds] using selected

theorem full_path_fourteenth_input_bits (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (fourteenthStepInput block).getLsbD 19 = true ∧
    (fourteenthStepInput block).getLsbD 21 = true ∧
    (fourteenthStepInput block).getLsbD 22 = false := by
  obtain ⟨h26, h28, h29⟩ :=
    full_path_fourteenth_d4_bits block path
  rw [fourteenth_step_word_is_rotated_input,
    BitVec.getLsbD_rotateLeft] at h26 h28 h29
  simpa using And.intro h26 (And.intro h28 h29)

theorem carry_toggles_21_to_22 (word : Word)
    (h21 : word.getLsbD 21 = true)
    (h22 : word.getLsbD 22 = false) :
    word + 0x00200000 = word ^^^ 0x00600000 := by
  have sub21 : word - 0x00200000 = word ^^^ 0x00200000 := by
    change word - ((1 : Word) <<< (21 : BitVec 5).toNat) =
      word ^^^ ((1 : Word) <<< (21 : BitVec 5).toNat)
    exact Cryptopals.MD4WangSeventhDifference55.subtract_onehot_eq_xor_of_set
      word 21 h21
  have clear22 : (word - 0x00200000).getLsbD 22 = false := by
    rw [sub21, BitVec.getLsbD_xor]
    simpa only [show (0x00200000 : Word).getLsbD 22 = false by decide,
      Bool.xor_false] using h22
  have add22 : (word - 0x00200000) + 0x00400000 =
      (word - 0x00200000) ^^^ 0x00400000 := by
    change (word - 0x00200000) + BitVec.twoPow 32 22 =
      (word - 0x00200000) ^^^ BitVec.twoPow 32 22
    exact Cryptopals.MD4WangSeventhDifference55.add_onehot_eq_xor_of_clear
      _ 22 clear22
  calc
    word + 0x00200000 =
        (word - 0x00200000) + 0x00400000 := by ring
    _ = (word - 0x00200000) ^^^ 0x00400000 := add22
    _ = (word ^^^ 0x00200000) ^^^ 0x00400000 := by rw [sub21]
    _ = word ^^^ 0x00600000 := by
      rw [BitVec.xor_assoc]
      congr 1

theorem fourteenth_input_signed_toggle (word : Word)
    (h19 : word.getLsbD 19 = true)
    (h21 : word.getLsbD 21 = true)
    (h22 : word.getLsbD 22 = false) :
    word + 0x00080000 + 0x00100000 =
      word ^^^ 0x00680000 := by
  have sub19 : word - 0x00080000 = word ^^^ 0x00080000 := by
    change word - ((1 : Word) <<< (19 : BitVec 5).toNat) =
      word ^^^ ((1 : Word) <<< (19 : BitVec 5).toNat)
    exact Cryptopals.MD4WangSeventhDifference55.subtract_onehot_eq_xor_of_set
      word 19 h19
  have still21 : (word - 0x00080000).getLsbD 21 = true := by
    rw [sub19, BitVec.getLsbD_xor]
    simp [h21]
  have still22 : (word - 0x00080000).getLsbD 22 = false := by
    rw [sub19, BitVec.getLsbD_xor]
    simpa only [show (0x00080000 : Word).getLsbD 22 = false by decide,
      Bool.xor_false] using h22
  have carry := carry_toggles_21_to_22
    (word - 0x00080000) still21 still22
  calc
    word + 0x00080000 + 0x00100000 =
        (word - 0x00080000) + 0x00200000 := by ring
    _ = (word - 0x00080000) ^^^ 0x00600000 := carry
    _ = (word ^^^ 0x00080000) ^^^ 0x00600000 := by rw [sub19]
    _ = word ^^^ 0x00680000 := by
      rw [BitVec.xor_assoc]
      congr 1

private theorem rotateLeft_xor_7 (x y : Word) :
    (x ^^^ y).rotateLeft 7 = x.rotateLeft 7 ^^^ y.rotateLeft 7 := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index within
  simp [BitVec.getLsbD_rotateLeft, BitVec.getLsbD_xor,
    Bool.and_xor_distrib_left]
  by_cases low : index < 7 <;> simp [low, within]

theorem full_path_fourteenth_output_toggle (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 13 =
      Cryptopals.MD4Path55.stepWord block 13 ^^^ 0x34000000 := by
  obtain ⟨h19, h21, h22⟩ := full_path_fourteenth_input_bits block path
  have toggle := fourteenth_input_signed_toggle
    (fourteenthStepInput block) h19 h21 h22
  rw [fourteenth_step_word_is_rotated_input,
    fourteenth_step_word_is_rotated_input block,
    full_path_fourteenth_input_difference block path,
    toggle, rotateLeft_xor_7]
  congr 1

theorem carry_toggles_28_to_29 (word : Word)
    (h28 : word.getLsbD 28 = true)
    (h29 : word.getLsbD 29 = false) :
    word + 0x10000000 = word ^^^ 0x30000000 := by
  have sub28 : word - 0x10000000 = word ^^^ 0x10000000 := by
    change word - ((1 : Word) <<< (28 : BitVec 5).toNat) =
      word ^^^ ((1 : Word) <<< (28 : BitVec 5).toNat)
    exact Cryptopals.MD4WangSeventhDifference55.subtract_onehot_eq_xor_of_set
      word 28 h28
  have clear29 : (word - 0x10000000).getLsbD 29 = false := by
    rw [sub28, BitVec.getLsbD_xor]
    simpa only [show (0x10000000 : Word).getLsbD 29 = false by decide,
      Bool.xor_false] using h29
  have add29 : (word - 0x10000000) + 0x20000000 =
      (word - 0x10000000) ^^^ 0x20000000 := by
    change (word - 0x10000000) + BitVec.twoPow 32 29 =
      (word - 0x10000000) ^^^ BitVec.twoPow 32 29
    exact Cryptopals.MD4WangSeventhDifference55.add_onehot_eq_xor_of_clear
      _ 29 clear29
  calc
    word + 0x10000000 =
        (word - 0x10000000) + 0x20000000 := by ring
    _ = (word - 0x10000000) ^^^ 0x20000000 := add29
    _ = (word ^^^ 0x10000000) ^^^ 0x20000000 := by rw [sub28]
    _ = word ^^^ 0x30000000 := by
      rw [BitVec.xor_assoc]
      congr 1

theorem fourteenth_output_signed_toggle (word : Word)
    (h26 : word.getLsbD 26 = true)
    (h28 : word.getLsbD 28 = true)
    (h29 : word.getLsbD 29 = false) :
    word ^^^ 0x34000000 =
      word - 0x04000000 + 0x10000000 := by
  have sub26 : word - 0x04000000 = word ^^^ 0x04000000 := by
    change word - ((1 : Word) <<< (26 : BitVec 5).toNat) =
      word ^^^ ((1 : Word) <<< (26 : BitVec 5).toNat)
    exact Cryptopals.MD4WangSeventhDifference55.subtract_onehot_eq_xor_of_set
      word 26 h26
  have still28 : (word - 0x04000000).getLsbD 28 = true := by
    rw [sub26, BitVec.getLsbD_xor]
    simp [h28]
  have still29 : (word - 0x04000000).getLsbD 29 = false := by
    rw [sub26, BitVec.getLsbD_xor]
    simpa only [show (0x04000000 : Word).getLsbD 29 = false by decide,
      Bool.xor_false] using h29
  have carry := carry_toggles_28_to_29
    (word - 0x04000000) still28 still29
  calc
    word ^^^ 0x34000000 =
        (word ^^^ 0x04000000) ^^^ 0x30000000 := by
          rw [BitVec.xor_assoc]
          congr 1
    _ = (word - 0x04000000) ^^^ 0x30000000 := by rw [sub26]
    _ = word - 0x04000000 + 0x10000000 := carry.symm

/-- Wang Table 5, operation 14 (zero-indexed 13): the d4 signed result. -/
theorem full_path_fourteenth_signed_difference (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 13 =
      Cryptopals.MD4Path55.stepWord block 13 -
        0x04000000 + 0x10000000 := by
  rw [full_path_fourteenth_output_toggle block path]
  obtain ⟨h26, h28, h29⟩ := full_path_fourteenth_d4_bits block path
  exact fourteenth_output_signed_toggle _ h26 h28 h29

end Cryptopals.MD4WangFourteenthDifference55
