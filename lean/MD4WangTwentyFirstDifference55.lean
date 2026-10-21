import MD4WangTwentiethDifference55
import Mathlib.Tactic.IntervalCases
import Mathlib.Tactic.Ring

set_option autoImplicit false

namespace Cryptopals.MD4WangTwentyFirstDifference55

open Cryptopals.MD4TailTrace55

abbrev Word := BitVec 32
abbrev WordBlock := Cryptopals.MD4WordEncoding55.WordBlock

/-- With b5 bit 29 set and bit 31 clear, adding `0x60000000`
    toggles exactly those two bits. Bit 30 is unrestricted. -/
theorem b5_signed_difference_is_xor (word : Word)
    (h29 : word.getLsbD 29 = true)
    (h31 : word.getLsbD 31 = false) :
    word + 0x60000000 = word ^^^ 0xa0000000 := by
  have sub29 : word ^^^ 0x20000000 = word - 0x20000000 := by
    change word ^^^ ((1 : Word) <<< (29 : BitVec 5).toNat) =
      word - ((1 : Word) <<< (29 : BitVec 5).toNat)
    exact (Cryptopals.MD4WangSeventhDifference55.subtract_onehot_eq_xor_of_set
      word 29 h29).symm
  have clear31 : (word ^^^ 0x20000000).getLsbD 31 = false := by
    simpa [BitVec.getLsbD_xor] using h31
  have add31 : (word ^^^ 0x20000000) ^^^ 0x80000000 =
      (word ^^^ 0x20000000) + 0x80000000 := by
    change (word ^^^ 0x20000000) ^^^ BitVec.twoPow 32 31 =
      (word ^^^ 0x20000000) + BitVec.twoPow 32 31
    exact (Cryptopals.MD4WangSeventhDifference55.add_onehot_eq_xor_of_clear
      _ 31 clear31).symm
  calc
    word + 0x60000000 = word - 0x20000000 + 0x80000000 := by
      rw [show (0x60000000 : Word) = -0x20000000 + 0x80000000 by decide]
      ring
    _ = (word ^^^ 0x20000000) ^^^ 0x80000000 := by
      rw [add31, sub29]
    _ = word ^^^ 0xa0000000 := by
      rw [BitVec.xor_assoc]
      congr 1

private theorem later_guard (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true)
    (condition : Cryptopals.MD4Path55.BitCondition)
    (member : condition ∈ Cryptopals.MD4Path55.laterConditions1) :
    Cryptopals.MD4Path55.holds block condition = true :=
  (List.all_eq_true.mp path) condition
    (by simp [Cryptopals.MD4Path55.allConditions, member])

theorem full_path_b5_output_toggle (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 19 =
      Cryptopals.MD4Path55.stepWord block 19 ^^^ 0xa0000000 := by
  rw [Cryptopals.MD4WangTwentiethDifference55.full_path_twentieth_positive_difference
    block path]
  apply b5_signed_difference_is_xor
  · have h := later_guard block path ⟨19, 29, false, 49, 0⟩
      (by simp [Cryptopals.MD4Path55.laterConditions1])
    simpa [Cryptopals.MD4Path55.holds] using h
  · have h := later_guard block path ⟨19, 31, true, 49, 0⟩
      (by simp [Cryptopals.MD4Path55.laterConditions1])
    simpa [Cryptopals.MD4Path55.holds] using h

theorem full_path_twenty_first_state_differences (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 20
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 20
    right[0] = left[0] ^^^ 0x96000000 ∧
    right[1] = left[1] ^^^ 0xa0000000 ∧
    right[2] = left[2] ∧
    right[3] = left[3] := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ :=
    Cryptopals.MD4WangTwentiethDifference55.full_path_twentieth_state_differences
      block path
  refine ⟨?_, ?_, ?_, ?_⟩
  · rw [trace_step_zero, trace_step_zero]
    exact h3
  · simpa only [step_word_eq_trace_at
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 19 (by decide),
      step_word_eq_trace_at block 19 (by decide)] using
      full_path_b5_output_toggle block path
  · rw [trace_step_two, trace_step_two]
    exact h1
  · rw [trace_step_three, trace_step_three]
    exact h2

/-- The `b5` difference is invisible to the next majority function when
    its other two arguments agree at bits 29 and 31. -/
theorem majority_a6_shielded (b5 c5 d5 : Word)
    (same29 : c5.getLsbD 29 = d5.getLsbD 29)
    (same31 : c5.getLsbD 31 = d5.getLsbD 31) :
    Cryptopals.MD4ModificationCore.majority
      (b5 ^^^ 0xa0000000) c5 d5 =
    Cryptopals.MD4ModificationCore.majority b5 c5 d5 := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro i hi
  simp only [Cryptopals.MD4ModificationCore.majority,
    BitVec.getLsbD_or, BitVec.getLsbD_and, BitVec.getLsbD_xor]
  interval_cases i <;> simp_all
  case «29» => cases h : c5.getLsbD 29 <;> simp_all
  case «31» => cases h : c5.getLsbD 31 <;> simp_all

private theorem twenty_first_state_words (block : WordBlock) :
    (traceAt block 20)[1] = Cryptopals.MD4Path55.stepWord block 19 ∧
    (traceAt block 20)[2] = Cryptopals.MD4Path55.stepWord block 18 ∧
    (traceAt block 20)[3] = Cryptopals.MD4Path55.stepWord block 17 := by
  refine ⟨(step_word_eq_trace_at block 19 (by decide)).symm, ?_, ?_⟩
  · rw [trace_step_two block 19]
    exact (step_word_eq_trace_at block 18 (by decide)).symm
  · rw [trace_step_three block 19, trace_step_two block 18]
    exact (step_word_eq_trace_at block 17 (by decide)).symm

theorem full_path_a6_majority_unchanged (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 20
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 20
    Cryptopals.MD4ModificationCore.majority right[1] right[2] right[3] =
      Cryptopals.MD4ModificationCore.majority left[1] left[2] left[3] := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ :=
    full_path_twenty_first_state_differences block path
  rw [h1, h2, h3]
  obtain ⟨b5, c5, d5⟩ := twenty_first_state_words block
  rw [b5, c5, d5]
  apply majority_a6_shielded
  · have h := (List.all_eq_true.mp path)
      (⟨18, 29, true, 17, 29⟩ : Cryptopals.MD4Path55.BitCondition)
      (by simp [Cryptopals.MD4Path55.allConditions,
        Cryptopals.MD4Path55.laterConditions0])
    simpa [Cryptopals.MD4Path55.holds] using h
  · have h := later_guard block path ⟨18, 31, true, 17, 31⟩
      (by simp [Cryptopals.MD4Path55.laterConditions1])
    simpa [Cryptopals.MD4Path55.holds] using h

private theorem a6_state_zero_word (block : WordBlock) :
    (traceAt block 20)[0] = Cryptopals.MD4Path55.stepWord block 16 := by
  rw [trace_step_zero block 19, trace_step_three block 18,
    trace_step_two block 17]
  exact (step_word_eq_trace_at block 16 (by decide)).symm

theorem full_path_a6_first_word_difference (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (traceAt (Cryptopals.MD4WordEncoding55.differentialBlock block) 20)[0] =
      (traceAt block 20)[0] + 0x72000000 := by
  rw [a6_state_zero_word, a6_state_zero_word block]
  exact Cryptopals.MD4WangSeventeenthDifference55.full_path_seventeenth_positive_difference
    block path

private def a6StepInput (block : WordBlock) : Word :=
  let state := traceAt block 20
  state[0] + Cryptopals.MD4ModificationCore.majority
    state[1] state[2] state[3] + block[1] + 0x5a827999

theorem full_path_a6_input_difference (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    a6StepInput (Cryptopals.MD4WordEncoding55.differentialBlock block) =
      a6StepInput block + 0xf2000000 := by
  have first := full_path_a6_first_word_difference block path
  have majority := full_path_a6_majority_unchanged block path
  dsimp only at majority
  simp only [a6StepInput]
  rw [first, majority,
    Cryptopals.MD4WangFirstDifference55.wang_word_one_difference]
  rw [show (0xf2000000 : Word) = 0x72000000 + 0x80000000 by decide]
  ring

private theorem rotate_three_signed_a6 (word : Word)
    (bit25 : word.getLsbD 25 = true)
    (bit28 : word.getLsbD 28 = true) :
    (word + 0xf2000000).rotateLeft 3 =
      word.rotateLeft 3 + 0x90000000 := by
  have low_bound : 301989888 ≤ word.toNat % 536870912 := by
    have at25 := bit25
    have at28 := bit28
    change Nat.testBit word.toNat 25 = true at at25
    change Nat.testBit word.toNat 28 = true at at28
    simp only [Nat.testBit_eq_decide_div_mod_eq, decide_eq_true_eq] at at25 at28
    norm_num at at25 at28
    omega
  have xbound := word.isLt
  have yvalue : (word + 0xf2000000).toNat =
      word.toNat - 234881024 := by
    rw [BitVec.toNat_add]
    norm_num
    omega
  have high_same : (word + 0xf2000000).toNat / 536870912 =
      word.toNat / 536870912 := by
    rw [yvalue]
    omega
  have low_value : (word + 0xf2000000).toNat % 536870912 =
      word.toNat % 536870912 - 234881024 := by
    rw [yvalue]
    omega
  apply BitVec.eq_of_toNat_eq
  rw [Cryptopals.MD4WangSeventeenthDifference55.rotate_three_toNat
      (word + 0xf2000000), low_value, high_same,
    BitVec.toNat_add,
    Cryptopals.MD4WangSeventeenthDifference55.rotate_three_toNat word]
  norm_num
  omega

theorem a6_step_word_is_rotated_input (block : WordBlock) :
    Cryptopals.MD4Path55.stepWord block 20 =
      (a6StepInput block).rotateLeft 3 := by
  rw [step_word_eq_trace_at block 20 (by decide), trace_at_succ]
  simp only [show 20 / 16 = 1 by decide,
    show 20 % 16 = 4 by decide]
  rw [Cryptopals.MD4ModificationCore.second_round_step_output]
  simp only [Cryptopals.MD4ModificationCore.forwardSecond,
    Cryptopals.MD4ModificationCore.forwardWord,
    Cryptopals.MD4ModificationCore.inputWord,
    show Cryptopals.MD4.wordIndex 1 4 = 1 by decide,
    show Cryptopals.MD4.shift 1 4 = 3 by decide]
  rw [List.getD_eq_getElem block.toList 0 (by simp),
    Vector.getElem_toList]
  rfl

theorem full_path_a6_input_high_bits_set (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (a6StepInput block).getLsbD 25 = true ∧
    (a6StepInput block).getLsbD 28 = true := by
  have h28 := later_guard block path ⟨20, 28, false, 49, 0⟩
    (by simp [Cryptopals.MD4Path55.laterConditions1])
  have h31 := later_guard block path ⟨20, 31, false, 49, 0⟩
    (by simp [Cryptopals.MD4Path55.laterConditions1])
  simp only [Cryptopals.MD4Path55.holds] at h28 h31
  rw [a6_step_word_is_rotated_input,
    BitVec.getLsbD_rotateLeft] at h28 h31
  simpa using And.intro h28 h31

/-- The guarded carry across rotation 3 converts the `a6` input
    subtraction into its signed output increase `+0x90000000`. -/
theorem full_path_twenty_first_positive_difference (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 20 =
      Cryptopals.MD4Path55.stepWord block 20 + 0x90000000 := by
  obtain ⟨h25, h28⟩ := full_path_a6_input_high_bits_set block path
  rw [a6_step_word_is_rotated_input,
    a6_step_word_is_rotated_input block,
    full_path_a6_input_difference block path]
  exact rotate_three_signed_a6 _ h25 h28

end Cryptopals.MD4WangTwentyFirstDifference55
