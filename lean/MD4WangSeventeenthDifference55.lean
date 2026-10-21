import MD4WangSixteenthDifference55
import Mathlib.Tactic.IntervalCases
import Mathlib.Tactic.Ring

set_option autoImplicit false
set_option maxRecDepth 2048

namespace Cryptopals.MD4WangSeventeenthDifference55

open Cryptopals.MD4TailTrace55

abbrev Word := BitVec 32
abbrev WordBlock := Cryptopals.MD4WordEncoding55.WordBlock

/-- In the first second-round step, changing b4 bit 18 is shielded by
    c4=d4 there. The changed d4 bits 26 and 28 each turn a majority one
    into zero; its bit 29 is shielded by b4=c4=0. -/
theorem majority_a5_effect (b4 c4 d4 : Word)
    (same18 : c4.getLsbD 18 = d4.getLsbD 18)
    (b26 : b4.getLsbD 26 = true)
    (c26 : c4.getLsbD 26 = false)
    (d26 : d4.getLsbD 26 = true)
    (b28 : b4.getLsbD 28 = true)
    (c28 : c4.getLsbD 28 = false)
    (d28 : d4.getLsbD 28 = true)
    (b29 : b4.getLsbD 29 = false)
    (c29 : c4.getLsbD 29 = false) :
    Cryptopals.MD4ModificationCore.majority
      (b4 ^^^ 0x00040000) c4 (d4 ^^^ 0x34000000) =
    Cryptopals.MD4ModificationCore.majority b4 c4 d4 ^^^
      0x14000000 := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro i hi
  simp only [Cryptopals.MD4ModificationCore.majority,
    BitVec.getLsbD_or, BitVec.getLsbD_and, BitVec.getLsbD_xor]
  interval_cases i <;> simp_all
  case «18» =>
    cases h : d4.getLsbD 18 <;> simp_all

/-- The state at the round boundary contains a4,b4,c4,d4, including
    the exact XOR changes proved for all sixteen first-round outputs. -/
theorem full_path_second_round_entry_differences (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 16
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 16
    right[0] = left[0] ^^^ 0x02400000 ∧
    right[1] = left[1] ^^^ 0x00040000 ∧
    right[2] = left[2] ∧
    right[3] = left[3] ^^^ 0x34000000 := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ :=
    Cryptopals.MD4WangSixteenthDifference55.full_path_sixteenth_state_differences
      block path
  refine ⟨?_, ?_, ?_, ?_⟩
  · rw [trace_step_zero, trace_step_zero]
    exact h3
  · simpa only [step_word_eq_trace_at
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 15 (by decide),
      step_word_eq_trace_at block 15 (by decide)] using
      Cryptopals.MD4WangSixteenthDifference55.full_path_sixteenth_output_toggle
        block path
  · rw [trace_step_two, trace_step_two]
    exact h1
  · rw [trace_step_three, trace_step_three]
    exact h2

private theorem entry_words (block : WordBlock) :
    (traceAt block 16)[1] = Cryptopals.MD4Path55.stepWord block 15 ∧
    (traceAt block 16)[2] = Cryptopals.MD4Path55.stepWord block 14 ∧
    (traceAt block 16)[3] = Cryptopals.MD4Path55.stepWord block 13 := by
  refine ⟨(step_word_eq_trace_at block 15 (by decide)).symm, ?_, ?_⟩
  · rw [trace_step_two block 15]
    exact (step_word_eq_trace_at block 14 (by decide)).symm
  · rw [trace_step_three block 15, trace_step_two block 14]
    exact (step_word_eq_trace_at block 13 (by decide)).symm

private theorem entry_guard (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true)
    (condition : Cryptopals.MD4Path55.BitCondition)
    (member : condition ∈ Cryptopals.MD4Path55.firstConditions5) :
    Cryptopals.MD4Path55.holds block condition = true :=
  (List.all_eq_true.mp path) condition
    (by simp [Cryptopals.MD4Path55.allConditions, member])

theorem full_path_a5_majority_toggle (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 16
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 16
    Cryptopals.MD4ModificationCore.majority right[1] right[2] right[3] =
      Cryptopals.MD4ModificationCore.majority left[1] left[2] left[3] ^^^
        0x14000000 := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ :=
    full_path_second_round_entry_differences block path
  rw [h1, h2, h3]
  obtain ⟨b4, c4, d4⟩ := entry_words block
  rw [b4, c4, d4]
  apply majority_a5_effect
  · have selected := entry_guard block path ⟨14, 18, true, 13, 18⟩
      (by simp [Cryptopals.MD4Path55.firstConditions5])
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := entry_guard block path ⟨15, 26, false, 49, 0⟩
      (by simp [Cryptopals.MD4Path55.firstConditions5])
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := entry_guard block path ⟨14, 26, true, 49, 0⟩
      (by simp [Cryptopals.MD4Path55.firstConditions5])
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := entry_guard block path ⟨13, 26, false, 49, 0⟩
      (by simp [Cryptopals.MD4Path55.firstConditions5])
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := entry_guard block path ⟨15, 28, false, 49, 0⟩
      (by simp [Cryptopals.MD4Path55.firstConditions5])
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := entry_guard block path ⟨14, 28, true, 49, 0⟩
      (by simp [Cryptopals.MD4Path55.firstConditions5])
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := entry_guard block path ⟨13, 28, false, 49, 0⟩
      (by simp [Cryptopals.MD4Path55.firstConditions5])
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := entry_guard block path ⟨15, 29, true, 49, 0⟩
      (by simp [Cryptopals.MD4Path55.firstConditions5])
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := entry_guard block path ⟨14, 29, true, 49, 0⟩
      (by simp [Cryptopals.MD4Path55.firstConditions5])
    simpa [Cryptopals.MD4Path55.holds] using selected

theorem two_set_bits_xor_eq_sub (word : Word)
    (h26 : word.getLsbD 26 = true)
    (h28 : word.getLsbD 28 = true) :
    word ^^^ 0x14000000 = word - 0x14000000 := by
  let reduced := word ^^^ 0x14000000
  have clear26 : reduced.getLsbD 26 = false := by
    simp [reduced, h26]
  have add26 : reduced + 0x04000000 = reduced ^^^ 0x04000000 := by
    simpa only [show (BitVec.twoPow 32 26 : Word) = 0x04000000 by decide] using
      Cryptopals.MD4WangSeventhDifference55.add_onehot_eq_xor_of_clear
        reduced 26 clear26
  have clear28 : (reduced + 0x04000000).getLsbD 28 = false := by
    rw [add26]
    simp [reduced, h28]
  have add28 : (reduced + 0x04000000) + 0x10000000 =
      (reduced + 0x04000000) ^^^ 0x10000000 := by
    simpa only [show (BitVec.twoPow 32 28 : Word) = 0x10000000 by decide] using
      Cryptopals.MD4WangSeventhDifference55.add_onehot_eq_xor_of_clear
        (reduced + 0x04000000) 28 clear28
  have sum : reduced + 0x14000000 = word := by
    calc
      reduced + 0x14000000 =
          (reduced + 0x04000000) + 0x10000000 := by ring
      _ = (reduced ^^^ 0x04000000) ^^^ 0x10000000 := by
        rw [add28, add26]
      _ = word := by
        dsimp [reduced]
        rw [BitVec.xor_assoc]
        have mask : (0x04000000 : Word) ^^^ 0x10000000 =
            0x14000000 := by decide
        change word ^^^ (0x14000000 : Word) ^^^
          ((0x04000000 : Word) ^^^ 0x10000000) = word
        rw [mask, BitVec.xor_assoc, BitVec.xor_self, BitVec.xor_zero]
  calc
    word ^^^ 0x14000000 = reduced := rfl
    _ = reduced + 0x14000000 - 0x14000000 := by ring
    _ = word - 0x14000000 := by rw [sum]

theorem full_path_a5_majority_bits_set (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let state := traceAt block 16
    (Cryptopals.MD4ModificationCore.majority
      state[1] state[2] state[3]).getLsbD 26 = true ∧
    (Cryptopals.MD4ModificationCore.majority
      state[1] state[2] state[3]).getLsbD 28 = true := by
  dsimp only
  obtain ⟨b4, c4, d4⟩ := entry_words block
  rw [b4, c4, d4]
  have b26 := entry_guard block path ⟨15, 26, false, 49, 0⟩
    (by simp [Cryptopals.MD4Path55.firstConditions5])
  have d26 := entry_guard block path ⟨13, 26, false, 49, 0⟩
    (by simp [Cryptopals.MD4Path55.firstConditions5])
  have b28 := entry_guard block path ⟨15, 28, false, 49, 0⟩
    (by simp [Cryptopals.MD4Path55.firstConditions5])
  have d28 := entry_guard block path ⟨13, 28, false, 49, 0⟩
    (by simp [Cryptopals.MD4Path55.firstConditions5])
  simp [Cryptopals.MD4Path55.holds] at b26 d26 b28 d28
  simp [Cryptopals.MD4ModificationCore.majority,
    b26, d26, b28, d28]

theorem full_path_a5_majority_signed_difference (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 16
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 16
    Cryptopals.MD4ModificationCore.majority right[1] right[2] right[3] =
      Cryptopals.MD4ModificationCore.majority left[1] left[2] left[3] -
        0x14000000 := by
  dsimp only
  rw [full_path_a5_majority_toggle block path]
  obtain ⟨h26, h28⟩ := full_path_a5_majority_bits_set block path
  exact two_set_bits_xor_eq_sub _ h26 h28

private theorem a5_state_zero_word (block : WordBlock) :
    (traceAt block 16)[0] = Cryptopals.MD4Path55.stepWord block 12 := by
  rw [trace_step_zero block 15, trace_step_three block 14,
    trace_step_two block 13]
  exact (step_word_eq_trace_at block 12 (by decide)).symm

theorem full_path_a5_first_word_signed_difference (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (traceAt (Cryptopals.MD4WordEncoding55.differentialBlock block) 16)[0] =
      (traceAt block 16)[0] + 0x02400000 := by
  rw [a5_state_zero_word, a5_state_zero_word block]
  have prior :=
    Cryptopals.MD4WangThirteenthDifference55.full_path_thirteenth_positive_difference
      block path
  calc
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 12 =
      Cryptopals.MD4Path55.stepWord block 12 +
        0x00400000 + 0x02000000 := prior
    _ = Cryptopals.MD4Path55.stepWord block 12 + 0x02400000 := by ring

private def a5StepInput (block : WordBlock) : Word :=
  let state := traceAt block 16
  state[0] + Cryptopals.MD4ModificationCore.majority
    state[1] state[2] state[3] + block[0] + 0x5a827999

theorem full_path_a5_input_difference (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    a5StepInput (Cryptopals.MD4WordEncoding55.differentialBlock block) =
      a5StepInput block + 0xee400000 := by
  have first := full_path_a5_first_word_signed_difference block path
  have majority := full_path_a5_majority_signed_difference block path
  dsimp only at majority
  simp only [a5StepInput]
  rw [first, majority]
  have word0 := Cryptopals.MD4DifferentialSuffix55.wang_unchanged_word
    block 0 (by decide) (by decide) (by decide) (by decide)
  rw [word0]
  rw [show (0xee400000 : Word) = 0x02400000 - 0x14000000 by decide]
  ring

theorem rotate_three_toNat (word : Word) :
    (word.rotateLeft 3).toNat =
      (word.toNat % 536870912) * 8 + word.toNat / 536870912 := by
  have top_lt : word.toNat / 536870912 < 8 := by
    have bound := word.isLt
    omega
  rw [BitVec.toNat_rotateLeft]
  change (word.toNat <<< 3) % 4294967296 |||
      word.toNat >>> 29 = _
  rw [Nat.shiftLeft_eq, Nat.shiftRight_eq_div_pow]
  norm_num1
  rw [show 4294967296 = 536870912 * 8 by decide,
    Nat.mul_mod_mul_right]
  change word.toNat / 536870912 < 2 ^ 3 at top_lt
  simpa only [Nat.shiftLeft_eq] using
    (Nat.shiftLeft_add_eq_or_of_lt top_lt (word.toNat % 536870912)).symm

private theorem rotate_three_signed_a5 (word : Word)
    (bit25 : word.getLsbD 25 = true)
    (bit28 : word.getLsbD 28 = true) :
    (word + 0xee400000).rotateLeft 3 =
      word.rotateLeft 3 + 0x72000000 := by
  have low_bound : 301989888 ≤ word.toNat % 536870912 := by
    have at25 := bit25
    have at28 := bit28
    change Nat.testBit word.toNat 25 = true at at25
    change Nat.testBit word.toNat 28 = true at at28
    simp only [Nat.testBit_eq_decide_div_mod_eq, decide_eq_true_eq] at at25 at28
    norm_num at at25 at28
    omega
  have xbound := word.isLt
  have yvalue : (word + 0xee400000).toNat =
      word.toNat - 297795584 := by
    rw [BitVec.toNat_add]
    norm_num
    omega
  have high_same : (word + 0xee400000).toNat / 536870912 =
      word.toNat / 536870912 := by
    rw [yvalue]
    omega
  have low_value : (word + 0xee400000).toNat % 536870912 =
      word.toNat % 536870912 - 297795584 := by
    rw [yvalue]
    omega
  apply BitVec.eq_of_toNat_eq
  rw [rotate_three_toNat (word + 0xee400000), low_value, high_same,
    BitVec.toNat_add, rotate_three_toNat word]
  norm_num
  omega

theorem a5_step_word_is_rotated_input (block : WordBlock) :
    Cryptopals.MD4Path55.stepWord block 16 =
      (a5StepInput block).rotateLeft 3 := by
  rw [step_word_eq_trace_at block 16 (by decide), trace_at_succ]
  simp only [show 16 / 16 = 1 by decide,
    show 16 % 16 = 0 by decide]
  rw [Cryptopals.MD4ModificationCore.second_round_step_output]
  simp only [Cryptopals.MD4ModificationCore.forwardSecond,
    Cryptopals.MD4ModificationCore.forwardWord,
    Cryptopals.MD4ModificationCore.inputWord,
    show Cryptopals.MD4.wordIndex 1 0 = 0 by decide,
    show Cryptopals.MD4.shift 1 0 = 3 by decide]
  rw [List.getD_eq_getElem block.toList 0 (by simp),
    Vector.getElem_toList]
  rfl

theorem full_path_a5_input_high_bits_set (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (a5StepInput block).getLsbD 25 = true ∧
    (a5StepInput block).getLsbD 28 = true := by
  have h28 := (List.all_eq_true.mp path)
    (⟨16, 28, false, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.laterConditions0])
  have h31 := (List.all_eq_true.mp path)
    (⟨16, 31, false, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.laterConditions0])
  simp only [Cryptopals.MD4Path55.holds] at h28 h31
  rw [a5_step_word_is_rotated_input,
    BitVec.getLsbD_rotateLeft] at h28 h31
  simpa using And.intro h28 h31

/-- The first second-round output: the full implemented path
    fixes the high carry across rotation 3, yielding signed +0x72000000. -/
theorem full_path_seventeenth_positive_difference (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 16 =
      Cryptopals.MD4Path55.stepWord block 16 + 0x72000000 := by
  obtain ⟨h25, h28⟩ := full_path_a5_input_high_bits_set block path
  rw [a5_step_word_is_rotated_input,
    a5_step_word_is_rotated_input block,
    full_path_a5_input_difference block path]
  exact rotate_three_signed_a5 _ h25 h28

end Cryptopals.MD4WangSeventeenthDifference55
