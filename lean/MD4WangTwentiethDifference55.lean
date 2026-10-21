import MD4WangNineteenthDifference55
import Mathlib.Tactic.IntervalCases
import Mathlib.Tactic.Ring

set_option autoImplicit false

namespace Cryptopals.MD4WangTwentiethDifference55

open Cryptopals.MD4TailTrace55

abbrev Word := BitVec 32
abbrev WordBlock := Cryptopals.MD4WordEncoding55.WordBlock

/-- The two unchanged majority inputs agree at every changed `a5` bit. -/
theorem majority_b5_shielded (c5 d5 a5 : Word)
    (same25 : c5.getLsbD 25 = d5.getLsbD 25)
    (same26 : c5.getLsbD 26 = d5.getLsbD 26)
    (same28 : c5.getLsbD 28 = d5.getLsbD 28)
    (same31 : c5.getLsbD 31 = d5.getLsbD 31) :
    Cryptopals.MD4ModificationCore.majority
      c5 d5 (a5 ^^^ 0x96000000) =
    Cryptopals.MD4ModificationCore.majority c5 d5 a5 := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro i hi
  simp only [Cryptopals.MD4ModificationCore.majority,
    BitVec.getLsbD_or, BitVec.getLsbD_and, BitVec.getLsbD_xor]
  interval_cases i <;> simp_all
  case «25» => cases h : c5.getLsbD 25 <;> simp_all
  case «26» => cases h : c5.getLsbD 26 <;> simp_all
  case «28» => cases h : c5.getLsbD 28 <;> simp_all
  case «31» => cases h : c5.getLsbD 31 <;> simp_all

theorem full_path_twentieth_state_differences (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 19
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 19
    right[0] = left[0] ^^^ 0x00040000 ∧
    right[1] = left[1] ∧
    right[2] = left[2] ∧
    right[3] = left[3] ^^^ 0x96000000 := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ :=
    Cryptopals.MD4WangNineteenthDifference55.full_path_nineteenth_state_differences
      block path
  refine ⟨?_, ?_, ?_, ?_⟩
  · rw [trace_step_zero, trace_step_zero]
    exact h3
  · simpa only [step_word_eq_trace_at
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 18 (by decide),
      step_word_eq_trace_at block 18 (by decide)] using
      Cryptopals.MD4WangNineteenthDifference55.full_path_nineteenth_output_equal
        block path
  · rw [trace_step_two, trace_step_two]
    exact h1
  · rw [trace_step_three, trace_step_three]
    exact h2

private theorem twentieth_state_words (block : WordBlock) :
    (traceAt block 19)[1] = Cryptopals.MD4Path55.stepWord block 18 ∧
    (traceAt block 19)[2] = Cryptopals.MD4Path55.stepWord block 17 ∧
    (traceAt block 19)[3] = Cryptopals.MD4Path55.stepWord block 16 := by
  refine ⟨(step_word_eq_trace_at block 18 (by decide)).symm, ?_, ?_⟩
  · rw [trace_step_two block 18]
    exact (step_word_eq_trace_at block 17 (by decide)).symm
  · rw [trace_step_three block 18, trace_step_two block 17]
    exact (step_word_eq_trace_at block 16 (by decide)).symm

private theorem later_guard (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true)
    (condition : Cryptopals.MD4Path55.BitCondition)
    (member : condition ∈ Cryptopals.MD4Path55.laterConditions0) :
    Cryptopals.MD4Path55.holds block condition = true :=
  (List.all_eq_true.mp path) condition
    (by simp [Cryptopals.MD4Path55.allConditions, member])

theorem full_path_b5_majority_unchanged (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 19
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 19
    Cryptopals.MD4ModificationCore.majority right[1] right[2] right[3] =
      Cryptopals.MD4ModificationCore.majority left[1] left[2] left[3] := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ :=
    full_path_twentieth_state_differences block path
  rw [h1, h2, h3]
  obtain ⟨c5, d5, a5⟩ := twentieth_state_words block
  rw [c5, d5, a5]
  apply majority_b5_shielded
  · have h := later_guard block path ⟨18, 25, true, 17, 25⟩
      (by simp [Cryptopals.MD4Path55.laterConditions0])
    simpa [Cryptopals.MD4Path55.holds] using h
  · have h := later_guard block path ⟨18, 26, true, 17, 26⟩
      (by simp [Cryptopals.MD4Path55.laterConditions0])
    simpa [Cryptopals.MD4Path55.holds] using h
  · have h := later_guard block path ⟨18, 28, true, 17, 28⟩
      (by simp [Cryptopals.MD4Path55.laterConditions0])
    simpa [Cryptopals.MD4Path55.holds] using h
  · have h := (List.all_eq_true.mp path)
      (⟨18, 31, true, 17, 31⟩ : Cryptopals.MD4Path55.BitCondition)
      (by simp [Cryptopals.MD4Path55.allConditions,
        Cryptopals.MD4Path55.laterConditions1])
    simpa [Cryptopals.MD4Path55.holds] using h

private theorem b5_state_zero_word (block : WordBlock) :
    (traceAt block 19)[0] = Cryptopals.MD4Path55.stepWord block 15 := by
  rw [trace_step_zero block 18, trace_step_three block 17,
    trace_step_two block 16]
  exact (step_word_eq_trace_at block 15 (by decide)).symm

theorem full_path_b5_first_word_difference (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (traceAt (Cryptopals.MD4WordEncoding55.differentialBlock block) 19)[0] =
      (traceAt block 19)[0] + 0x00040000 := by
  rw [b5_state_zero_word, b5_state_zero_word block]
  exact Cryptopals.MD4WangSixteenthDifference55.full_path_sixteenth_positive_difference
    block path

private def b5StepInput (block : WordBlock) : Word :=
  let state := traceAt block 19
  state[0] + Cryptopals.MD4ModificationCore.majority
    state[1] state[2] state[3] + block[12] + 0x5a827999

theorem full_path_b5_input_difference (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    b5StepInput (Cryptopals.MD4WordEncoding55.differentialBlock block) =
      b5StepInput block + 0x00030000 := by
  have first := full_path_b5_first_word_difference block path
  have majority := full_path_b5_majority_unchanged block path
  dsimp only at majority
  simp only [b5StepInput]
  rw [first, majority,
    Cryptopals.MD4WangThirteenthDifference55.wang_word_twelve_difference]
  rw [show (0x00030000 : Word) = 0x00040000 - 0x00010000 by decide]
  ring

private theorem rotate_thirteen_toNat (word : Word) :
    (word.rotateLeft 13).toNat =
      (word.toNat % 524288) * 8192 + word.toNat / 524288 := by
  have top_lt : word.toNat / 524288 < 8192 := by
    have bound := word.isLt
    omega
  rw [BitVec.toNat_rotateLeft]
  change (word.toNat <<< 13) % 4294967296 |||
      word.toNat >>> 19 = _
  rw [Nat.shiftLeft_eq, Nat.shiftRight_eq_div_pow]
  norm_num1
  rw [show 4294967296 = 524288 * 8192 by decide,
    Nat.mul_mod_mul_right]
  change word.toNat / 524288 < 2 ^ 13 at top_lt
  simpa only [Nat.shiftLeft_eq] using
    (Nat.shiftLeft_add_eq_or_of_lt top_lt (word.toNat % 524288)).symm

private theorem rotate_thirteen_signed_b5 (word : Word)
    (bit18 : word.getLsbD 18 = false) :
    (word + 0x00030000).rotateLeft 13 =
      word.rotateLeft 13 + 0x60000000 := by
  have low_bound : word.toNat % 524288 < 262144 := by
    have at18 := bit18
    change Nat.testBit word.toNat 18 = false at at18
    simp only [Nat.testBit_eq_decide_div_mod_eq,
      decide_eq_false_iff_not] at at18
    norm_num at at18
    omega
  have xbound := word.isLt
  have yvalue : (word + 0x00030000).toNat =
      word.toNat + 196608 := by
    rw [BitVec.toNat_add]
    norm_num
    omega
  have high_same : (word + 0x00030000).toNat / 524288 =
      word.toNat / 524288 := by
    rw [yvalue]
    omega
  have low_value : (word + 0x00030000).toNat % 524288 =
      word.toNat % 524288 + 196608 := by
    rw [yvalue]
    omega
  apply BitVec.eq_of_toNat_eq
  rw [rotate_thirteen_toNat (word + 0x00030000), low_value, high_same,
    BitVec.toNat_add, rotate_thirteen_toNat word]
  norm_num
  omega

theorem b5_step_word_is_rotated_input (block : WordBlock) :
    Cryptopals.MD4Path55.stepWord block 19 =
      (b5StepInput block).rotateLeft 13 := by
  rw [step_word_eq_trace_at block 19 (by decide), trace_at_succ]
  simp only [show 19 / 16 = 1 by decide,
    show 19 % 16 = 3 by decide]
  rw [Cryptopals.MD4ModificationCore.second_round_step_output]
  simp only [Cryptopals.MD4ModificationCore.forwardSecond,
    Cryptopals.MD4ModificationCore.forwardWord,
    Cryptopals.MD4ModificationCore.inputWord,
    show Cryptopals.MD4.wordIndex 1 3 = 12 by decide,
    show Cryptopals.MD4.shift 1 3 = 13 by decide]
  rw [List.getD_eq_getElem block.toList 0 (by simp),
    Vector.getElem_toList]
  rfl

theorem full_path_b5_input_bit_18_clear (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (b5StepInput block).getLsbD 18 = false := by
  have h31 := (List.all_eq_true.mp path)
    (⟨19, 31, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.laterConditions1])
  simp only [Cryptopals.MD4Path55.holds] at h31
  rw [b5_step_word_is_rotated_input,
    BitVec.getLsbD_rotateLeft] at h31
  simpa using h31

/-- The `b5` input gains 3·2^16; rotation 13 maps that to +3·2^29
    because the path clears the high input bit at the wrap boundary. -/
theorem full_path_twentieth_positive_difference (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 19 =
      Cryptopals.MD4Path55.stepWord block 19 + 0x60000000 := by
  have clear := full_path_b5_input_bit_18_clear block path
  rw [b5_step_word_is_rotated_input,
    b5_step_word_is_rotated_input block,
    full_path_b5_input_difference block path]
  exact rotate_thirteen_signed_b5 _ clear

end Cryptopals.MD4WangTwentiethDifference55
