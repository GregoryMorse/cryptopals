import MD4WangTwentyThirdDifference55
import Mathlib.Tactic.IntervalCases
import Mathlib.Tactic.Ring

set_option autoImplicit false

namespace Cryptopals.MD4WangTwentyFourthDifference55

open Cryptopals.MD4TailTrace55

abbrev Word := BitVec 32
abbrev WordBlock := Cryptopals.MD4WordEncoding55.WordBlock

/-- With c6=d6 at bit 28, the changed a6 bit is shielded. Where
    c6 and d6 differ at bits 29 and 31, majority follows a6 and
    therefore toggles at exactly those two bits. -/
theorem majority_b6_effect (c6 d6 a6 : Word)
    (same28 : c6.getLsbD 28 = d6.getLsbD 28)
    (different29 : c6.getLsbD 29 ≠ d6.getLsbD 29)
    (different31 : c6.getLsbD 31 ≠ d6.getLsbD 31) :
    Cryptopals.MD4ModificationCore.majority
      c6 d6 (a6 ^^^ 0xb0000000) =
    Cryptopals.MD4ModificationCore.majority c6 d6 a6 ^^^
      0xa0000000 := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro i hi
  simp only [Cryptopals.MD4ModificationCore.majority,
    BitVec.getLsbD_or, BitVec.getLsbD_and, BitVec.getLsbD_xor]
  interval_cases i <;> simp_all
  case «28» => cases h : c6.getLsbD 28 <;> simp_all
  case «29» =>
    cases h : c6.getLsbD 29 <;>
      cases h' : d6.getLsbD 29 <;> simp_all
  case «31» =>
    cases h : c6.getLsbD 31 <;>
      cases h' : d6.getLsbD 31 <;> simp_all

theorem full_path_twenty_fourth_state_differences (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 23
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 23
    right[0] = left[0] ^^^ 0xa0000000 ∧
    right[1] = left[1] ∧
    right[2] = left[2] ∧
    right[3] = left[3] ^^^ 0xb0000000 := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ :=
    Cryptopals.MD4WangTwentyThirdDifference55.full_path_twenty_third_state_differences
      block path
  refine ⟨?_, ?_, ?_, ?_⟩
  · rw [trace_step_zero, trace_step_zero]
    exact h3
  · simpa only [step_word_eq_trace_at
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 22 (by decide),
      step_word_eq_trace_at block 22 (by decide)] using
      Cryptopals.MD4WangTwentyThirdDifference55.full_path_twenty_third_output_equal
        block path
  · rw [trace_step_two, trace_step_two]
    exact h1
  · rw [trace_step_three, trace_step_three]
    exact h2

private theorem twenty_fourth_state_words (block : WordBlock) :
    (traceAt block 23)[1] = Cryptopals.MD4Path55.stepWord block 22 ∧
    (traceAt block 23)[2] = Cryptopals.MD4Path55.stepWord block 21 ∧
    (traceAt block 23)[3] = Cryptopals.MD4Path55.stepWord block 20 := by
  refine ⟨(step_word_eq_trace_at block 22 (by decide)).symm, ?_, ?_⟩
  · rw [trace_step_two block 22]
    exact (step_word_eq_trace_at block 21 (by decide)).symm
  · rw [trace_step_three block 22, trace_step_two block 21]
    exact (step_word_eq_trace_at block 20 (by decide)).symm

private theorem later_guard (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true)
    (condition : Cryptopals.MD4Path55.BitCondition)
    (member : condition ∈ Cryptopals.MD4Path55.laterConditions1) :
    Cryptopals.MD4Path55.holds block condition = true :=
  (List.all_eq_true.mp path) condition
    (by simp [Cryptopals.MD4Path55.allConditions, member])

theorem full_path_b6_majority_toggle (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 23
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 23
    Cryptopals.MD4ModificationCore.majority right[1] right[2] right[3] =
      Cryptopals.MD4ModificationCore.majority left[1] left[2] left[3] ^^^
        0xa0000000 := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ :=
    full_path_twenty_fourth_state_differences block path
  rw [h1, h2, h3]
  obtain ⟨c6, d6, a6⟩ := twenty_fourth_state_words block
  rw [c6, d6, a6]
  apply majority_b6_effect
  · have h := later_guard block path ⟨22, 28, true, 21, 28⟩
      (by simp [Cryptopals.MD4Path55.laterConditions1])
    simpa [Cryptopals.MD4Path55.holds] using h
  · have h := later_guard block path ⟨22, 29, false, 21, 29⟩
      (by simp [Cryptopals.MD4Path55.laterConditions1])
    simpa [Cryptopals.MD4Path55.holds] using h
  · have h := later_guard block path ⟨22, 31, false, 21, 31⟩
      (by simp [Cryptopals.MD4Path55.laterConditions1])
    simpa [Cryptopals.MD4Path55.holds] using h

theorem majority_selects_third_of_different
    (x y z : Word) (bit : Nat)
    (different : x.getLsbD bit ≠ y.getLsbD bit) :
    (Cryptopals.MD4ModificationCore.majority x y z).getLsbD bit =
      z.getLsbD bit := by
  simp only [Cryptopals.MD4ModificationCore.majority,
    BitVec.getLsbD_or, BitVec.getLsbD_and]
  cases hx : x.getLsbD bit <;>
    cases hy : y.getLsbD bit <;> simp_all

theorem full_path_b6_majority_bits (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let state := traceAt block 23
    (Cryptopals.MD4ModificationCore.majority
      state[1] state[2] state[3]).getLsbD 29 = false ∧
    (Cryptopals.MD4ModificationCore.majority
      state[1] state[2] state[3]).getLsbD 31 = true := by
  dsimp only
  obtain ⟨c6, d6, a6⟩ := twenty_fourth_state_words block
  rw [c6, d6, a6]
  have different29 := later_guard block path ⟨22, 29, false, 21, 29⟩
    (by simp [Cryptopals.MD4Path55.laterConditions1])
  have different31 := later_guard block path ⟨22, 31, false, 21, 31⟩
    (by simp [Cryptopals.MD4Path55.laterConditions1])
  have a29 := later_guard block path ⟨20, 29, true, 49, 0⟩
    (by simp [Cryptopals.MD4Path55.laterConditions1])
  have a31 := later_guard block path ⟨20, 31, false, 49, 0⟩
    (by simp [Cryptopals.MD4Path55.laterConditions1])
  have distinct29 :
      (Cryptopals.MD4Path55.stepWord block 22).getLsbD 29 ≠
        (Cryptopals.MD4Path55.stepWord block 21).getLsbD 29 := by
    simpa [Cryptopals.MD4Path55.holds] using different29
  have distinct31 :
      (Cryptopals.MD4Path55.stepWord block 22).getLsbD 31 ≠
        (Cryptopals.MD4Path55.stepWord block 21).getLsbD 31 := by
    simpa [Cryptopals.MD4Path55.holds] using different31
  constructor
  · rw [majority_selects_third_of_different _ _ _ 29 distinct29]
    simpa [Cryptopals.MD4Path55.holds] using a29
  · rw [majority_selects_third_of_different _ _ _ 31 distinct31]
    simpa [Cryptopals.MD4Path55.holds] using a31

theorem clear29_set31_xor_signed (word : Word)
    (h29 : word.getLsbD 29 = false)
    (h31 : word.getLsbD 31 = true) :
    word ^^^ 0xa0000000 = word - 0x60000000 := by
  have add29 : word ^^^ 0x20000000 = word + 0x20000000 := by
    change word ^^^ BitVec.twoPow 32 29 =
      word + BitVec.twoPow 32 29
    exact (Cryptopals.MD4WangSeventhDifference55.add_onehot_eq_xor_of_clear
      word 29 h29).symm
  have set31 : (word ^^^ 0x20000000).getLsbD 31 = true := by
    simpa using h31
  have sub31 : (word ^^^ 0x20000000) ^^^ 0x80000000 =
      (word ^^^ 0x20000000) - 0x80000000 := by
    change (word ^^^ 0x20000000) ^^^
        ((1 : Word) <<< (31 : BitVec 5).toNat) =
      (word ^^^ 0x20000000) -
        ((1 : Word) <<< (31 : BitVec 5).toNat)
    exact (Cryptopals.MD4WangSeventhDifference55.subtract_onehot_eq_xor_of_set
      _ 31 set31).symm
  calc
    word ^^^ 0xa0000000 =
        (word ^^^ 0x20000000) ^^^ 0x80000000 := by
          rw [BitVec.xor_assoc]
          congr 1
    _ = word + 0x20000000 - 0x80000000 := by
      rw [sub31, add29]
    _ = word - 0x60000000 := by
      rw [show (0x60000000 : Word) = 0x80000000 - 0x20000000 by decide]
      ring

theorem full_path_b6_majority_signed_difference (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 23
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 23
    Cryptopals.MD4ModificationCore.majority right[1] right[2] right[3] =
      Cryptopals.MD4ModificationCore.majority left[1] left[2] left[3] -
        0x60000000 := by
  dsimp only
  rw [full_path_b6_majority_toggle block path]
  obtain ⟨h29, h31⟩ := full_path_b6_majority_bits block path
  exact clear29_set31_xor_signed _ h29 h31

private theorem b6_state_zero_word (block : WordBlock) :
    (traceAt block 23)[0] = Cryptopals.MD4Path55.stepWord block 19 := by
  rw [trace_step_zero block 22, trace_step_three block 21,
    trace_step_two block 20]
  exact (step_word_eq_trace_at block 19 (by decide)).symm

theorem full_path_b6_first_word_difference (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (traceAt (Cryptopals.MD4WordEncoding55.differentialBlock block) 23)[0] =
      (traceAt block 23)[0] + 0x60000000 := by
  rw [b6_state_zero_word, b6_state_zero_word block]
  exact Cryptopals.MD4WangTwentiethDifference55.full_path_twentieth_positive_difference
    block path

private def b6StepInput (block : WordBlock) : Word :=
  let state := traceAt block 23
  state[0] + Cryptopals.MD4ModificationCore.majority
    state[1] state[2] state[3] + block[13] + 0x5a827999

theorem full_path_b6_input_equal (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    b6StepInput (Cryptopals.MD4WordEncoding55.differentialBlock block) =
      b6StepInput block := by
  have first := full_path_b6_first_word_difference block path
  have majority := full_path_b6_majority_signed_difference block path
  dsimp only at majority
  simp only [b6StepInput]
  rw [first, majority]
  have word13 := Cryptopals.MD4DifferentialSuffix55.wang_unchanged_word
    block 13 (by decide) (by decide) (by decide) (by decide)
  rw [word13]
  ring

theorem b6_step_word_is_rotated_input (block : WordBlock) :
    Cryptopals.MD4Path55.stepWord block 23 =
      (b6StepInput block).rotateLeft 13 := by
  rw [step_word_eq_trace_at block 23 (by decide), trace_at_succ]
  simp only [show 23 / 16 = 1 by decide,
    show 23 % 16 = 7 by decide]
  rw [Cryptopals.MD4ModificationCore.second_round_step_output]
  simp only [Cryptopals.MD4ModificationCore.forwardSecond,
    Cryptopals.MD4ModificationCore.forwardWord,
    Cryptopals.MD4ModificationCore.inputWord,
    show Cryptopals.MD4.wordIndex 1 7 = 13 by decide,
    show Cryptopals.MD4.shift 1 7 = 13 by decide]
  rw [List.getD_eq_getElem block.toList 0 (by simp),
    Vector.getElem_toList]
  rfl

/-- The signed `b5` and majority changes cancel before rotation 13. -/
theorem full_path_twenty_fourth_output_equal (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 23 =
      Cryptopals.MD4Path55.stepWord block 23 := by
  rw [b6_step_word_is_rotated_input,
    b6_step_word_is_rotated_input block,
    full_path_b6_input_equal block path]

end Cryptopals.MD4WangTwentyFourthDifference55
