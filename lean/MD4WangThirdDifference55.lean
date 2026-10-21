import MD4WangFirstDifference55

set_option autoImplicit false

namespace Cryptopals.MD4WangThirdDifference55

open Cryptopals.MD4TailTrace55
open Cryptopals.MD4WangFirstDifference55

abbrev WordBlock := Cryptopals.MD4WordEncoding55.WordBlock

theorem wang_word_two_difference (block : WordBlock) :
    (Cryptopals.MD4WordEncoding55.differentialBlock block)[2] =
      block[2] + 0x70000000 := by
  simp [Cryptopals.MD4WordEncoding55.differentialBlock,
    Cryptopals.MD4Collision.applyWangDifferential]

theorem word_two_addition_toggles_bits_28_and_31 (word : BitVec 32)
    (bit28 : word.getLsbD 28 = true) :
    word + 0x70000000 = word ^^^ 0x90000000 := by
  have toggle := Cryptopals.MD4NaitoThird55.incremental_toggle_bit
    word (28 : BitVec 5)
  dsimp only at toggle
  have mask : ((1 : BitVec 32) <<< (28 : BitVec 5).toNat) = 0x10000000 := by
    decide
  rw [mask] at toggle
  change (if word.getLsbD 28 then word - 0x10000000
    else word + 0x10000000) = word ^^^ 0x10000000 at toggle
  rw [bit28] at toggle
  simp only [ite_true] at toggle
  calc
    word + 0x70000000 = (word - 0x10000000) + 0x80000000 := by
      rw [BitVec.sub_eq_add_neg, BitVec.add_assoc]
      congr 1
    _ = (word ^^^ 0x10000000) ^^^ 0x80000000 := by
      rw [toggle, Cryptopals.MD4WangFirstDifference55.high_bit_add_eq_xor]
    _ = word ^^^ 0x90000000 := by
      rw [BitVec.xor_assoc]
      congr 1

theorem rotated_word_two_difference (word : BitVec 32)
    (bit28 : word.getLsbD 28 = true) :
    (word + 0x70000000).rotateLeft 11 =
      word.rotateLeft 11 ^^^ 0x00000480 := by
  rw [word_two_addition_toggles_bits_28_and_31 word bit28,
    Cryptopals.MD4C6Bit32Correction55.rotateLeft_xor_11]
  congr 1

theorem path_matches_third_step_selector_bits (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (traceAt block 2)[2].getLsbD 6 =
      (traceAt block 2)[3].getLsbD 6 := by
  have selected := (List.all_eq_true.mp path)
    (⟨0, 6, true, 48, 6⟩ : Cryptopals.MD4Path55.BitCondition)
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.firstConditions0])
  have bits : (Cryptopals.MD4Path55.stepWord block 0).getLsbD 6 =
      Cryptopals.MD4.initial[1].getLsbD 6 := by
    change ((Cryptopals.MD4Path55.stepWord block 0).getLsbD 6 ==
      Cryptopals.MD4.initial[1].getLsbD 6) = true at selected
    simpa using selected
  rw [trace_step_two block 1, trace_step_three block 1,
    trace_step_two block 0]
  change (traceAt block 1)[1].getLsbD 6 =
    Cryptopals.MD4.initial[1].getLsbD 6
  simpa only [step_word_eq_trace_at block 0 (by decide)] using bits

theorem path_matches_third_step_selector_mask (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (traceAt block 2)[2] &&& (0x00000040 : BitVec 32) =
      (traceAt block 2)[3] &&& (0x00000040 : BitVec 32) := by
  change (traceAt block 2)[2] &&& BitVec.twoPow 32 6 =
    (traceAt block 2)[3] &&& BitVec.twoPow 32 6
  rw [BitVec.and_twoPow, BitVec.and_twoPow,
    path_matches_third_step_selector_bits block path]

theorem third_step_other_inputs_equal (block : WordBlock) :
    let left := traceAt block 2
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 2
    right[0] = left[0] ∧ right[2] = left[2] ∧ right[3] = left[3] := by
  dsimp only
  rw [trace_at_succ block 1,
    trace_at_succ (Cryptopals.MD4WordEncoding55.differentialBlock block) 1,
    ← Cryptopals.MD4WangFirstDifference55.equal_after_first_step block]
  exact ⟨rfl, rfl, rfl⟩

theorem third_step_choice_unchanged (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 2
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 2
    (right[1] &&& right[2]) ||| (~~~right[1] &&& right[3]) =
      (left[1] &&& left[2]) ||| (~~~left[1] &&& left[3]) := by
  dsimp only
  obtain ⟨h0, h2, h3⟩ := third_step_other_inputs_equal block
  have h1 : (traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 2)[1] =
      (traceAt block 2)[1] ^^^ 0x00000040 := by
    simpa only [Cryptopals.MD4TailTrace55.step_word_eq_trace_at
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 1 (by decide),
      Cryptopals.MD4TailTrace55.step_word_eq_trace_at block 1 (by decide)] using
      Cryptopals.MD4WangFirstDifference55.second_step_word_difference block
  rw [h1, h2, h3]
  exact Cryptopals.MD4C6Bit32Correction55.choose_selector_xor_guard
    (traceAt block 2)[1] (traceAt block 2)[2]
    (traceAt block 2)[3] 0x00000040
    (path_matches_third_step_selector_mask block path)

private def thirdStepInput (block : WordBlock) : BitVec 32 :=
  let state := traceAt block 2
  state[0] + ((state[1] &&& state[2]) ||| (~~~state[1] &&& state[3])) +
    block[2]

theorem third_step_word_is_rotated_input (block : WordBlock) :
    Cryptopals.MD4Path55.stepWord block 2 =
      (thirdStepInput block).rotateLeft 11 := by
  rw [step_word_eq_trace_at block 2 (by decide), trace_at_succ]
  simp [thirdStepInput, Cryptopals.MD4.roundStep,
    Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift]

theorem full_path_sets_c1_bit_seven (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 2).getLsbD 7 = true := by
  have selected := (List.all_eq_true.mp path)
    (⟨2, 7, false, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.firstConditions0])
  change ((Cryptopals.MD4Path55.stepWord block 2).getLsbD 7 != false) = true
    at selected
  simpa using selected

theorem full_path_sets_third_input_bit_28 (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (thirdStepInput block).getLsbD 28 = true := by
  have bit7 := full_path_sets_c1_bit_seven block path
  rw [third_step_word_is_rotated_input] at bit7
  rw [BitVec.getLsbD_rotateLeft] at bit7
  simpa using bit7

theorem full_path_third_input_difference (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    thirdStepInput (Cryptopals.MD4WordEncoding55.differentialBlock block) =
      thirdStepInput block + 0x70000000 := by
  obtain ⟨h0, _, _⟩ := third_step_other_inputs_equal block
  have choice := third_step_choice_unchanged block path
  dsimp only at choice
  simp only [thirdStepInput]
  rw [h0, choice, wang_word_two_difference, ← BitVec.add_assoc]

theorem full_path_third_output_toggle (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 2 =
      Cryptopals.MD4Path55.stepWord block 2 ^^^ 0x00000480 := by
  rw [third_step_word_is_rotated_input,
    third_step_word_is_rotated_input block,
    full_path_third_input_difference block path]
  exact rotated_word_two_difference (thirdStepInput block)
    (full_path_sets_third_input_bit_28 block path)

theorem full_path_sets_c1_bit_ten (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 2).getLsbD 10 = false := by
  have selected := (List.all_eq_true.mp path)
    (⟨2, 10, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.firstConditions0])
  simpa [Cryptopals.MD4Path55.holds] using selected

theorem two_bit_toggle_is_signed_difference (word : BitVec 32)
    (bit7 : word.getLsbD 7 = true)
    (bit10 : word.getLsbD 10 = false) :
    word ^^^ 0x00000480 = word - 0x00000080 + 0x00000400 := by
  have toggle7 := Cryptopals.MD4NaitoThird55.incremental_toggle_bit
    word (7 : BitVec 5)
  dsimp only at toggle7
  have mask7 : ((1 : BitVec 32) <<< (7 : BitVec 5).toNat) = 0x00000080 := by
    decide
  rw [mask7] at toggle7
  change (if word.getLsbD 7 then word - 0x00000080
    else word + 0x00000080) = word ^^^ 0x00000080 at toggle7
  rw [bit7] at toggle7
  simp only [ite_true] at toggle7
  have preserved10 : (word ^^^ (0x00000080 : BitVec 32)).getLsbD 10 = false := by
    rw [BitVec.getLsbD_xor]
    simpa [bit10]
  have toggle10 := Cryptopals.MD4NaitoThird55.incremental_toggle_bit
    (word ^^^ 0x00000080) (10 : BitVec 5)
  dsimp only at toggle10
  have mask10 : ((1 : BitVec 32) <<< (10 : BitVec 5).toNat) = 0x00000400 := by
    decide
  rw [mask10] at toggle10
  change (if (word ^^^ 0x00000080).getLsbD 10 then
      (word ^^^ 0x00000080) - 0x00000400
    else (word ^^^ 0x00000080) + 0x00000400) =
      (word ^^^ 0x00000080) ^^^ 0x00000400 at toggle10
  rw [preserved10] at toggle10
  simp only [Bool.false_eq_true, ite_false] at toggle10
  calc
    word ^^^ 0x00000480 =
        (word ^^^ 0x00000080) ^^^ 0x00000400 := by
      rw [BitVec.xor_assoc]
      congr 1
    _ = (word ^^^ 0x00000080) + 0x00000400 := toggle10.symm
    _ = word - 0x00000080 + 0x00000400 := by rw [toggle7]

/-- Wang Table 5, step 3: the corrected path fixes both signs of the c1
    difference, including the carry through the m2 update. -/
theorem full_path_third_signed_difference (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 2 =
      Cryptopals.MD4Path55.stepWord block 2 - 0x00000080 + 0x00000400 := by
  rw [full_path_third_output_toggle block path]
  exact two_bit_toggle_is_signed_difference
    (Cryptopals.MD4Path55.stepWord block 2)
    (full_path_sets_c1_bit_seven block path)
    (full_path_sets_c1_bit_ten block path)

end Cryptopals.MD4WangThirdDifference55
