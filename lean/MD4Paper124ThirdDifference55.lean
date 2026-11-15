import MD4WangThirdDifference55
import MD4Paper124Path55

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 5000000
set_option maxRecDepth 4096

/-! Weaker corrected-paper path. Public word algebra is reused from
MD4WangThirdDifference55; only path-dependent results and private support are rechecked.
Generated candidates require source/name acceptance. -/
namespace Cryptopals.MD4Paper124ThirdDifference55

open Cryptopals.MD4TailTrace55
open Cryptopals.MD4WangFirstDifference55
open Cryptopals.MD4WangThirdDifference55

abbrev WordBlock := @Cryptopals.MD4WangThirdDifference55.WordBlock

theorem path_matches_third_step_selector_bits (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (traceAt block 2)[2].getLsbD 6 =
      (traceAt block 2)[3].getLsbD 6 := by
  have selected := (List.all_eq_true.mp path)
    (⟨0, 6, true, 48, 6⟩ : Cryptopals.MD4Path55.BitCondition)
    (by decide)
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
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (traceAt block 2)[2] &&& (0x00000040 : BitVec 32) =
      (traceAt block 2)[3] &&& (0x00000040 : BitVec 32) := by
  change (traceAt block 2)[2] &&& BitVec.twoPow 32 6 =
    (traceAt block 2)[3] &&& BitVec.twoPow 32 6
  rw [BitVec.and_twoPow, BitVec.and_twoPow,
    Cryptopals.MD4Paper124ThirdDifference55.path_matches_third_step_selector_bits block path]

theorem third_step_choice_unchanged (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 2
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 2
    (right[1] &&& right[2]) ||| (~~~right[1] &&& right[3]) =
      (left[1] &&& left[2]) ||| (~~~left[1] &&& left[3]) := by
  dsimp only
  obtain ⟨h0, h2, h3⟩ := Cryptopals.MD4WangThirdDifference55.third_step_other_inputs_equal block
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
    (Cryptopals.MD4Paper124ThirdDifference55.path_matches_third_step_selector_mask block path)

private def thirdStepInput (block : WordBlock) : BitVec 32 :=
  let state := traceAt block 2
  state[0] + ((state[1] &&& state[2]) ||| (~~~state[1] &&& state[3])) +
    block[2]

private theorem third_step_word_is_rotated_input (block : WordBlock) :
    Cryptopals.MD4Path55.stepWord block 2 =
      (thirdStepInput block).rotateLeft 11 := by
  rw [step_word_eq_trace_at block 2 (by decide), trace_at_succ]
  simp [thirdStepInput, Cryptopals.MD4.roundStep,
    Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift]

theorem full_path_sets_c1_bit_seven (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 2).getLsbD 7 = true := by
  have selected := (List.all_eq_true.mp path)
    (⟨2, 7, false, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
    (by decide)
  change ((Cryptopals.MD4Path55.stepWord block 2).getLsbD 7 != false) = true
    at selected
  simpa using selected

theorem full_path_sets_third_input_bit_28 (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (thirdStepInput block).getLsbD 28 = true := by
  have bit7 := Cryptopals.MD4Paper124ThirdDifference55.full_path_sets_c1_bit_seven block path
  rw [third_step_word_is_rotated_input] at bit7
  rw [BitVec.getLsbD_rotateLeft] at bit7
  simpa using bit7

theorem full_path_third_input_difference (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    thirdStepInput (Cryptopals.MD4WordEncoding55.differentialBlock block) =
      thirdStepInput block + 0x70000000 := by
  obtain ⟨h0, _, _⟩ := Cryptopals.MD4WangThirdDifference55.third_step_other_inputs_equal block
  have choice := Cryptopals.MD4Paper124ThirdDifference55.third_step_choice_unchanged block path
  dsimp only at choice
  simp only [thirdStepInput]
  rw [h0, choice, Cryptopals.MD4WangThirdDifference55.wang_word_two_difference, ← BitVec.add_assoc]

theorem full_path_third_output_toggle (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 2 =
      Cryptopals.MD4Path55.stepWord block 2 ^^^ 0x00000480 := by
  rw [third_step_word_is_rotated_input,
    third_step_word_is_rotated_input block,
    Cryptopals.MD4Paper124ThirdDifference55.full_path_third_input_difference block path]
  exact Cryptopals.MD4WangThirdDifference55.rotated_word_two_difference (thirdStepInput block)
    (Cryptopals.MD4Paper124ThirdDifference55.full_path_sets_third_input_bit_28 block path)

theorem full_path_sets_c1_bit_ten (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 2).getLsbD 10 = false := by
  have selected := (List.all_eq_true.mp path)
    (⟨2, 10, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
    (by decide)
  simpa [Cryptopals.MD4Path55.holds] using selected

theorem full_path_third_signed_difference (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 2 =
      Cryptopals.MD4Path55.stepWord block 2 - 0x00000080 + 0x00000400 := by
  rw [Cryptopals.MD4Paper124ThirdDifference55.full_path_third_output_toggle block path]
  exact Cryptopals.MD4WangThirdDifference55.two_bit_toggle_is_signed_difference
    (Cryptopals.MD4Path55.stepWord block 2)
    (Cryptopals.MD4Paper124ThirdDifference55.full_path_sets_c1_bit_seven block path)
    (Cryptopals.MD4Paper124ThirdDifference55.full_path_sets_c1_bit_ten block path)


end Cryptopals.MD4Paper124ThirdDifference55
