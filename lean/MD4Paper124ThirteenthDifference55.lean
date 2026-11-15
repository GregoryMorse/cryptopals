import MD4WangThirteenthDifference55
import MD4Paper124Path55
import MD4Paper124NinthDifference55
import MD4Paper124TenthDifference55
import MD4Paper124TwelfthDifference55

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 5000000
set_option maxRecDepth 4096

/-! Weaker corrected-paper path. Public word algebra is reused from
MD4WangThirteenthDifference55; only path-dependent results and private support are rechecked.
Generated candidates require source/name acceptance. -/
namespace Cryptopals.MD4Paper124ThirteenthDifference55

open Cryptopals.MD4TailTrace55
open Cryptopals.MD4WangTwelfthDifference55
open Cryptopals.MD4WangThirteenthDifference55

abbrev Word := @Cryptopals.MD4WangThirteenthDifference55.Word

abbrev WordBlock := @Cryptopals.MD4WangThirteenthDifference55.WordBlock

private theorem thirteenth_state_words (block : WordBlock) :
    (traceAt block 12)[1] = Cryptopals.MD4Path55.stepWord block 11 ∧
    (traceAt block 12)[2] = Cryptopals.MD4Path55.stepWord block 10 ∧
    (traceAt block 12)[3] = Cryptopals.MD4Path55.stepWord block 9 := by
  refine ⟨(step_word_eq_trace_at block 11 (by decide)).symm, ?_, ?_⟩
  · rw [trace_step_two block 11]
    exact (step_word_eq_trace_at block 10 (by decide)).symm
  · rw [trace_step_three block 11, trace_step_two block 10]
    exact (step_word_eq_trace_at block 9 (by decide)).symm

theorem full_path_thirteenth_state_differences (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 12
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 12
    right[0] = left[0] ^^^ 0x00010000 ∧
    right[1] = left[1] ^^^ 0x80000000 ∧
    right[2] = left[2] ^^^ 0x20000000 ∧
    right[3] = left[3] ^^^ 0x02780000 := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ :=
    Cryptopals.MD4Paper124TwelfthDifference55.full_path_twelfth_state_differences block path
  refine ⟨?_, ?_, ?_, ?_⟩
  · rw [trace_step_zero, trace_step_zero]
    exact h3
  · simpa only [step_word_eq_trace_at
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 11 (by decide),
      step_word_eq_trace_at block 11 (by decide)] using
      Cryptopals.MD4Paper124TwelfthDifference55.full_path_twelfth_output_toggle block path
  · rw [trace_step_two, trace_step_two]
    exact h1
  · rw [trace_step_three, trace_step_three]
    exact h2


theorem full_path_thirteenth_b3_guards (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 11).getLsbD 19 = false ∧
    (Cryptopals.MD4Path55.stepWord block 11).getLsbD 20 = true ∧
    (Cryptopals.MD4Path55.stepWord block 11).getLsbD 21 = true ∧
    (Cryptopals.MD4Path55.stepWord block 11).getLsbD 25 = true ∧
    (Cryptopals.MD4Path55.stepWord block 11).getLsbD 29 = false := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · have selected := (List.all_eq_true.mp path)
      (⟨11, 19, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by decide)
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := (List.all_eq_true.mp path)
      (⟨11, 20, false, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by decide)
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := (List.all_eq_true.mp path)
      (⟨11, 21, false, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by decide)
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := (List.all_eq_true.mp path)
      (⟨11, 25, false, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by decide)
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := (List.all_eq_true.mp path)
      (⟨11, 29, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by decide)
    simpa [Cryptopals.MD4Path55.holds] using selected

theorem full_path_thirteenth_b3_bit_22_clear (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 11).getLsbD 22 = false := by
  have selected := (List.all_eq_true.mp path)
    (⟨11, 22, true, 10, 22⟩ : Cryptopals.MD4Path55.BitCondition)
    (by decide)
  have same :
      (Cryptopals.MD4Path55.stepWord block 11).getLsbD 22 =
      (Cryptopals.MD4Path55.stepWord block 10).getLsbD 22 := by
    simpa [Cryptopals.MD4Path55.holds] using selected
  exact same.trans (Cryptopals.MD4Paper124TwelfthDifference55.full_path_twelfth_c3_guards block path).2.2.2.2.1

theorem full_path_thirteenth_c3_d3_same31 (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 10).getLsbD 31 =
      (Cryptopals.MD4Path55.stepWord block 9).getLsbD 31 := by
  have selected := (List.all_eq_true.mp path)
    (⟨10, 31, true, 9, 31⟩ : Cryptopals.MD4Path55.BitCondition)
    (by decide)
  simpa [Cryptopals.MD4Path55.holds] using selected

theorem full_path_thirteenth_choice_difference (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 12
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 12
    Cryptopals.MD4ModificationCore.choose right[1] right[2] right[3] =
      Cryptopals.MD4ModificationCore.choose left[1] left[2] left[3] ^^^
        0x00480000 := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ :=
    Cryptopals.MD4Paper124ThirteenthDifference55.full_path_thirteenth_state_differences block path
  rw [h1, h2, h3]
  obtain ⟨b3, c3, d3⟩ := thirteenth_state_words block
  rw [b3, c3, d3]
  obtain ⟨b19, b20, b21, b25, b29⟩ :=
    Cryptopals.MD4Paper124ThirteenthDifference55.full_path_thirteenth_b3_guards block path
  exact Cryptopals.MD4WangThirteenthDifference55.choose_a4_changed_bits
    (Cryptopals.MD4Path55.stepWord block 11)
    (Cryptopals.MD4Path55.stepWord block 10)
    (Cryptopals.MD4Path55.stepWord block 9)
    b19 b20 b21 (Cryptopals.MD4Paper124ThirteenthDifference55.full_path_thirteenth_b3_bit_22_clear block path)
    b25 b29 (Cryptopals.MD4Paper124ThirteenthDifference55.full_path_thirteenth_c3_d3_same31 block path)

theorem full_path_thirteenth_choice_bits_clear (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let f := Cryptopals.MD4ModificationCore.choose
      (traceAt block 12)[1] (traceAt block 12)[2] (traceAt block 12)[3]
    f.getLsbD 19 = false ∧ f.getLsbD 22 = false := by
  dsimp only
  obtain ⟨b3, c3, d3⟩ := thirteenth_state_words block
  rw [b3, c3, d3]
  obtain ⟨b19, _, _, _, _⟩ := Cryptopals.MD4Paper124ThirteenthDifference55.full_path_thirteenth_b3_guards block path
  obtain ⟨d19, _, _, d22, _⟩ :=
    Cryptopals.MD4Paper124TenthDifference55.full_path_tenth_output_bits
      block path
  exact Cryptopals.MD4WangThirteenthDifference55.choose_a4_bits_clear
    (Cryptopals.MD4Path55.stepWord block 11)
    (Cryptopals.MD4Path55.stepWord block 10)
    (Cryptopals.MD4Path55.stepWord block 9)
    b19 (Cryptopals.MD4Paper124ThirteenthDifference55.full_path_thirteenth_b3_bit_22_clear block path)
    d19 d22

theorem full_path_thirteenth_choice_signed_difference (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 12
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 12
    Cryptopals.MD4ModificationCore.choose right[1] right[2] right[3] =
      Cryptopals.MD4ModificationCore.choose left[1] left[2] left[3] +
        0x00080000 + 0x00400000 := by
  dsimp only
  rw [Cryptopals.MD4Paper124ThirteenthDifference55.full_path_thirteenth_choice_difference block path]
  obtain ⟨h19, h22⟩ :=
    Cryptopals.MD4Paper124ThirteenthDifference55.full_path_thirteenth_choice_bits_clear block path
  exact Cryptopals.MD4WangThirteenthDifference55.add_two_clear_bits _ h19 h22

private theorem thirteenth_state_zero_word (block : WordBlock) :
    (traceAt block 12)[0] = Cryptopals.MD4Path55.stepWord block 8 := by
  rw [trace_step_zero block 11, trace_step_three block 10,
    trace_step_two block 9]
  exact (step_word_eq_trace_at block 8 (by decide)).symm

theorem full_path_thirteenth_first_word_positive_difference
    (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (traceAt (Cryptopals.MD4WordEncoding55.differentialBlock block) 12)[0] =
      (traceAt block 12)[0] + 0x00010000 := by
  rw [thirteenth_state_zero_word, thirteenth_state_zero_word block]
  exact Cryptopals.MD4Paper124NinthDifference55.full_path_ninth_positive_difference
    block path

private def thirteenthStepInput (block : WordBlock) : Word :=
  let state := traceAt block 12
  state[0] + Cryptopals.MD4ModificationCore.choose
    state[1] state[2] state[3] + block[12]

theorem full_path_thirteenth_input_difference (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    thirteenthStepInput (Cryptopals.MD4WordEncoding55.differentialBlock block) =
      thirteenthStepInput block + 0x00080000 + 0x00400000 := by
  have first := Cryptopals.MD4Paper124ThirteenthDifference55.full_path_thirteenth_first_word_positive_difference block path
  have choice := Cryptopals.MD4Paper124ThirteenthDifference55.full_path_thirteenth_choice_signed_difference block path
  dsimp only at choice
  simp only [thirteenthStepInput]
  rw [first, choice, Cryptopals.MD4WangThirteenthDifference55.wang_word_twelve_difference]
  ring

private theorem thirteenth_step_from_state (state : Cryptopals.MD4.State)
    (block : WordBlock) :
    (Cryptopals.MD4.roundStep state 0 12 block)[1] =
      (state[0] + Cryptopals.MD4ModificationCore.choose
        state[1] state[2] state[3] + block[12]).rotateLeft 3 := by
  simp only [Cryptopals.MD4.roundStep, Vector.getElem_mk]
  simp only [Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift,
    ite_true]
  change (state[0] +
      (state[1] &&& state[2] ||| ~~~state[1] &&& state[3]) +
      block.toList.getD 12 0 + 0).rotateLeft 3 =
    (state[0] + Cryptopals.MD4ModificationCore.choose
      state[1] state[2] state[3] + block[12]).rotateLeft 3
  rw [List.getD_eq_getElem block.toList 0 (by simp)]
  rw [Vector.getElem_toList]
  simp only [add_zero, Cryptopals.MD4ModificationCore.choose]

private theorem thirteenth_step_word_is_rotated_input (block : WordBlock) :
    Cryptopals.MD4Path55.stepWord block 12 =
      (thirteenthStepInput block).rotateLeft 3 := by
  rw [step_word_eq_trace_at block 12 (by decide), trace_at_succ]
  exact thirteenth_step_from_state (traceAt block 12) block

theorem full_path_thirteenth_a4_bits_clear (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 12).getLsbD 22 = false ∧
    (Cryptopals.MD4Path55.stepWord block 12).getLsbD 25 = false := by
  have h22 := (List.all_eq_true.mp path)
    (⟨12, 22, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
    (by decide)
  have h25 := (List.all_eq_true.mp path)
    (⟨12, 25, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
    (by decide)
  exact ⟨by simpa [Cryptopals.MD4Path55.holds] using h22,
    by simpa [Cryptopals.MD4Path55.holds] using h25⟩

theorem full_path_thirteenth_input_bits_clear (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (thirteenthStepInput block).getLsbD 19 = false ∧
    (thirteenthStepInput block).getLsbD 22 = false := by
  obtain ⟨h22, h25⟩ := Cryptopals.MD4Paper124ThirteenthDifference55.full_path_thirteenth_a4_bits_clear block path
  rw [thirteenth_step_word_is_rotated_input,
    BitVec.getLsbD_rotateLeft] at h22 h25
  simpa using And.intro h22 h25

private theorem rotateLeft_xor_3 (x y : Word) :
    (x ^^^ y).rotateLeft 3 = x.rotateLeft 3 ^^^ y.rotateLeft 3 := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index within
  simp [BitVec.getLsbD_rotateLeft, BitVec.getLsbD_xor,
    Bool.and_xor_distrib_left]
  by_cases low : index < 3 <;> simp [low, within]

theorem full_path_thirteenth_output_toggle (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 12 =
      Cryptopals.MD4Path55.stepWord block 12 ^^^ 0x02400000 := by
  obtain ⟨h19, h22⟩ := Cryptopals.MD4Paper124ThirteenthDifference55.full_path_thirteenth_input_bits_clear block path
  have toggle := Cryptopals.MD4WangThirteenthDifference55.add_two_clear_bits (thirteenthStepInput block) h19 h22
  rw [thirteenth_step_word_is_rotated_input,
    thirteenth_step_word_is_rotated_input block,
    Cryptopals.MD4Paper124ThirteenthDifference55.full_path_thirteenth_input_difference block path,
    ← toggle, rotateLeft_xor_3]
  congr 1

theorem full_path_thirteenth_positive_difference (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 12 =
      Cryptopals.MD4Path55.stepWord block 12 +
        0x00400000 + 0x02000000 := by
  rw [Cryptopals.MD4Paper124ThirteenthDifference55.full_path_thirteenth_output_toggle block path]
  obtain ⟨h22, h25⟩ := Cryptopals.MD4Paper124ThirteenthDifference55.full_path_thirteenth_a4_bits_clear block path
  exact Cryptopals.MD4WangThirteenthDifference55.add_output_two_clear_bits _ h22 h25


end Cryptopals.MD4Paper124ThirteenthDifference55
