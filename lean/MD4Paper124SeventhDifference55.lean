import MD4WangSeventhDifference55
import MD4Paper124Path55
import MD4Paper124ThirdDifference55
import MD4Paper124SixthDifference55

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 5000000
set_option maxRecDepth 4096

/-! Weaker corrected-paper path. Public word algebra is reused from
MD4WangSeventhDifference55; only path-dependent results and private support are rechecked.
Generated candidates require source/name acceptance. -/
namespace Cryptopals.MD4Paper124SeventhDifference55

open Cryptopals.MD4TailTrace55
open Cryptopals.MD4WangSixthDifference55
open Cryptopals.MD4WangSeventhDifference55

abbrev Word := @Cryptopals.MD4WangSeventhDifference55.Word

abbrev WordBlock := @Cryptopals.MD4WangSeventhDifference55.WordBlock

theorem full_path_a2_matches_b1_bit_13 (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 4).getLsbD 13 =
      (Cryptopals.MD4Path55.stepWord block 3).getLsbD 13 := by
  have selected := (List.all_eq_true.mp path)
    (⟨4, 13, true, 3, 13⟩ : Cryptopals.MD4Path55.BitCondition)
    (by decide)
  change (((Cryptopals.MD4Path55.stepWord block 4).getLsbD 13 ==
    (Cryptopals.MD4Path55.stepWord block 3).getLsbD 13) = true) at selected
  simpa using selected

theorem full_path_d2_bit_25_set (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 5).getLsbD 25 = true := by
  have selected := (List.all_eq_true.mp path)
    (⟨5, 25, false, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
    (by decide)
  change (((Cryptopals.MD4Path55.stepWord block 5).getLsbD 25 != false) = true)
    at selected
  simpa using selected

private theorem seventh_state_words (block : WordBlock) :
    (traceAt block 6)[1] = Cryptopals.MD4Path55.stepWord block 5 ∧
    (traceAt block 6)[2] = Cryptopals.MD4Path55.stepWord block 4 ∧
    (traceAt block 6)[3] = Cryptopals.MD4Path55.stepWord block 3 := by
  refine ⟨(step_word_eq_trace_at block 5 (by decide)).symm, ?_, ?_⟩
  · rw [trace_step_two block 5]
    exact (step_word_eq_trace_at block 4 (by decide)).symm
  · rw [trace_step_three block 5, trace_step_two block 4]
    exact (step_word_eq_trace_at block 3 (by decide)).symm

theorem full_path_seventh_selector_guard (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (traceAt block 6)[2] &&& (0x00002000 : Word) =
      (traceAt block 6)[3] &&& (0x00002000 : Word) := by
  obtain ⟨_, a2, b1⟩ := seventh_state_words block
  rw [a2, b1]
  change Cryptopals.MD4Path55.stepWord block 4 &&&
      BitVec.twoPow 32 13 =
    Cryptopals.MD4Path55.stepWord block 3 &&&
      BitVec.twoPow 32 13
  rw [BitVec.and_twoPow, BitVec.and_twoPow,
    Cryptopals.MD4Paper124SeventhDifference55.full_path_a2_matches_b1_bit_13 block path]

theorem full_path_seventh_third_guard (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (traceAt block 6)[1] &&& (0x02000000 : Word) = 0x02000000 := by
  obtain ⟨d2, _, _⟩ := seventh_state_words block
  rw [d2]
  change Cryptopals.MD4Path55.stepWord block 5 &&&
    BitVec.twoPow 32 25 = BitVec.twoPow 32 25
  rw [BitVec.and_twoPow, Cryptopals.MD4Paper124SeventhDifference55.full_path_d2_bit_25_set block path]
  rfl

theorem full_path_seventh_state_differences (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 6
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 6
    right[0] = left[0] ^^^ 0x00000480 ∧
    right[1] = left[1] ^^^ 0x00002000 ∧
    right[2] = left[2] ∧
    right[3] = left[3] ^^^ 0x02000000 := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ :=
    Cryptopals.MD4Paper124SixthDifference55.full_path_sixth_state_differences
      block path
  refine ⟨?_, ?_, ?_, ?_⟩
  · rw [trace_step_zero, trace_step_zero]
    exact h3
  · simpa only [step_word_eq_trace_at
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 5 (by decide),
      step_word_eq_trace_at block 5 (by decide)] using
      Cryptopals.MD4Paper124SixthDifference55.full_path_sixth_output_toggle
        block path
  · rw [trace_step_two, trace_step_two]
    exact h1
  · rw [trace_step_three, trace_step_three]
    exact h2

theorem full_path_seventh_choice_unchanged (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 6
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 6
    Cryptopals.MD4ModificationCore.choose right[1] right[2] right[3] =
      Cryptopals.MD4ModificationCore.choose left[1] left[2] left[3] := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ := Cryptopals.MD4Paper124SeventhDifference55.full_path_seventh_state_differences block path
  rw [h1, h2, h3]
  have guarded :=
    Cryptopals.MD4WangFifthDifference55.choose_three_guarded_toggles
      (traceAt block 6)[1] (traceAt block 6)[2] (traceAt block 6)[3]
      0x00002000 0 0x02000000
      (Cryptopals.MD4Paper124SeventhDifference55.full_path_seventh_selector_guard block path)
      (by simp)
      (Cryptopals.MD4Paper124SeventhDifference55.full_path_seventh_third_guard block path) (by decide) (by decide)
  have zero : (traceAt block 6)[2] ^^^ (0 : Word) =
      (traceAt block 6)[2] := BitVec.xor_zero
  rw [zero] at guarded
  exact guarded

theorem full_path_seventh_state_zero_signed (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 6)[0] =
      (traceAt block 6)[0] - 0x00000080 + 0x00000400 := by
  obtain ⟨h0, _, _, _⟩ := Cryptopals.MD4Paper124SeventhDifference55.full_path_seventh_state_differences block path
  rw [h0, Cryptopals.MD4WangSeventhDifference55.seventh_state_zero_is_c1]
  exact Cryptopals.MD4WangThirdDifference55.two_bit_toggle_is_signed_difference
    (Cryptopals.MD4Path55.stepWord block 2)
    (Cryptopals.MD4Paper124ThirdDifference55.full_path_sets_c1_bit_seven block path)
    (Cryptopals.MD4Paper124ThirdDifference55.full_path_sets_c1_bit_ten block path)

private def seventhStepInput (block : WordBlock) : Word :=
  let state := traceAt block 6
  state[0] + Cryptopals.MD4ModificationCore.choose
    state[1] state[2] state[3] + block[6]

theorem full_path_seventh_input_signed_difference (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    seventhStepInput (Cryptopals.MD4WordEncoding55.differentialBlock block) =
      seventhStepInput block - 0x00000080 + 0x00000400 := by
  have h0 := Cryptopals.MD4Paper124SeventhDifference55.full_path_seventh_state_zero_signed block path
  have choice := Cryptopals.MD4Paper124SeventhDifference55.full_path_seventh_choice_unchanged block path
  dsimp only at choice
  simp only [seventhStepInput]
  rw [h0, choice, Cryptopals.MD4WangSeventhDifference55.wang_word_six_unchanged]
  abel

private theorem seventh_step_from_state (state : Cryptopals.MD4.State)
    (block : WordBlock) :
    (Cryptopals.MD4.roundStep state 0 6 block)[1] =
      (state[0] + Cryptopals.MD4ModificationCore.choose
        state[1] state[2] state[3] + block[6]).rotateLeft 11 := by
  simp only [Cryptopals.MD4.roundStep, Vector.getElem_mk]
  simp only [Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift,
    ite_true]
  change (state[0] +
      (state[1] &&& state[2] ||| ~~~state[1] &&& state[3]) +
      block.toList.getD 6 0 + 0).rotateLeft 11 =
    (state[0] + Cryptopals.MD4ModificationCore.choose
      state[1] state[2] state[3] + block[6]).rotateLeft 11
  rw [List.getD_eq_getElem block.toList 0 (by simp)]
  rw [Vector.getElem_toList]
  simp only [add_zero, Cryptopals.MD4ModificationCore.choose]

private theorem seventh_step_word_is_rotated_input (block : WordBlock) :
    Cryptopals.MD4Path55.stepWord block 6 =
      (seventhStepInput block).rotateLeft 11 := by
  rw [step_word_eq_trace_at block 6 (by decide), trace_at_succ]
  exact seventh_step_from_state (traceAt block 6) block

theorem full_path_c2_borrow_bits (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 6).getLsbD 18 = false ∧
    (Cryptopals.MD4Path55.stepWord block 6).getLsbD 19 = false ∧
    (Cryptopals.MD4Path55.stepWord block 6).getLsbD 20 = true ∧
    (Cryptopals.MD4Path55.stepWord block 6).getLsbD 21 = false := by
  have h18 := (List.all_eq_true.mp path)
    (⟨6, 18, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
    (by decide)
  have h19 := (List.all_eq_true.mp path)
    (⟨6, 19, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
    (by decide)
  have h20 := (List.all_eq_true.mp path)
    (⟨6, 20, false, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
    (by decide)
  have h21 := (List.all_eq_true.mp path)
    (⟨6, 21, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
    (by decide)
  constructor
  · simpa [Cryptopals.MD4Path55.holds] using h18
  constructor
  · simpa [Cryptopals.MD4Path55.holds] using h19
  constructor
  · change ((Cryptopals.MD4Path55.stepWord block 6).getLsbD 20 != false) = true
      at h20
    simpa using h20
  · simpa [Cryptopals.MD4Path55.holds] using h21

theorem full_path_seventh_input_borrow_bits (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (seventhStepInput block).getLsbD 7 = false ∧
    (seventhStepInput block).getLsbD 8 = false ∧
    (seventhStepInput block).getLsbD 9 = true ∧
    (seventhStepInput block).getLsbD 10 = false := by
  obtain ⟨h18, h19, h20, h21⟩ := Cryptopals.MD4Paper124SeventhDifference55.full_path_c2_borrow_bits block path
  rw [seventh_step_word_is_rotated_input,
    BitVec.getLsbD_rotateLeft] at h18 h19 h20 h21
  simpa using And.intro h18 (And.intro h19 (And.intro h20 h21))

theorem full_path_seventh_output_toggle (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 6 =
      Cryptopals.MD4Path55.stepWord block 6 ^^^ 0x003c0000 := by
  obtain ⟨bit7, bit8, bit9, bit10⟩ :=
    Cryptopals.MD4Paper124SeventhDifference55.full_path_seventh_input_borrow_bits block path
  rw [seventh_step_word_is_rotated_input,
    seventh_step_word_is_rotated_input block,
    Cryptopals.MD4Paper124SeventhDifference55.full_path_seventh_input_signed_difference block path,
    Cryptopals.MD4WangSeventhDifference55.signed_borrow_toggles_7_to_10 (seventhStepInput block)
      bit7 bit8 bit9 bit10,
    Cryptopals.MD4C6Bit32Correction55.rotateLeft_xor_11]
  congr 1

theorem full_path_seventh_signed_difference (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 6 =
      Cryptopals.MD4Path55.stepWord block 6 - 0x00040000 + 0x00200000 := by
  rw [Cryptopals.MD4Paper124SeventhDifference55.full_path_seventh_output_toggle block path]
  obtain ⟨bit18, bit19, bit20, bit21⟩ :=
    Cryptopals.MD4Paper124SeventhDifference55.full_path_c2_borrow_bits block path
  exact (Cryptopals.MD4WangSeventhDifference55.signed_borrow_toggles_18_to_21
    (Cryptopals.MD4Path55.stepWord block 6)
    bit18 bit19 bit20 bit21).symm


end Cryptopals.MD4Paper124SeventhDifference55
