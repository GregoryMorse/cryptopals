import MD4WangTenthDifference55
import MD4Paper124Path55
import MD4Paper124SixthDifference55
import MD4Paper124SeventhDifference55
import MD4Paper124EighthDifference55
import MD4Paper124NinthDifference55

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 5000000
set_option maxRecDepth 4096

/-! Weaker corrected-paper path. Public word algebra is reused from
MD4WangTenthDifference55; only path-dependent results and private support are rechecked.
Generated candidates require source/name acceptance. -/
namespace Cryptopals.MD4Paper124TenthDifference55

open Cryptopals.MD4TailTrace55
open Cryptopals.MD4WangNinthDifference55
open Cryptopals.MD4WangTenthDifference55

abbrev Word := @Cryptopals.MD4WangTenthDifference55.Word

abbrev WordBlock := @Cryptopals.MD4WangTenthDifference55.WordBlock

private theorem tenth_state_words (block : WordBlock) :
    (traceAt block 9)[1] = Cryptopals.MD4Path55.stepWord block 8 ∧
    (traceAt block 9)[2] = Cryptopals.MD4Path55.stepWord block 7 ∧
    (traceAt block 9)[3] = Cryptopals.MD4Path55.stepWord block 6 := by
  refine ⟨(step_word_eq_trace_at block 8 (by decide)).symm, ?_, ?_⟩
  · rw [trace_step_two block 8]
    exact (step_word_eq_trace_at block 7 (by decide)).symm
  · rw [trace_step_three block 8, trace_step_two block 7]
    exact (step_word_eq_trace_at block 6 (by decide)).symm

theorem full_path_tenth_selector_guards (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 8).getLsbD 12 = true ∧
    (Cryptopals.MD4Path55.stepWord block 8).getLsbD 13 = true ∧
    (Cryptopals.MD4Path55.stepWord block 8).getLsbD 14 = true ∧
    (Cryptopals.MD4Path55.stepWord block 8).getLsbD 18 = false ∧
    (Cryptopals.MD4Path55.stepWord block 8).getLsbD 19 = false ∧
    (Cryptopals.MD4Path55.stepWord block 8).getLsbD 20 = false ∧
    (Cryptopals.MD4Path55.stepWord block 8).getLsbD 21 = true := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · have selected := (List.all_eq_true.mp path)
      (⟨8, 12, false, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by decide)
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := (List.all_eq_true.mp path)
      (⟨8, 13, false, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by decide)
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := (List.all_eq_true.mp path)
      (⟨8, 14, false, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by decide)
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := (List.all_eq_true.mp path)
      (⟨8, 18, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by decide)
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := (List.all_eq_true.mp path)
      (⟨8, 19, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by decide)
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := (List.all_eq_true.mp path)
      (⟨8, 20, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by decide)
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := (List.all_eq_true.mp path)
      (⟨8, 21, false, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by decide)
    simpa [Cryptopals.MD4Path55.holds] using selected

theorem full_path_tenth_selector_same16 (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 7).getLsbD 16 =
    (Cryptopals.MD4Path55.stepWord block 6).getLsbD 16 := by
  have selected := (List.all_eq_true.mp path)
    (⟨7, 16, true, 6, 16⟩ : Cryptopals.MD4Path55.BitCondition)
    (by decide)
  simpa [Cryptopals.MD4Path55.holds] using selected

theorem full_path_tenth_state_differences (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 9
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 9
    right[0] = left[0] ^^^ 0x00002000 ∧
    right[1] = left[1] ^^^ 0x00010000 ∧
    right[2] = left[2] ^^^ 0x00007000 ∧
    right[3] = left[3] ^^^ 0x003c0000 := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ :=
    Cryptopals.MD4Paper124NinthDifference55.full_path_ninth_state_differences
      block path
  refine ⟨?_, ?_, ?_, ?_⟩
  · rw [trace_step_zero, trace_step_zero]
    exact h3
  · simpa only [step_word_eq_trace_at
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 8 (by decide),
      step_word_eq_trace_at block 8 (by decide)] using
      Cryptopals.MD4Paper124NinthDifference55.full_path_ninth_output_toggle
        block path
  · rw [trace_step_two, trace_step_two]
    exact h1
  · rw [trace_step_three, trace_step_three]
    exact h2

theorem full_path_tenth_choice_difference (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 9
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 9
    Cryptopals.MD4ModificationCore.choose right[1] right[2] right[3] =
      Cryptopals.MD4ModificationCore.choose left[1] left[2] left[3] ^^^
        0x001c7000 := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ := Cryptopals.MD4Paper124TenthDifference55.full_path_tenth_state_differences block path
  rw [h1, h2, h3]
  obtain ⟨a3, b2, c2⟩ := tenth_state_words block
  rw [a3, b2, c2]
  obtain ⟨a12, a13, a14, a18, a19, a20, a21⟩ :=
    Cryptopals.MD4Paper124TenthDifference55.full_path_tenth_selector_guards block path
  exact Cryptopals.MD4WangTenthDifference55.choose_d3_changed_bits
    (Cryptopals.MD4Path55.stepWord block 8)
    (Cryptopals.MD4Path55.stepWord block 7)
    (Cryptopals.MD4Path55.stepWord block 6)
    a12 a13 a14 a18 a19 a20 a21
    (Cryptopals.MD4Paper124TenthDifference55.full_path_tenth_selector_same16 block path)

theorem full_path_tenth_choice_bits (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let f := Cryptopals.MD4ModificationCore.choose
      (traceAt block 9)[1] (traceAt block 9)[2] (traceAt block 9)[3]
    f.getLsbD 12 = true ∧ f.getLsbD 13 = true ∧
    f.getLsbD 14 = false ∧ f.getLsbD 18 = false ∧
    f.getLsbD 19 = false ∧ f.getLsbD 20 = true := by
  dsimp only
  obtain ⟨a3, b2, c2⟩ := tenth_state_words block
  rw [a3, b2, c2]
  obtain ⟨a12, a13, a14, a18, a19, a20, _⟩ :=
    Cryptopals.MD4Paper124TenthDifference55.full_path_tenth_selector_guards block path
  obtain ⟨b12, b13, b14⟩ :=
    Cryptopals.MD4Paper124EighthDifference55.full_path_b2_carry_bits block path
  obtain ⟨c18, c19, c20, _⟩ :=
    Cryptopals.MD4Paper124SeventhDifference55.full_path_c2_borrow_bits block path
  exact Cryptopals.MD4WangTenthDifference55.chooser_tenth_bits
    (Cryptopals.MD4Path55.stepWord block 8)
    (Cryptopals.MD4Path55.stepWord block 7)
    (Cryptopals.MD4Path55.stepWord block 6)
    a12 a13 a14 a18 a19 a20 b12 b13 b14 c18 c19 c20

theorem full_path_tenth_choice_signed_difference (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 9
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 9
    Cryptopals.MD4ModificationCore.choose right[1] right[2] right[3] =
      Cryptopals.MD4ModificationCore.choose left[1] left[2] left[3] +
        0x00001000 - 0x00040000 := by
  dsimp only
  rw [Cryptopals.MD4Paper124TenthDifference55.full_path_tenth_choice_difference block path]
  obtain ⟨h12, h13, h14, h18, h19, h20⟩ :=
    Cryptopals.MD4Paper124TenthDifference55.full_path_tenth_choice_bits block path
  exact Cryptopals.MD4WangTenthDifference55.chooser_tenth_signed_toggle _ h12 h13 h14 h18 h19 h20

theorem full_path_tenth_d2_bit_13_clear (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (traceAt block 9)[0].getLsbD 13 = false := by
  rw [trace_step_zero block 8, trace_step_three block 7,
    trace_step_two block 6]
  rw [← step_word_eq_trace_at block 5 (by decide)]
  exact Cryptopals.MD4Paper124SixthDifference55.full_path_sets_d2_bit_13_clear
    block path

private def tenthStepInput (block : WordBlock) : Word :=
  let state := traceAt block 9
  state[0] + Cryptopals.MD4ModificationCore.choose
    state[1] state[2] state[3] + block[9]

theorem full_path_tenth_input_difference (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    tenthStepInput (Cryptopals.MD4WordEncoding55.differentialBlock block) =
      tenthStepInput block + 0x00003000 - 0x00040000 := by
  obtain ⟨h0, _, _, _⟩ := Cryptopals.MD4Paper124TenthDifference55.full_path_tenth_state_differences block path
  have choice := Cryptopals.MD4Paper124TenthDifference55.full_path_tenth_choice_signed_difference block path
  dsimp only at choice
  have h0' : (traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 9)[0] =
      (traceAt block 9)[0] + 0x00002000 := by
    calc
      _ = (traceAt block 9)[0] ^^^ 0x00002000 := h0
      _ = (traceAt block 9)[0] + 0x00002000 := by
        change (traceAt block 9)[0] ^^^ BitVec.twoPow 32 13 =
          (traceAt block 9)[0] + BitVec.twoPow 32 13
        exact (Cryptopals.MD4WangSeventhDifference55.add_onehot_eq_xor_of_clear
          _ 13 (Cryptopals.MD4Paper124TenthDifference55.full_path_tenth_d2_bit_13_clear block path)).symm
  simp only [tenthStepInput]
  rw [h0', choice, Cryptopals.MD4WangTenthDifference55.wang_word_nine_unchanged]
  ring

private theorem tenth_step_from_state (state : Cryptopals.MD4.State)
    (block : WordBlock) :
    (Cryptopals.MD4.roundStep state 0 9 block)[1] =
      (state[0] + Cryptopals.MD4ModificationCore.choose
        state[1] state[2] state[3] + block[9]).rotateLeft 7 := by
  simp only [Cryptopals.MD4.roundStep, Vector.getElem_mk]
  simp only [Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift,
    ite_true]
  change (state[0] +
      (state[1] &&& state[2] ||| ~~~state[1] &&& state[3]) +
      block.toList.getD 9 0 + 0).rotateLeft 7 =
    (state[0] + Cryptopals.MD4ModificationCore.choose
      state[1] state[2] state[3] + block[9]).rotateLeft 7
  rw [List.getD_eq_getElem block.toList 0 (by simp)]
  rw [Vector.getElem_toList]
  simp only [add_zero, Cryptopals.MD4ModificationCore.choose]

private theorem tenth_step_word_is_rotated_input (block : WordBlock) :
    Cryptopals.MD4Path55.stepWord block 9 =
      (tenthStepInput block).rotateLeft 7 := by
  rw [step_word_eq_trace_at block 9 (by decide), trace_at_succ]
  exact tenth_step_from_state (traceAt block 9) block


theorem full_path_tenth_output_bits (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 9).getLsbD 19 = false ∧
    (Cryptopals.MD4Path55.stepWord block 9).getLsbD 20 = true ∧
    (Cryptopals.MD4Path55.stepWord block 9).getLsbD 21 = true ∧
    (Cryptopals.MD4Path55.stepWord block 9).getLsbD 22 = false ∧
    (Cryptopals.MD4Path55.stepWord block 9).getLsbD 25 = true := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · have selected := (List.all_eq_true.mp path)
      (⟨9, 19, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by decide)
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := (List.all_eq_true.mp path)
      (⟨9, 20, false, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by decide)
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := (List.all_eq_true.mp path)
      (⟨9, 21, false, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by decide)
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := (List.all_eq_true.mp path)
      (⟨9, 22, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by decide)
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := (List.all_eq_true.mp path)
      (⟨9, 25, false, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by decide)
    simpa [Cryptopals.MD4Path55.holds] using selected

theorem full_path_tenth_input_bits (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (tenthStepInput block).getLsbD 12 = false ∧
    (tenthStepInput block).getLsbD 13 = true ∧
    (tenthStepInput block).getLsbD 14 = true ∧
    (tenthStepInput block).getLsbD 15 = false ∧
    (tenthStepInput block).getLsbD 18 = true := by
  obtain ⟨h19, h20, h21, h22, h25⟩ :=
    Cryptopals.MD4Paper124TenthDifference55.full_path_tenth_output_bits block path
  rw [tenth_step_word_is_rotated_input,
    BitVec.getLsbD_rotateLeft] at h19 h20 h21 h22 h25
  simpa using And.intro h19 (And.intro h20
    (And.intro h21 (And.intro h22 h25)))

private theorem rotateLeft_xor_7 (x y : Word) :
    (x ^^^ y).rotateLeft 7 = x.rotateLeft 7 ^^^ y.rotateLeft 7 := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index within
  simp [BitVec.getLsbD_rotateLeft, BitVec.getLsbD_xor,
    Bool.and_xor_distrib_left]
  by_cases low : index < 7 <;> simp [low, within]

theorem full_path_tenth_output_toggle (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 9 =
      Cryptopals.MD4Path55.stepWord block 9 ^^^ 0x02780000 := by
  obtain ⟨h12, h13, h14, h15, h18⟩ :=
    Cryptopals.MD4Paper124TenthDifference55.full_path_tenth_input_bits block path
  have toggle := Cryptopals.MD4WangTenthDifference55.tenth_input_signed_toggle (tenthStepInput block)
    h12 h13 h14 h15 h18
  rw [tenth_step_word_is_rotated_input,
    tenth_step_word_is_rotated_input block,
    Cryptopals.MD4Paper124TenthDifference55.full_path_tenth_input_difference block path,
    toggle, rotateLeft_xor_7]
  congr 1

theorem full_path_tenth_signed_difference (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 9 =
      Cryptopals.MD4Path55.stepWord block 9 +
        0x00080000 + 0x00100000 - 0x02000000 := by
  rw [Cryptopals.MD4Paper124TenthDifference55.full_path_tenth_output_toggle block path]
  obtain ⟨h19, h20, h21, h22, h25⟩ :=
    Cryptopals.MD4Paper124TenthDifference55.full_path_tenth_output_bits block path
  exact Cryptopals.MD4WangTenthDifference55.tenth_output_signed_toggle _ h19 h20 h21 h22 h25


end Cryptopals.MD4Paper124TenthDifference55
