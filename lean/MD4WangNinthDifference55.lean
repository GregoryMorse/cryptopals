import MD4WangEighthDifference55
import Mathlib.Tactic.IntervalCases

set_option autoImplicit false

namespace Cryptopals.MD4WangNinthDifference55

open Cryptopals.MD4TailTrace55
open Cryptopals.MD4WangEighthDifference55

abbrev Word := BitVec 32
abbrev WordBlock := Cryptopals.MD4WordEncoding55.WordBlock

/-- The first-round a3 selector interaction: only bit 13 survives all three
    simultaneous input changes. -/
theorem choose_a3_bit_13_effect (b c d : Word)
    (b12 : b.getLsbD 12 = true)
    (b13 : b.getLsbD 13 = true)
    (b14 : b.getLsbD 14 = false)
    (b18 : b.getLsbD 18 = false)
    (b19 : b.getLsbD 19 = false)
    (b20 : b.getLsbD 20 = false)
    (b21 : b.getLsbD 21 = false)
    (same12 : c.getLsbD 12 = d.getLsbD 12)
    (same14 : c.getLsbD 14 = d.getLsbD 14)
    (c13 : c.getLsbD 13 = false)
    (d13 : d.getLsbD 13 = false) :
    Cryptopals.MD4ModificationCore.choose
      (b ^^^ 0x00007000) (c ^^^ 0x003c0000) (d ^^^ 0x00002000) =
    Cryptopals.MD4ModificationCore.choose b c d ^^^ 0x00002000 := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro i hi
  simp only [Cryptopals.MD4ModificationCore.choose,
    BitVec.getLsbD_or, BitVec.getLsbD_and, BitVec.getLsbD_not,
    BitVec.getLsbD_xor]
  interval_cases i <;> simp_all

private theorem ninth_state_words (block : WordBlock) :
    (traceAt block 8)[1] = Cryptopals.MD4Path55.stepWord block 7 ∧
    (traceAt block 8)[2] = Cryptopals.MD4Path55.stepWord block 6 ∧
    (traceAt block 8)[3] = Cryptopals.MD4Path55.stepWord block 5 := by
  refine ⟨(step_word_eq_trace_at block 7 (by decide)).symm, ?_, ?_⟩
  · rw [trace_step_two block 7]
    exact (step_word_eq_trace_at block 6 (by decide)).symm
  · rw [trace_step_three block 7, trace_step_two block 6]
    exact (step_word_eq_trace_at block 5 (by decide)).symm

theorem full_path_b2_high_bits_clear (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 7).getLsbD 18 = false ∧
    (Cryptopals.MD4Path55.stepWord block 7).getLsbD 19 = false ∧
    (Cryptopals.MD4Path55.stepWord block 7).getLsbD 20 = false ∧
    (Cryptopals.MD4Path55.stepWord block 7).getLsbD 21 = false := by
  have h18 := (List.all_eq_true.mp path)
    (⟨7, 18, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.firstConditions2])
  have h19 := (List.all_eq_true.mp path)
    (⟨7, 19, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.firstConditions2])
  have h20 := (List.all_eq_true.mp path)
    (⟨7, 20, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.firstConditions2])
  have h21 := (List.all_eq_true.mp path)
    (⟨7, 21, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.firstConditions2])
  exact ⟨by simpa [Cryptopals.MD4Path55.holds] using h18,
    by simpa [Cryptopals.MD4Path55.holds] using h19,
    by simpa [Cryptopals.MD4Path55.holds] using h20,
    by simpa [Cryptopals.MD4Path55.holds] using h21⟩

theorem full_path_c2_matches_d2_bits_12_and_14 (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 6).getLsbD 12 =
        (Cryptopals.MD4Path55.stepWord block 5).getLsbD 12 ∧
    (Cryptopals.MD4Path55.stepWord block 6).getLsbD 14 =
        (Cryptopals.MD4Path55.stepWord block 5).getLsbD 14 := by
  have h12 := (List.all_eq_true.mp path)
    (⟨6, 12, true, 5, 12⟩ : Cryptopals.MD4Path55.BitCondition)
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.firstConditions1])
  have h14 := (List.all_eq_true.mp path)
    (⟨6, 14, true, 5, 14⟩ : Cryptopals.MD4Path55.BitCondition)
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.firstConditions1])
  exact ⟨by simpa [Cryptopals.MD4Path55.holds] using h12,
    by simpa [Cryptopals.MD4Path55.holds] using h14⟩

theorem full_path_ninth_state_differences (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 8
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 8
    right[0] = left[0] ∧
    right[1] = left[1] ^^^ 0x00007000 ∧
    right[2] = left[2] ^^^ 0x003c0000 ∧
    right[3] = left[3] ^^^ 0x00002000 := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ :=
    Cryptopals.MD4WangEighthDifference55.full_path_eighth_state_differences
      block path
  refine ⟨?_, ?_, ?_, ?_⟩
  · rw [trace_step_zero, trace_step_zero]
    exact h3
  · simpa only [step_word_eq_trace_at
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 7 (by decide),
      step_word_eq_trace_at block 7 (by decide)] using
      Cryptopals.MD4WangEighthDifference55.full_path_eighth_output_toggle
        block path
  · rw [trace_step_two, trace_step_two]
    exact h1
  · rw [trace_step_three, trace_step_three]
    exact h2

theorem full_path_ninth_choice_difference (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 8
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 8
    Cryptopals.MD4ModificationCore.choose right[1] right[2] right[3] =
      Cryptopals.MD4ModificationCore.choose left[1] left[2] left[3] ^^^
        0x00002000 := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ := full_path_ninth_state_differences block path
  rw [h1, h2, h3]
  obtain ⟨b2, c2, d2⟩ := ninth_state_words block
  rw [b2, c2, d2]
  obtain ⟨b12, b13, b14⟩ :=
    Cryptopals.MD4WangEighthDifference55.full_path_b2_carry_bits block path
  obtain ⟨b18, b19, b20, b21⟩ := full_path_b2_high_bits_clear block path
  obtain ⟨same12, same14⟩ :=
    full_path_c2_matches_d2_bits_12_and_14 block path
  exact choose_a3_bit_13_effect
    (Cryptopals.MD4Path55.stepWord block 7)
    (Cryptopals.MD4Path55.stepWord block 6)
    (Cryptopals.MD4Path55.stepWord block 5)
    b12 b13 b14 b18 b19 b20 b21 same12 same14
    (Cryptopals.MD4WangEighthDifference55.full_path_c2_bit_13_clear
      block path)
    (Cryptopals.MD4WangSixthDifference55.full_path_sets_d2_bit_13_clear
      block path)

theorem full_path_ninth_choice_bit_13_clear (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4ModificationCore.choose
      (traceAt block 8)[1] (traceAt block 8)[2]
      (traceAt block 8)[3]).getLsbD 13 = false := by
  obtain ⟨b2, c2, _⟩ := ninth_state_words block
  rw [b2, c2]
  simp only [Cryptopals.MD4ModificationCore.choose,
    BitVec.getLsbD_or, BitVec.getLsbD_and, BitVec.getLsbD_not]
  have b13 :=
    (Cryptopals.MD4WangEighthDifference55.full_path_b2_carry_bits block path).2.1
  have c13 :=
    Cryptopals.MD4WangEighthDifference55.full_path_c2_bit_13_clear block path
  simpa [b13] using c13

theorem wang_word_eight_unchanged (block : WordBlock) :
    (Cryptopals.MD4WordEncoding55.differentialBlock block)[8] =
      block[8] := by
  exact Cryptopals.MD4DifferentialSuffix55.wang_unchanged_word
    block 8 (by decide) (by decide) (by decide) (by decide)

private def ninthStepInput (block : WordBlock) : Word :=
  let state := traceAt block 8
  state[0] + Cryptopals.MD4ModificationCore.choose
    state[1] state[2] state[3] + block[8]

theorem full_path_ninth_input_difference (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    ninthStepInput (Cryptopals.MD4WordEncoding55.differentialBlock block) =
      ninthStepInput block + 0x00002000 := by
  obtain ⟨h0, _, _, _⟩ := full_path_ninth_state_differences block path
  have choice := full_path_ninth_choice_difference block path
  dsimp only at choice
  have disjoint : (Cryptopals.MD4ModificationCore.choose
      (traceAt block 8)[1] (traceAt block 8)[2] (traceAt block 8)[3]) &&&
      (0x00002000 : Word) = 0 := by
    change (Cryptopals.MD4ModificationCore.choose
      (traceAt block 8)[1] (traceAt block 8)[2] (traceAt block 8)[3]) &&&
      BitVec.twoPow 32 13 = 0
    rw [BitVec.and_twoPow, full_path_ninth_choice_bit_13_clear block path]
    rfl
  simp only [ninthStepInput]
  rw [h0, choice, wang_word_eight_unchanged,
    ← Cryptopals.MD4C6Bit32Correction55.add_disjoint_eq_xor _ _ disjoint]
  abel

private theorem ninth_step_from_state (state : Cryptopals.MD4.State)
    (block : WordBlock) :
    (Cryptopals.MD4.roundStep state 0 8 block)[1] =
      (state[0] + Cryptopals.MD4ModificationCore.choose
        state[1] state[2] state[3] + block[8]).rotateLeft 3 := by
  simp only [Cryptopals.MD4.roundStep, Vector.getElem_mk]
  simp only [Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift,
    ite_true]
  change (state[0] +
      (state[1] &&& state[2] ||| ~~~state[1] &&& state[3]) +
      block.toList.getD 8 0 + 0).rotateLeft 3 =
    (state[0] + Cryptopals.MD4ModificationCore.choose
      state[1] state[2] state[3] + block[8]).rotateLeft 3
  rw [List.getD_eq_getElem block.toList 0 (by simp)]
  rw [Vector.getElem_toList]
  simp only [add_zero, Cryptopals.MD4ModificationCore.choose]

theorem ninth_step_word_is_rotated_input (block : WordBlock) :
    Cryptopals.MD4Path55.stepWord block 8 =
      (ninthStepInput block).rotateLeft 3 := by
  rw [step_word_eq_trace_at block 8 (by decide), trace_at_succ]
  exact ninth_step_from_state (traceAt block 8) block

theorem full_path_a3_bit_16_clear (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 8).getLsbD 16 = false := by
  have selected := (List.all_eq_true.mp path)
    (⟨8, 16, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.firstConditions2])
  simpa [Cryptopals.MD4Path55.holds] using selected

theorem full_path_ninth_input_bit_13_clear (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (ninthStepInput block).getLsbD 13 = false := by
  have bit16 := full_path_a3_bit_16_clear block path
  rw [ninth_step_word_is_rotated_input] at bit16
  rw [BitVec.getLsbD_rotateLeft] at bit16
  simpa using bit16

private theorem rotateLeft_xor_3 (x y : Word) :
    (x ^^^ y).rotateLeft 3 = x.rotateLeft 3 ^^^ y.rotateLeft 3 := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index within
  simp [BitVec.getLsbD_rotateLeft, BitVec.getLsbD_xor,
    Bool.and_xor_distrib_left]
  by_cases low : index < 3 <;> simp [low, within]

theorem full_path_ninth_output_toggle (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 8 =
      Cryptopals.MD4Path55.stepWord block 8 ^^^ 0x00010000 := by
  have add13 : ninthStepInput block + 0x00002000 =
      ninthStepInput block ^^^ 0x00002000 := by
    change ninthStepInput block + BitVec.twoPow 32 13 =
      ninthStepInput block ^^^ BitVec.twoPow 32 13
    exact Cryptopals.MD4WangSeventhDifference55.add_onehot_eq_xor_of_clear
      _ 13 (full_path_ninth_input_bit_13_clear block path)
  rw [ninth_step_word_is_rotated_input,
    ninth_step_word_is_rotated_input block,
    full_path_ninth_input_difference block path,
    add13, rotateLeft_xor_3]
  congr 1

/-- Wang Table 5, step 9: a3 receives exactly +2^16. -/
theorem full_path_ninth_positive_difference (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 8 =
      Cryptopals.MD4Path55.stepWord block 8 + 0x00010000 := by
  rw [full_path_ninth_output_toggle block path]
  have add16 : Cryptopals.MD4Path55.stepWord block 8 + 0x00010000 =
      Cryptopals.MD4Path55.stepWord block 8 ^^^ 0x00010000 := by
    change Cryptopals.MD4Path55.stepWord block 8 + BitVec.twoPow 32 16 =
      Cryptopals.MD4Path55.stepWord block 8 ^^^ BitVec.twoPow 32 16
    exact Cryptopals.MD4WangSeventhDifference55.add_onehot_eq_xor_of_clear
      _ 16 (full_path_a3_bit_16_clear block path)
  exact add16.symm

end Cryptopals.MD4WangNinthDifference55
