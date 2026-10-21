import MD4WangThirdDifference55

set_option autoImplicit false

namespace Cryptopals.MD4WangFourthDifference55

open Cryptopals.MD4TailTrace55
open Cryptopals.MD4WangThirdDifference55

abbrev Word := BitVec 32
abbrev WordBlock := Cryptopals.MD4WordEncoding55.WordBlock

/-- The two selector-bit changes are shielded by equal data inputs, while a
    disjoint data-bit change passes through a set selector bit. -/
theorem choose_selector_and_data_toggles (b c d selectorMask dataMask : Word)
    (sameData : c &&& selectorMask = d &&& selectorMask)
    (selected : b &&& dataMask = dataMask)
    (disjoint : selectorMask &&& dataMask = 0) :
    Cryptopals.MD4ModificationCore.choose
      (b ^^^ selectorMask) (c ^^^ dataMask) d =
    Cryptopals.MD4ModificationCore.choose b c d ^^^ dataMask := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro i hi
  have hs := congrArg (fun word : Word => word.getLsbD i) sameData
  have hb := congrArg (fun word : Word => word.getLsbD i) selected
  have hd := congrArg (fun word : Word => word.getLsbD i) disjoint
  simp only [BitVec.getLsbD_and] at hs hb hd
  simp only [Cryptopals.MD4ModificationCore.choose,
    BitVec.getLsbD_or, BitVec.getLsbD_and,
    BitVec.getLsbD_not, BitVec.getLsbD_xor]
  cases hsel : selectorMask.getLsbD i <;>
    cases hdata : dataMask.getLsbD i <;>
    cases hbi : b.getLsbD i <;>
    cases hci : c.getLsbD i <;>
    cases hdi : d.getLsbD i <;> simp_all

private theorem selector_mask_shape (i : Nat) :
    (0x00000480 : Word).getLsbD i = (i = 7 || i = 10) := by
  have mask : (0x00000480 : Word) =
      BitVec.twoPow 32 7 ||| BitVec.twoPow 32 10 := by decide
  rw [mask, BitVec.getLsbD_or]
  simp [eq_comm]

private theorem data_mask_shape (i : Nat) :
    (0x00000040 : Word).getLsbD i = (i = 6) := by
  have mask : (0x00000040 : Word) = BitVec.twoPow 32 6 := by decide
  rw [mask]
  simp [eq_comm]

theorem full_path_d1_matches_a1_bit_seven (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 1).getLsbD 7 =
      (Cryptopals.MD4Path55.stepWord block 0).getLsbD 7 := by
  have selected := (List.all_eq_true.mp path)
    (⟨1, 7, true, 0, 7⟩ : Cryptopals.MD4Path55.BitCondition)
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.firstConditions0])
  change (((Cryptopals.MD4Path55.stepWord block 1).getLsbD 7 ==
    (Cryptopals.MD4Path55.stepWord block 0).getLsbD 7) = true) at selected
  simpa using selected

theorem full_path_d1_matches_a1_bit_ten (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 1).getLsbD 10 =
      (Cryptopals.MD4Path55.stepWord block 0).getLsbD 10 := by
  have selected := (List.all_eq_true.mp path)
    (⟨1, 10, true, 0, 10⟩ : Cryptopals.MD4Path55.BitCondition)
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.firstConditions0])
  change (((Cryptopals.MD4Path55.stepWord block 1).getLsbD 10 ==
    (Cryptopals.MD4Path55.stepWord block 0).getLsbD 10) = true) at selected
  simpa using selected

private theorem fourth_state_data_words (block : WordBlock) :
    (traceAt block 3)[2] = Cryptopals.MD4Path55.stepWord block 1 ∧
    (traceAt block 3)[3] = Cryptopals.MD4Path55.stepWord block 0 := by
  constructor
  · rw [trace_step_two block 2]
    exact (step_word_eq_trace_at block 1 (by decide)).symm
  · rw [trace_step_three block 2, trace_step_two block 1]
    exact (step_word_eq_trace_at block 0 (by decide)).symm

theorem full_path_fourth_selector_guard (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (traceAt block 3)[2] &&& (0x00000480 : Word) =
      (traceAt block 3)[3] &&& (0x00000480 : Word) := by
  obtain ⟨left, right⟩ := fourth_state_data_words block
  rw [left, right]
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro i hi
  simp only [BitVec.getLsbD_and, selector_mask_shape]
  by_cases seven : i = 7
  · subst i
    simpa using full_path_d1_matches_a1_bit_seven block path
  · by_cases ten : i = 10
    · subst i
      simpa using full_path_d1_matches_a1_bit_ten block path
    · simp [seven, ten]

theorem full_path_c1_bit_six (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (traceAt block 3)[1].getLsbD 6 = true := by
  rw [← step_word_eq_trace_at block 2 (by decide)]
  have selected := (List.all_eq_true.mp path)
    (⟨2, 6, false, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.firstConditions0])
  change (((Cryptopals.MD4Path55.stepWord block 2).getLsbD 6 != false) = true)
    at selected
  simpa using selected

theorem full_path_fourth_data_guard (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (traceAt block 3)[1] &&& (0x00000040 : Word) = 0x00000040 := by
  change (traceAt block 3)[1] &&& BitVec.twoPow 32 6 =
    BitVec.twoPow 32 6
  rw [BitVec.and_twoPow, full_path_c1_bit_six block path]
  rfl

theorem full_path_fourth_state_differences (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 3
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 3
    right[0] = left[0] ∧
    right[1] = left[1] ^^^ 0x00000480 ∧
    right[2] = left[2] ^^^ 0x00000040 ∧
    right[3] = left[3] := by
  dsimp only
  obtain ⟨_, h2, h3⟩ :=
    Cryptopals.MD4WangThirdDifference55.third_step_other_inputs_equal block
  refine ⟨?_, ?_, ?_, ?_⟩
  · rw [trace_step_zero, trace_step_zero]
    exact h3
  · simpa only [step_word_eq_trace_at
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 2 (by decide),
      step_word_eq_trace_at block 2 (by decide)] using
      full_path_third_output_toggle block path
  · rw [trace_step_two, trace_step_two]
    simpa only [step_word_eq_trace_at
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 1 (by decide),
      step_word_eq_trace_at block 1 (by decide)] using
      Cryptopals.MD4WangFirstDifference55.second_step_word_difference block
  · rw [trace_step_three, trace_step_three]
    exact h2

theorem full_path_fourth_choice_difference (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 3
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 3
    Cryptopals.MD4ModificationCore.choose right[1] right[2] right[3] =
      Cryptopals.MD4ModificationCore.choose left[1] left[2] left[3] ^^^
        0x00000040 := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ := full_path_fourth_state_differences block path
  rw [h1, h2, h3]
  exact choose_selector_and_data_toggles
    (traceAt block 3)[1] (traceAt block 3)[2]
    (traceAt block 3)[3] 0x00000480 0x00000040
    (full_path_fourth_selector_guard block path)
    (full_path_fourth_data_guard block path) (by decide)

theorem wang_word_three_unchanged (block : WordBlock) :
    (Cryptopals.MD4WordEncoding55.differentialBlock block)[3] =
      block[3] := by
  exact Cryptopals.MD4DifferentialSuffix55.wang_unchanged_word
    block 3 (by decide) (by decide) (by decide) (by decide)

theorem full_path_fourth_choice_bit_six_clear (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4ModificationCore.choose
      (traceAt block 3)[1] (traceAt block 3)[2]
      (traceAt block 3)[3]).getLsbD 6 = false := by
  obtain ⟨stateD1, _⟩ := fourth_state_data_words block
  rw [stateD1]
  simp only [Cryptopals.MD4ModificationCore.choose,
    BitVec.getLsbD_or, BitVec.getLsbD_and, BitVec.getLsbD_not]
  have selected := full_path_c1_bit_six block path
  have clear := Cryptopals.MD4WangFirstDifference55.full_path_sets_d1_bit_six_zero
    block path
  simpa [selected] using clear

private def fourthStepInput (block : WordBlock) : Word :=
  let state := traceAt block 3
  state[0] + Cryptopals.MD4ModificationCore.choose
    state[1] state[2] state[3] + block[3]

theorem full_path_fourth_input_difference (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    fourthStepInput (Cryptopals.MD4WordEncoding55.differentialBlock block) =
      fourthStepInput block + 0x00000040 := by
  obtain ⟨h0, _, _, _⟩ := full_path_fourth_state_differences block path
  have choice := full_path_fourth_choice_difference block path
  dsimp only at choice
  have disjoint : (Cryptopals.MD4ModificationCore.choose
      (traceAt block 3)[1] (traceAt block 3)[2] (traceAt block 3)[3]) &&&
      (0x00000040 : Word) = 0 := by
    change (Cryptopals.MD4ModificationCore.choose
      (traceAt block 3)[1] (traceAt block 3)[2] (traceAt block 3)[3]) &&&
      BitVec.twoPow 32 6 = 0
    rw [BitVec.and_twoPow, full_path_fourth_choice_bit_six_clear block path]
    rfl
  simp only [fourthStepInput]
  rw [h0, choice, ← Cryptopals.MD4C6Bit32Correction55.add_disjoint_eq_xor
    _ _ disjoint, wang_word_three_unchanged]
  simp only [BitVec.add_assoc]
  rw [BitVec.add_comm (0x00000040 : Word) block[3]]

private theorem fourth_step_from_state (state : Cryptopals.MD4.State)
    (block : WordBlock) :
    (Cryptopals.MD4.roundStep state 0 3 block)[1] =
      (state[0] + Cryptopals.MD4ModificationCore.choose
        state[1] state[2] state[3] + block[3]).rotateLeft 19 := by
  simp only [Cryptopals.MD4.roundStep, Vector.getElem_mk]
  simp only [Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift,
    ite_true]
  change (state[0] +
      (state[1] &&& state[2] ||| ~~~state[1] &&& state[3]) +
      block.toList.getD 3 0 + 0).rotateLeft 19 =
    (state[0] + Cryptopals.MD4ModificationCore.choose
      state[1] state[2] state[3] + block[3]).rotateLeft 19
  rw [List.getD_eq_getElem block.toList 0 (by simp)]
  rw [Vector.getElem_toList]
  simp only [add_zero, Cryptopals.MD4ModificationCore.choose]

theorem fourth_step_word_is_rotated_input (block : WordBlock) :
    Cryptopals.MD4Path55.stepWord block 3 =
      (fourthStepInput block).rotateLeft 19 := by
  rw [step_word_eq_trace_at block 3 (by decide), trace_at_succ]
  exact fourth_step_from_state (traceAt block 3) block

theorem full_path_sets_b1_bit_25_clear (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 3).getLsbD 25 = false := by
  have selected := (List.all_eq_true.mp path)
    (⟨3, 25, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.firstConditions0])
  simpa [Cryptopals.MD4Path55.holds] using selected

theorem full_path_fourth_input_bit_six_clear (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (fourthStepInput block).getLsbD 6 = false := by
  have bit25 := full_path_sets_b1_bit_25_clear block path
  rw [fourth_step_word_is_rotated_input] at bit25
  rw [BitVec.getLsbD_rotateLeft] at bit25
  simpa using bit25

theorem rotateLeft_xor_19 (x y : Word) :
    (x ^^^ y).rotateLeft 19 = x.rotateLeft 19 ^^^ y.rotateLeft 19 := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index within
  simp [BitVec.getLsbD_rotateLeft, BitVec.getLsbD_xor,
    Bool.and_xor_distrib_left]
  by_cases low : index < 19 <;> simp [low, within]

theorem full_path_fourth_output_toggle (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 3 =
      Cryptopals.MD4Path55.stepWord block 3 ^^^ 0x02000000 := by
  rw [fourth_step_word_is_rotated_input,
    fourth_step_word_is_rotated_input block,
    full_path_fourth_input_difference block path,
    ← Cryptopals.MD4WangFirstDifference55.bit_six_clear_turns_toggle_into_add
      _ (full_path_fourth_input_bit_six_clear block path),
    rotateLeft_xor_19]
  congr 1

/-- Wang Table 5, step 4: the b1 output receives exactly +2^25. -/
theorem full_path_fourth_positive_difference (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 3 =
      Cryptopals.MD4Path55.stepWord block 3 + 0x02000000 := by
  rw [full_path_fourth_output_toggle block path]
  have disjoint : (Cryptopals.MD4Path55.stepWord block 3) &&&
      (0x02000000 : Word) = 0 := by
    change (Cryptopals.MD4Path55.stepWord block 3) &&&
      BitVec.twoPow 32 25 = 0
    rw [BitVec.and_twoPow, full_path_sets_b1_bit_25_clear block path]
    rfl
  exact (Cryptopals.MD4C6Bit32Correction55.add_disjoint_eq_xor
    _ _ disjoint).symm

end Cryptopals.MD4WangFourthDifference55
