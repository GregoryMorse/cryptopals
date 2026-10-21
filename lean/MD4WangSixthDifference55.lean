import MD4WangFifthDifference55

set_option autoImplicit false

namespace Cryptopals.MD4WangSixthDifference55

open Cryptopals.MD4TailTrace55
open Cryptopals.MD4WangFifthDifference55

abbrev Word := BitVec 32
abbrev WordBlock := Cryptopals.MD4WordEncoding55.WordBlock

/-- With an unchanged selector, a changed second input is hidden where the
    selector is zero, and a changed third input is hidden where it is one. -/
theorem choose_two_guarded_data_toggles (b c d secondMask thirdMask : Word)
    (secondHidden : b &&& secondMask = 0)
    (thirdHidden : b &&& thirdMask = thirdMask) :
    Cryptopals.MD4ModificationCore.choose
      b (c ^^^ secondMask) (d ^^^ thirdMask) =
    Cryptopals.MD4ModificationCore.choose b c d := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro i hi
  have hc := congrArg (fun word : Word => word.getLsbD i) secondHidden
  have hd := congrArg (fun word : Word => word.getLsbD i) thirdHidden
  simp only [BitVec.getLsbD_and] at hc hd
  simp only [Cryptopals.MD4ModificationCore.choose,
    BitVec.getLsbD_or, BitVec.getLsbD_and, BitVec.getLsbD_not,
    BitVec.getLsbD_xor]
  cases hsecond : secondMask.getLsbD i <;>
    cases hthird : thirdMask.getLsbD i <;>
    cases hb : b.getLsbD i <;>
    cases hc0 : c.getLsbD i <;>
    cases hd0 : d.getLsbD i <;> simp_all

theorem full_path_a2_bit_seven_set (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 4).getLsbD 7 = true := by
  have selected := (List.all_eq_true.mp path)
    (⟨4, 7, false, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.firstConditions0])
  change (((Cryptopals.MD4Path55.stepWord block 4).getLsbD 7 != false) = true)
    at selected
  simpa using selected

theorem full_path_a2_bit_ten_set (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 4).getLsbD 10 = true := by
  have selected := (List.all_eq_true.mp path)
    (⟨4, 10, false, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.firstConditions0])
  change (((Cryptopals.MD4Path55.stepWord block 4).getLsbD 10 != false) = true)
    at selected
  simpa using selected

theorem full_path_a2_bit_25_clear (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 4).getLsbD 25 = false := by
  have selected := (List.all_eq_true.mp path)
    (⟨4, 25, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.firstConditions0])
  simpa [Cryptopals.MD4Path55.holds] using selected

private theorem third_mask_shape (i : Nat) :
    (0x00000480 : Word).getLsbD i = (i = 7 || i = 10) := by
  have mask : (0x00000480 : Word) =
      BitVec.twoPow 32 7 ||| BitVec.twoPow 32 10 := by decide
  rw [mask, BitVec.getLsbD_or]
  simp [eq_comm]

theorem full_path_sixth_second_guard (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (traceAt block 5)[1] &&& (0x02000000 : Word) = 0 := by
  rw [← step_word_eq_trace_at block 4 (by decide)]
  change Cryptopals.MD4Path55.stepWord block 4 &&&
    BitVec.twoPow 32 25 = 0
  rw [BitVec.and_twoPow, full_path_a2_bit_25_clear block path]
  rfl

theorem full_path_sixth_third_guard (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (traceAt block 5)[1] &&& (0x00000480 : Word) = 0x00000480 := by
  rw [← step_word_eq_trace_at block 4 (by decide)]
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro i hi
  simp only [BitVec.getLsbD_and, third_mask_shape]
  by_cases seven : i = 7
  · subst i
    simpa using full_path_a2_bit_seven_set block path
  · by_cases ten : i = 10
    · subst i
      simpa using full_path_a2_bit_ten_set block path
    · simp [seven, ten]

theorem full_path_sixth_state_differences (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 5
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 5
    right[0] = left[0] ^^^ 0x00000040 ∧
    right[1] = left[1] ∧
    right[2] = left[2] ^^^ 0x02000000 ∧
    right[3] = left[3] ^^^ 0x00000480 := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ :=
    Cryptopals.MD4WangFifthDifference55.full_path_fifth_state_differences
      block path
  refine ⟨?_, ?_, ?_, ?_⟩
  · rw [trace_step_zero, trace_step_zero]
    exact h3
  · simpa only [step_word_eq_trace_at
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 4 (by decide),
      step_word_eq_trace_at block 4 (by decide)] using
      Cryptopals.MD4WangFifthDifference55.full_path_fifth_output_equal
        block path
  · rw [trace_step_two, trace_step_two]
    exact h1
  · rw [trace_step_three, trace_step_three]
    exact h2

theorem full_path_sixth_choice_unchanged (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 5
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 5
    Cryptopals.MD4ModificationCore.choose right[1] right[2] right[3] =
      Cryptopals.MD4ModificationCore.choose left[1] left[2] left[3] := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ := full_path_sixth_state_differences block path
  rw [h1, h2, h3]
  exact choose_two_guarded_data_toggles
    (traceAt block 5)[1] (traceAt block 5)[2] (traceAt block 5)[3]
    0x02000000 0x00000480
    (full_path_sixth_second_guard block path)
    (full_path_sixth_third_guard block path)

theorem sixth_state_zero_is_d1 (block : WordBlock) :
    (traceAt block 5)[0] = Cryptopals.MD4Path55.stepWord block 1 := by
  rw [trace_step_zero block 4, trace_step_three block 3,
    trace_step_two block 2]
  exact (step_word_eq_trace_at block 1 (by decide)).symm

theorem full_path_sixth_state_zero_bit_six_clear (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (traceAt block 5)[0].getLsbD 6 = false := by
  rw [sixth_state_zero_is_d1]
  exact Cryptopals.MD4WangFirstDifference55.full_path_sets_d1_bit_six_zero
    block path

theorem wang_word_five_unchanged (block : WordBlock) :
    (Cryptopals.MD4WordEncoding55.differentialBlock block)[5] =
      block[5] := by
  exact Cryptopals.MD4DifferentialSuffix55.wang_unchanged_word
    block 5 (by decide) (by decide) (by decide) (by decide)

private def sixthStepInput (block : WordBlock) : Word :=
  let state := traceAt block 5
  state[0] + Cryptopals.MD4ModificationCore.choose
    state[1] state[2] state[3] + block[5]

theorem full_path_sixth_input_difference (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    sixthStepInput (Cryptopals.MD4WordEncoding55.differentialBlock block) =
      sixthStepInput block + 0x00000040 := by
  obtain ⟨h0, _, _, _⟩ := full_path_sixth_state_differences block path
  have choice := full_path_sixth_choice_unchanged block path
  dsimp only at choice
  simp only [sixthStepInput]
  rw [h0, choice, wang_word_five_unchanged,
    Cryptopals.MD4WangFirstDifference55.bit_six_clear_turns_toggle_into_add
      _ (full_path_sixth_state_zero_bit_six_clear block path)]
  abel

private theorem sixth_step_from_state (state : Cryptopals.MD4.State)
    (block : WordBlock) :
    (Cryptopals.MD4.roundStep state 0 5 block)[1] =
      (state[0] + Cryptopals.MD4ModificationCore.choose
        state[1] state[2] state[3] + block[5]).rotateLeft 7 := by
  simp only [Cryptopals.MD4.roundStep, Vector.getElem_mk]
  simp only [Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift,
    ite_true]
  change (state[0] +
      (state[1] &&& state[2] ||| ~~~state[1] &&& state[3]) +
      block.toList.getD 5 0 + 0).rotateLeft 7 =
    (state[0] + Cryptopals.MD4ModificationCore.choose
      state[1] state[2] state[3] + block[5]).rotateLeft 7
  rw [List.getD_eq_getElem block.toList 0 (by simp)]
  rw [Vector.getElem_toList]
  simp only [add_zero, Cryptopals.MD4ModificationCore.choose]

theorem sixth_step_word_is_rotated_input (block : WordBlock) :
    Cryptopals.MD4Path55.stepWord block 5 =
      (sixthStepInput block).rotateLeft 7 := by
  rw [step_word_eq_trace_at block 5 (by decide), trace_at_succ]
  exact sixth_step_from_state (traceAt block 5) block

theorem full_path_sets_d2_bit_13_clear (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 5).getLsbD 13 = false := by
  have selected := (List.all_eq_true.mp path)
    (⟨5, 13, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.firstConditions1])
  simpa [Cryptopals.MD4Path55.holds] using selected

theorem full_path_sixth_input_bit_six_clear (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (sixthStepInput block).getLsbD 6 = false := by
  have bit13 := full_path_sets_d2_bit_13_clear block path
  rw [sixth_step_word_is_rotated_input] at bit13
  rw [BitVec.getLsbD_rotateLeft] at bit13
  simpa using bit13

private theorem rotateLeft_xor_7 (x y : Word) :
    (x ^^^ y).rotateLeft 7 = x.rotateLeft 7 ^^^ y.rotateLeft 7 := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index within
  simp [BitVec.getLsbD_rotateLeft, BitVec.getLsbD_xor,
    Bool.and_xor_distrib_left]
  by_cases low : index < 7 <;> simp [low, within]

theorem full_path_sixth_output_toggle (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 5 =
      Cryptopals.MD4Path55.stepWord block 5 ^^^ 0x00002000 := by
  rw [sixth_step_word_is_rotated_input,
    sixth_step_word_is_rotated_input block,
    full_path_sixth_input_difference block path,
    ← Cryptopals.MD4WangFirstDifference55.bit_six_clear_turns_toggle_into_add
      _ (full_path_sixth_input_bit_six_clear block path),
    rotateLeft_xor_7]
  congr 1

/-- Wang Table 5, step 6: the d2 output receives exactly +2^13. -/
theorem full_path_sixth_positive_difference (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 5 =
      Cryptopals.MD4Path55.stepWord block 5 + 0x00002000 := by
  rw [full_path_sixth_output_toggle block path]
  have disjoint : (Cryptopals.MD4Path55.stepWord block 5) &&&
      (0x00002000 : Word) = 0 := by
    change (Cryptopals.MD4Path55.stepWord block 5) &&&
      BitVec.twoPow 32 13 = 0
    rw [BitVec.and_twoPow, full_path_sets_d2_bit_13_clear block path]
    rfl
  exact (Cryptopals.MD4C6Bit32Correction55.add_disjoint_eq_xor
    _ _ disjoint).symm

end Cryptopals.MD4WangSixthDifference55
