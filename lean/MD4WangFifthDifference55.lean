import MD4WangFourthDifference55

set_option autoImplicit false

namespace Cryptopals.MD4WangFifthDifference55

open Cryptopals.MD4TailTrace55
open Cryptopals.MD4WangFourthDifference55

abbrev Word := BitVec 32
abbrev WordBlock := Cryptopals.MD4WordEncoding55.WordBlock

/-- Changes to all three inputs of MD4's choose function can cancel when
    the selector mask sees equal data and the two data masks are shielded. -/
theorem choose_three_guarded_toggles (b c d selectorMask secondMask thirdMask : Word)
    (sameData : c &&& selectorMask = d &&& selectorMask)
    (secondHidden : b &&& secondMask = 0)
    (thirdHidden : b &&& thirdMask = thirdMask)
    (selectorSecond : selectorMask &&& secondMask = 0)
    (selectorThird : selectorMask &&& thirdMask = 0) :
    Cryptopals.MD4ModificationCore.choose
      (b ^^^ selectorMask) (c ^^^ secondMask) (d ^^^ thirdMask) =
    Cryptopals.MD4ModificationCore.choose b c d := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro i hi
  have hs := congrArg (fun word : Word => word.getLsbD i) sameData
  have hc := congrArg (fun word : Word => word.getLsbD i) secondHidden
  have hd := congrArg (fun word : Word => word.getLsbD i) thirdHidden
  have hsc := congrArg (fun word : Word => word.getLsbD i) selectorSecond
  have hsd := congrArg (fun word : Word => word.getLsbD i) selectorThird
  simp only [BitVec.getLsbD_and] at hs hc hd hsc hsd
  simp only [Cryptopals.MD4ModificationCore.choose,
    BitVec.getLsbD_or, BitVec.getLsbD_and, BitVec.getLsbD_not,
    BitVec.getLsbD_xor]
  cases hsel : selectorMask.getLsbD i <;>
    cases hsecond : secondMask.getLsbD i <;>
    cases hthird : thirdMask.getLsbD i <;>
    cases hb : b.getLsbD i <;>
    cases hc0 : c.getLsbD i <;>
    cases hd0 : d.getLsbD i <;> simp_all

private theorem second_mask_shape (i : Nat) :
    (0x00000480 : Word).getLsbD i = (i = 7 || i = 10) := by
  have mask : (0x00000480 : Word) =
      BitVec.twoPow 32 7 ||| BitVec.twoPow 32 10 := by decide
  rw [mask, BitVec.getLsbD_or]
  simp [eq_comm]

private theorem fifth_state_words (block : WordBlock) :
    (traceAt block 4)[1] = Cryptopals.MD4Path55.stepWord block 3 ∧
    (traceAt block 4)[2] = Cryptopals.MD4Path55.stepWord block 2 ∧
    (traceAt block 4)[3] = Cryptopals.MD4Path55.stepWord block 1 := by
  refine ⟨(step_word_eq_trace_at block 3 (by decide)).symm, ?_, ?_⟩
  · rw [trace_step_two block 3]
    exact (step_word_eq_trace_at block 2 (by decide)).symm
  · rw [trace_step_three block 3, trace_step_two block 2]
    exact (step_word_eq_trace_at block 1 (by decide)).symm

theorem full_path_c1_matches_d1_bit_25 (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 2).getLsbD 25 =
      (Cryptopals.MD4Path55.stepWord block 1).getLsbD 25 := by
  have selected := (List.all_eq_true.mp path)
    (⟨2, 25, true, 1, 25⟩ : Cryptopals.MD4Path55.BitCondition)
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.firstConditions0])
  change (((Cryptopals.MD4Path55.stepWord block 2).getLsbD 25 ==
    (Cryptopals.MD4Path55.stepWord block 1).getLsbD 25) = true) at selected
  simpa using selected

theorem full_path_b1_bit_six_set (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 3).getLsbD 6 = true := by
  have selected := (List.all_eq_true.mp path)
    (⟨3, 6, false, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.firstConditions0])
  change (((Cryptopals.MD4Path55.stepWord block 3).getLsbD 6 != false) = true)
    at selected
  simpa using selected

theorem full_path_b1_bit_seven_clear (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 3).getLsbD 7 = false := by
  have selected := (List.all_eq_true.mp path)
    (⟨3, 7, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.firstConditions0])
  simpa [Cryptopals.MD4Path55.holds] using selected

theorem full_path_b1_bit_ten_clear (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 3).getLsbD 10 = false := by
  have selected := (List.all_eq_true.mp path)
    (⟨3, 10, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.firstConditions0])
  simpa [Cryptopals.MD4Path55.holds] using selected

theorem full_path_fifth_selector_guard (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (traceAt block 4)[2] &&& (0x02000000 : Word) =
      (traceAt block 4)[3] &&& (0x02000000 : Word) := by
  obtain ⟨_, c1, d1⟩ := fifth_state_words block
  rw [c1, d1]
  change Cryptopals.MD4Path55.stepWord block 2 &&&
      BitVec.twoPow 32 25 =
    Cryptopals.MD4Path55.stepWord block 1 &&&
      BitVec.twoPow 32 25
  rw [BitVec.and_twoPow, BitVec.and_twoPow,
    full_path_c1_matches_d1_bit_25 block path]

theorem full_path_fifth_second_guard (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (traceAt block 4)[1] &&& (0x00000480 : Word) = 0 := by
  obtain ⟨b1, _, _⟩ := fifth_state_words block
  rw [b1]
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro i hi
  simp only [BitVec.getLsbD_and, second_mask_shape]
  by_cases seven : i = 7
  · subst i
    simpa using full_path_b1_bit_seven_clear block path
  · by_cases ten : i = 10
    · subst i
      simpa using full_path_b1_bit_ten_clear block path
    · simp [seven, ten]

theorem full_path_fifth_third_guard (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (traceAt block 4)[1] &&& (0x00000040 : Word) = 0x00000040 := by
  obtain ⟨b1, _, _⟩ := fifth_state_words block
  rw [b1]
  change Cryptopals.MD4Path55.stepWord block 3 &&&
    BitVec.twoPow 32 6 = BitVec.twoPow 32 6
  rw [BitVec.and_twoPow, full_path_b1_bit_six_set block path]
  rfl

theorem full_path_fifth_state_differences (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 4
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 4
    right[0] = left[0] ∧
    right[1] = left[1] ^^^ 0x02000000 ∧
    right[2] = left[2] ^^^ 0x00000480 ∧
    right[3] = left[3] ^^^ 0x00000040 := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ :=
    Cryptopals.MD4WangFourthDifference55.full_path_fourth_state_differences
      block path
  refine ⟨?_, ?_, ?_, ?_⟩
  · rw [trace_step_zero, trace_step_zero]
    exact h3
  · simpa only [step_word_eq_trace_at
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 3 (by decide),
      step_word_eq_trace_at block 3 (by decide)] using
      Cryptopals.MD4WangFourthDifference55.full_path_fourth_output_toggle
        block path
  · rw [trace_step_two, trace_step_two]
    exact h1
  · rw [trace_step_three, trace_step_three]
    exact h2

theorem full_path_fifth_choice_unchanged (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 4
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 4
    Cryptopals.MD4ModificationCore.choose right[1] right[2] right[3] =
      Cryptopals.MD4ModificationCore.choose left[1] left[2] left[3] := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ := full_path_fifth_state_differences block path
  rw [h1, h2, h3]
  exact choose_three_guarded_toggles
    (traceAt block 4)[1] (traceAt block 4)[2] (traceAt block 4)[3]
    0x02000000 0x00000480 0x00000040
    (full_path_fifth_selector_guard block path)
    (full_path_fifth_second_guard block path)
    (full_path_fifth_third_guard block path) (by decide) (by decide)

theorem wang_word_four_unchanged (block : WordBlock) :
    (Cryptopals.MD4WordEncoding55.differentialBlock block)[4] =
      block[4] := by
  exact Cryptopals.MD4DifferentialSuffix55.wang_unchanged_word
    block 4 (by decide) (by decide) (by decide) (by decide)

private def fifthStepInput (block : WordBlock) : Word :=
  let state := traceAt block 4
  state[0] + Cryptopals.MD4ModificationCore.choose
    state[1] state[2] state[3] + block[4]

private theorem fifth_step_from_state (state : Cryptopals.MD4.State)
    (block : WordBlock) :
    (Cryptopals.MD4.roundStep state 0 4 block)[1] =
      (state[0] + Cryptopals.MD4ModificationCore.choose
        state[1] state[2] state[3] + block[4]).rotateLeft 3 := by
  simp only [Cryptopals.MD4.roundStep, Vector.getElem_mk]
  simp only [Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift,
    ite_true]
  change (state[0] +
      (state[1] &&& state[2] ||| ~~~state[1] &&& state[3]) +
      block.toList.getD 4 0 + 0).rotateLeft 3 =
    (state[0] + Cryptopals.MD4ModificationCore.choose
      state[1] state[2] state[3] + block[4]).rotateLeft 3
  rw [List.getD_eq_getElem block.toList 0 (by simp)]
  rw [Vector.getElem_toList]
  simp only [add_zero, Cryptopals.MD4ModificationCore.choose]

theorem fifth_step_word_is_rotated_input (block : WordBlock) :
    Cryptopals.MD4Path55.stepWord block 4 =
      (fifthStepInput block).rotateLeft 3 := by
  rw [step_word_eq_trace_at block 4 (by decide), trace_at_succ]
  exact fifth_step_from_state (traceAt block 4) block

theorem full_path_fifth_input_equal (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    fifthStepInput (Cryptopals.MD4WordEncoding55.differentialBlock block) =
      fifthStepInput block := by
  obtain ⟨h0, _, _, _⟩ := full_path_fifth_state_differences block path
  have choice := full_path_fifth_choice_unchanged block path
  dsimp only at choice
  simp only [fifthStepInput]
  rw [h0, choice, wang_word_four_unchanged]

/-- Wang Table 5, step 5: the paired a2 outputs rejoin exactly. -/
theorem full_path_fifth_output_equal (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 4 =
      Cryptopals.MD4Path55.stepWord block 4 := by
  rw [fifth_step_word_is_rotated_input,
    fifth_step_word_is_rotated_input block,
    full_path_fifth_input_equal block path]

end Cryptopals.MD4WangFifthDifference55
