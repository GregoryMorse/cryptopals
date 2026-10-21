import MD4WangSeventhDifference55

set_option autoImplicit false

namespace Cryptopals.MD4WangEighthDifference55

open Cryptopals.MD4TailTrace55
open Cryptopals.MD4WangSeventhDifference55

abbrev Word := BitVec 32
abbrev WordBlock := Cryptopals.MD4WordEncoding55.WordBlock

private theorem first_mask_shape (i : Nat) :
    (0x003c0000 : Word).getLsbD i =
      (i = 18 || i = 19 || i = 20 || i = 21) := by
  have mask : (0x003c0000 : Word) =
      BitVec.twoPow 32 18 ||| BitVec.twoPow 32 19 |||
      BitVec.twoPow 32 20 ||| BitVec.twoPow 32 21 := by decide
  rw [mask]
  simp only [BitVec.getLsbD_or, BitVec.getLsbD_twoPow]
  simp [eq_comm, Bool.or_assoc]

private theorem eighth_state_words (block : WordBlock) :
    (traceAt block 7)[1] = Cryptopals.MD4Path55.stepWord block 6 ∧
    (traceAt block 7)[2] = Cryptopals.MD4Path55.stepWord block 5 ∧
    (traceAt block 7)[3] = Cryptopals.MD4Path55.stepWord block 4 := by
  refine ⟨(step_word_eq_trace_at block 6 (by decide)).symm, ?_, ?_⟩
  · rw [trace_step_two block 6]
    exact (step_word_eq_trace_at block 5 (by decide)).symm
  · rw [trace_step_three block 6, trace_step_two block 5]
    exact (step_word_eq_trace_at block 4 (by decide)).symm

theorem full_path_d2_matches_a2_high_bits (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 5).getLsbD 18 =
        (Cryptopals.MD4Path55.stepWord block 4).getLsbD 18 ∧
    (Cryptopals.MD4Path55.stepWord block 5).getLsbD 19 =
        (Cryptopals.MD4Path55.stepWord block 4).getLsbD 19 ∧
    (Cryptopals.MD4Path55.stepWord block 5).getLsbD 20 =
        (Cryptopals.MD4Path55.stepWord block 4).getLsbD 20 ∧
    (Cryptopals.MD4Path55.stepWord block 5).getLsbD 21 =
        (Cryptopals.MD4Path55.stepWord block 4).getLsbD 21 := by
  have h18 := (List.all_eq_true.mp path)
    (⟨5, 18, true, 4, 18⟩ : Cryptopals.MD4Path55.BitCondition)
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.firstConditions1])
  have h19 := (List.all_eq_true.mp path)
    (⟨5, 19, true, 4, 19⟩ : Cryptopals.MD4Path55.BitCondition)
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.firstConditions1])
  have h20 := (List.all_eq_true.mp path)
    (⟨5, 20, true, 4, 20⟩ : Cryptopals.MD4Path55.BitCondition)
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.firstConditions1])
  have h21 := (List.all_eq_true.mp path)
    (⟨5, 21, true, 4, 21⟩ : Cryptopals.MD4Path55.BitCondition)
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.firstConditions1])
  exact ⟨by simpa [Cryptopals.MD4Path55.holds] using h18,
    by simpa [Cryptopals.MD4Path55.holds] using h19,
    by simpa [Cryptopals.MD4Path55.holds] using h20,
    by simpa [Cryptopals.MD4Path55.holds] using h21⟩

theorem full_path_eighth_selector_guard (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (traceAt block 7)[2] &&& (0x003c0000 : Word) =
      (traceAt block 7)[3] &&& (0x003c0000 : Word) := by
  obtain ⟨_, d2, a2⟩ := eighth_state_words block
  rw [d2, a2]
  obtain ⟨h18, h19, h20, h21⟩ :=
    full_path_d2_matches_a2_high_bits block path
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro i hi
  simp only [BitVec.getLsbD_and, first_mask_shape]
  by_cases e18 : i = 18
  · subst i
    simpa using h18
  · by_cases e19 : i = 19
    · subst i
      simpa using h19
    · by_cases e20 : i = 20
      · subst i
        simpa using h20
      · by_cases e21 : i = 21
        · subst i
          simpa using h21
        · simp [e18, e19, e20, e21]

theorem full_path_c2_bit_13_clear (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 6).getLsbD 13 = false := by
  have selected := (List.all_eq_true.mp path)
    (⟨6, 13, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.firstConditions1])
  simpa [Cryptopals.MD4Path55.holds] using selected

theorem full_path_eighth_second_guard (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (traceAt block 7)[1] &&& (0x00002000 : Word) = 0 := by
  obtain ⟨c2, _, _⟩ := eighth_state_words block
  rw [c2]
  change Cryptopals.MD4Path55.stepWord block 6 &&&
    BitVec.twoPow 32 13 = 0
  rw [BitVec.and_twoPow, full_path_c2_bit_13_clear block path]
  rfl

theorem full_path_eighth_state_differences (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 7
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 7
    right[0] = left[0] ^^^ 0x02000000 ∧
    right[1] = left[1] ^^^ 0x003c0000 ∧
    right[2] = left[2] ^^^ 0x00002000 ∧
    right[3] = left[3] := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ :=
    Cryptopals.MD4WangSeventhDifference55.full_path_seventh_state_differences
      block path
  refine ⟨?_, ?_, ?_, ?_⟩
  · rw [trace_step_zero, trace_step_zero]
    exact h3
  · simpa only [step_word_eq_trace_at
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 6 (by decide),
      step_word_eq_trace_at block 6 (by decide)] using
      Cryptopals.MD4WangSeventhDifference55.full_path_seventh_output_toggle
        block path
  · rw [trace_step_two, trace_step_two]
    exact h1
  · rw [trace_step_three, trace_step_three]
    exact h2

theorem full_path_eighth_choice_unchanged (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 7
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 7
    Cryptopals.MD4ModificationCore.choose right[1] right[2] right[3] =
      Cryptopals.MD4ModificationCore.choose left[1] left[2] left[3] := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ := full_path_eighth_state_differences block path
  rw [h1, h2, h3]
  have guarded :=
    Cryptopals.MD4WangFifthDifference55.choose_three_guarded_toggles
      (traceAt block 7)[1] (traceAt block 7)[2] (traceAt block 7)[3]
      0x003c0000 0x00002000 0
      (full_path_eighth_selector_guard block path)
      (full_path_eighth_second_guard block path)
      (by simp) (by decide) (by decide)
  have zero : (traceAt block 7)[3] ^^^ (0 : Word) =
      (traceAt block 7)[3] := BitVec.xor_zero
  rw [zero] at guarded
  exact guarded

theorem eighth_state_zero_is_b1 (block : WordBlock) :
    (traceAt block 7)[0] = Cryptopals.MD4Path55.stepWord block 3 := by
  rw [trace_step_zero block 6, trace_step_three block 5,
    trace_step_two block 4]
  exact (step_word_eq_trace_at block 3 (by decide)).symm

theorem full_path_eighth_state_zero_bit_25_clear (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (traceAt block 7)[0].getLsbD 25 = false := by
  rw [eighth_state_zero_is_b1]
  exact Cryptopals.MD4WangFourthDifference55.full_path_sets_b1_bit_25_clear
    block path

theorem wang_word_seven_unchanged (block : WordBlock) :
    (Cryptopals.MD4WordEncoding55.differentialBlock block)[7] =
      block[7] := by
  exact Cryptopals.MD4DifferentialSuffix55.wang_unchanged_word
    block 7 (by decide) (by decide) (by decide) (by decide)

private def eighthStepInput (block : WordBlock) : Word :=
  let state := traceAt block 7
  state[0] + Cryptopals.MD4ModificationCore.choose
    state[1] state[2] state[3] + block[7]

theorem full_path_eighth_input_difference (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    eighthStepInput (Cryptopals.MD4WordEncoding55.differentialBlock block) =
      eighthStepInput block + 0x02000000 := by
  obtain ⟨h0, _, _, _⟩ := full_path_eighth_state_differences block path
  have choice := full_path_eighth_choice_unchanged block path
  dsimp only at choice
  have disjoint : (traceAt block 7)[0] &&& (0x02000000 : Word) = 0 := by
    change (traceAt block 7)[0] &&& BitVec.twoPow 32 25 = 0
    rw [BitVec.and_twoPow, full_path_eighth_state_zero_bit_25_clear block path]
    rfl
  simp only [eighthStepInput]
  rw [h0, choice, wang_word_seven_unchanged,
    ← Cryptopals.MD4C6Bit32Correction55.add_disjoint_eq_xor _ _ disjoint]
  abel

private theorem eighth_step_from_state (state : Cryptopals.MD4.State)
    (block : WordBlock) :
    (Cryptopals.MD4.roundStep state 0 7 block)[1] =
      (state[0] + Cryptopals.MD4ModificationCore.choose
        state[1] state[2] state[3] + block[7]).rotateLeft 19 := by
  simp only [Cryptopals.MD4.roundStep, Vector.getElem_mk]
  simp only [Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift,
    ite_true]
  change (state[0] +
      (state[1] &&& state[2] ||| ~~~state[1] &&& state[3]) +
      block.toList.getD 7 0 + 0).rotateLeft 19 =
    (state[0] + Cryptopals.MD4ModificationCore.choose
      state[1] state[2] state[3] + block[7]).rotateLeft 19
  rw [List.getD_eq_getElem block.toList 0 (by simp)]
  rw [Vector.getElem_toList]
  simp only [add_zero, Cryptopals.MD4ModificationCore.choose]

theorem eighth_step_word_is_rotated_input (block : WordBlock) :
    Cryptopals.MD4Path55.stepWord block 7 =
      (eighthStepInput block).rotateLeft 19 := by
  rw [step_word_eq_trace_at block 7 (by decide), trace_at_succ]
  exact eighth_step_from_state (traceAt block 7) block

theorem full_path_b2_carry_bits (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 7).getLsbD 12 = true ∧
    (Cryptopals.MD4Path55.stepWord block 7).getLsbD 13 = true ∧
    (Cryptopals.MD4Path55.stepWord block 7).getLsbD 14 = false := by
  have h12 := (List.all_eq_true.mp path)
    (⟨7, 12, false, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.firstConditions1])
  have h13 := (List.all_eq_true.mp path)
    (⟨7, 13, false, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.firstConditions1])
  have h14 := (List.all_eq_true.mp path)
    (⟨7, 14, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.firstConditions1])
  have bit12 : (Cryptopals.MD4Path55.stepWord block 7).getLsbD 12 = true := by
    change ((Cryptopals.MD4Path55.stepWord block 7).getLsbD 12 != false) = true
      at h12
    simpa using h12
  have bit13 : (Cryptopals.MD4Path55.stepWord block 7).getLsbD 13 = true := by
    change ((Cryptopals.MD4Path55.stepWord block 7).getLsbD 13 != false) = true
      at h13
    simpa using h13
  exact ⟨bit12, bit13, by simpa [Cryptopals.MD4Path55.holds] using h14⟩

theorem full_path_eighth_input_carry_bits (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (eighthStepInput block).getLsbD 25 = true ∧
    (eighthStepInput block).getLsbD 26 = true ∧
    (eighthStepInput block).getLsbD 27 = false := by
  obtain ⟨h12, h13, h14⟩ := full_path_b2_carry_bits block path
  rw [eighth_step_word_is_rotated_input,
    BitVec.getLsbD_rotateLeft] at h12 h13 h14
  simpa using And.intro h12 (And.intro h13 h14)

theorem carry_toggles_25_to_27 (word : Word)
    (bit25 : word.getLsbD 25 = true)
    (bit26 : word.getLsbD 26 = true)
    (bit27 : word.getLsbD 27 = false) :
    word + 0x02000000 = word ^^^ 0x0e000000 := by
  have subtract25 : word - 0x02000000 = word ^^^ 0x02000000 := by
    change word - ((1 : Word) <<< (25 : BitVec 5).toNat) =
      word ^^^ ((1 : Word) <<< (25 : BitVec 5).toNat)
    exact Cryptopals.MD4WangSeventhDifference55.subtract_onehot_eq_xor_of_set
      word 25 bit25
  have still26 : (word ^^^ (0x02000000 : Word)).getLsbD 26 = true := by
    rw [BitVec.getLsbD_xor]
    simp [bit26]
  have subtract26 : (word ^^^ 0x02000000) - 0x04000000 =
      (word ^^^ 0x02000000) ^^^ 0x04000000 := by
    change (word ^^^ 0x02000000) -
        ((1 : Word) <<< (26 : BitVec 5).toNat) =
      (word ^^^ 0x02000000) ^^^
        ((1 : Word) <<< (26 : BitVec 5).toNat)
    exact Cryptopals.MD4WangSeventhDifference55.subtract_onehot_eq_xor_of_set
      _ 26 still26
  have clear27 : ((word ^^^ (0x02000000 : Word)) ^^^
      (0x04000000 : Word)).getLsbD 27 = false := by
    simp only [BitVec.getLsbD_xor]
    simpa [bit27]
  have add27 : ((word ^^^ 0x02000000) ^^^ 0x04000000) + 0x08000000 =
      ((word ^^^ 0x02000000) ^^^ 0x04000000) ^^^ 0x08000000 := by
    change ((word ^^^ 0x02000000) ^^^ 0x04000000) +
      BitVec.twoPow 32 27 =
      ((word ^^^ 0x02000000) ^^^ 0x04000000) ^^^
        BitVec.twoPow 32 27
    exact Cryptopals.MD4WangSeventhDifference55.add_onehot_eq_xor_of_clear
      _ 27 clear27
  calc
    word + 0x02000000 =
        (word - 0x02000000) - 0x04000000 + 0x08000000 := by abel
    _ = ((word ^^^ 0x02000000) ^^^ 0x04000000) +
        0x08000000 := by rw [subtract25, subtract26]
    _ = ((word ^^^ 0x02000000) ^^^ 0x04000000) ^^^
        0x08000000 := add27
    _ = word ^^^ 0x0e000000 := by
      rw [BitVec.xor_assoc, BitVec.xor_assoc]
      congr 1

theorem full_path_eighth_output_toggle (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 7 =
      Cryptopals.MD4Path55.stepWord block 7 ^^^ 0x00007000 := by
  obtain ⟨bit25, bit26, bit27⟩ :=
    full_path_eighth_input_carry_bits block path
  rw [eighth_step_word_is_rotated_input,
    eighth_step_word_is_rotated_input block,
    full_path_eighth_input_difference block path,
    carry_toggles_25_to_27 (eighthStepInput block) bit25 bit26 bit27,
    Cryptopals.MD4WangFourthDifference55.rotateLeft_xor_19]
  congr 1

theorem carry_toggles_12_to_14 (word : Word)
    (bit12 : word.getLsbD 12 = true)
    (bit13 : word.getLsbD 13 = true)
    (bit14 : word.getLsbD 14 = false) :
    word + 0x00001000 = word ^^^ 0x00007000 := by
  have subtract12 : word - 0x00001000 = word ^^^ 0x00001000 := by
    change word - ((1 : Word) <<< (12 : BitVec 5).toNat) =
      word ^^^ ((1 : Word) <<< (12 : BitVec 5).toNat)
    exact Cryptopals.MD4WangSeventhDifference55.subtract_onehot_eq_xor_of_set
      word 12 bit12
  have still13 : (word ^^^ (0x00001000 : Word)).getLsbD 13 = true := by
    rw [BitVec.getLsbD_xor]
    simp [bit13]
  have subtract13 : (word ^^^ 0x00001000) - 0x00002000 =
      (word ^^^ 0x00001000) ^^^ 0x00002000 := by
    change (word ^^^ 0x00001000) -
        ((1 : Word) <<< (13 : BitVec 5).toNat) =
      (word ^^^ 0x00001000) ^^^
        ((1 : Word) <<< (13 : BitVec 5).toNat)
    exact Cryptopals.MD4WangSeventhDifference55.subtract_onehot_eq_xor_of_set
      _ 13 still13
  have clear14 : ((word ^^^ (0x00001000 : Word)) ^^^
      (0x00002000 : Word)).getLsbD 14 = false := by
    simp only [BitVec.getLsbD_xor]
    simpa [bit14]
  have add14 : ((word ^^^ 0x00001000) ^^^ 0x00002000) + 0x00004000 =
      ((word ^^^ 0x00001000) ^^^ 0x00002000) ^^^ 0x00004000 := by
    change ((word ^^^ 0x00001000) ^^^ 0x00002000) +
      BitVec.twoPow 32 14 =
      ((word ^^^ 0x00001000) ^^^ 0x00002000) ^^^
        BitVec.twoPow 32 14
    exact Cryptopals.MD4WangSeventhDifference55.add_onehot_eq_xor_of_clear
      _ 14 clear14
  calc
    word + 0x00001000 =
        (word - 0x00001000) - 0x00002000 + 0x00004000 := by abel
    _ = ((word ^^^ 0x00001000) ^^^ 0x00002000) +
        0x00004000 := by rw [subtract12, subtract13]
    _ = ((word ^^^ 0x00001000) ^^^ 0x00002000) ^^^
        0x00004000 := add14
    _ = word ^^^ 0x00007000 := by
      rw [BitVec.xor_assoc, BitVec.xor_assoc]
      congr 1

/-- Wang Table 5, step 8: a carry through b2 bits 12 and 13 gives +2^12. -/
theorem full_path_eighth_positive_difference (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 7 =
      Cryptopals.MD4Path55.stepWord block 7 + 0x00001000 := by
  rw [full_path_eighth_output_toggle block path]
  obtain ⟨bit12, bit13, bit14⟩ := full_path_b2_carry_bits block path
  exact (carry_toggles_12_to_14 (Cryptopals.MD4Path55.stepWord block 7)
    bit12 bit13 bit14).symm

end Cryptopals.MD4WangEighthDifference55
