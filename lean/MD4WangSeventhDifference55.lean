import MD4WangSixthDifference55

set_option autoImplicit false

namespace Cryptopals.MD4WangSeventhDifference55

open Cryptopals.MD4TailTrace55
open Cryptopals.MD4WangSixthDifference55

abbrev Word := BitVec 32
abbrev WordBlock := Cryptopals.MD4WordEncoding55.WordBlock

theorem full_path_a2_matches_b1_bit_13 (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 4).getLsbD 13 =
      (Cryptopals.MD4Path55.stepWord block 3).getLsbD 13 := by
  have selected := (List.all_eq_true.mp path)
    (⟨4, 13, true, 3, 13⟩ : Cryptopals.MD4Path55.BitCondition)
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.firstConditions0])
  change (((Cryptopals.MD4Path55.stepWord block 4).getLsbD 13 ==
    (Cryptopals.MD4Path55.stepWord block 3).getLsbD 13) = true) at selected
  simpa using selected

theorem full_path_d2_bit_25_set (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 5).getLsbD 25 = true := by
  have selected := (List.all_eq_true.mp path)
    (⟨5, 25, false, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.firstConditions1])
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
    (path : Cryptopals.MD4Path55.allConditions.all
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
    full_path_a2_matches_b1_bit_13 block path]

theorem full_path_seventh_third_guard (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (traceAt block 6)[1] &&& (0x02000000 : Word) = 0x02000000 := by
  obtain ⟨d2, _, _⟩ := seventh_state_words block
  rw [d2]
  change Cryptopals.MD4Path55.stepWord block 5 &&&
    BitVec.twoPow 32 25 = BitVec.twoPow 32 25
  rw [BitVec.and_twoPow, full_path_d2_bit_25_set block path]
  rfl

theorem full_path_seventh_state_differences (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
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
    Cryptopals.MD4WangSixthDifference55.full_path_sixth_state_differences
      block path
  refine ⟨?_, ?_, ?_, ?_⟩
  · rw [trace_step_zero, trace_step_zero]
    exact h3
  · simpa only [step_word_eq_trace_at
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 5 (by decide),
      step_word_eq_trace_at block 5 (by decide)] using
      Cryptopals.MD4WangSixthDifference55.full_path_sixth_output_toggle
        block path
  · rw [trace_step_two, trace_step_two]
    exact h1
  · rw [trace_step_three, trace_step_three]
    exact h2

theorem full_path_seventh_choice_unchanged (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 6
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 6
    Cryptopals.MD4ModificationCore.choose right[1] right[2] right[3] =
      Cryptopals.MD4ModificationCore.choose left[1] left[2] left[3] := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ := full_path_seventh_state_differences block path
  rw [h1, h2, h3]
  have guarded :=
    Cryptopals.MD4WangFifthDifference55.choose_three_guarded_toggles
      (traceAt block 6)[1] (traceAt block 6)[2] (traceAt block 6)[3]
      0x00002000 0 0x02000000
      (full_path_seventh_selector_guard block path)
      (by simp)
      (full_path_seventh_third_guard block path) (by decide) (by decide)
  have zero : (traceAt block 6)[2] ^^^ (0 : Word) =
      (traceAt block 6)[2] := BitVec.xor_zero
  rw [zero] at guarded
  exact guarded

theorem seventh_state_zero_is_c1 (block : WordBlock) :
    (traceAt block 6)[0] = Cryptopals.MD4Path55.stepWord block 2 := by
  rw [trace_step_zero block 5, trace_step_three block 4,
    trace_step_two block 3]
  exact (step_word_eq_trace_at block 2 (by decide)).symm

theorem full_path_seventh_state_zero_signed (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 6)[0] =
      (traceAt block 6)[0] - 0x00000080 + 0x00000400 := by
  obtain ⟨h0, _, _, _⟩ := full_path_seventh_state_differences block path
  rw [h0, seventh_state_zero_is_c1]
  exact Cryptopals.MD4WangThirdDifference55.two_bit_toggle_is_signed_difference
    (Cryptopals.MD4Path55.stepWord block 2)
    (Cryptopals.MD4WangThirdDifference55.full_path_sets_c1_bit_seven block path)
    (Cryptopals.MD4WangThirdDifference55.full_path_sets_c1_bit_ten block path)

theorem wang_word_six_unchanged (block : WordBlock) :
    (Cryptopals.MD4WordEncoding55.differentialBlock block)[6] =
      block[6] := by
  exact Cryptopals.MD4DifferentialSuffix55.wang_unchanged_word
    block 6 (by decide) (by decide) (by decide) (by decide)

private def seventhStepInput (block : WordBlock) : Word :=
  let state := traceAt block 6
  state[0] + Cryptopals.MD4ModificationCore.choose
    state[1] state[2] state[3] + block[6]

theorem full_path_seventh_input_signed_difference (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    seventhStepInput (Cryptopals.MD4WordEncoding55.differentialBlock block) =
      seventhStepInput block - 0x00000080 + 0x00000400 := by
  have h0 := full_path_seventh_state_zero_signed block path
  have choice := full_path_seventh_choice_unchanged block path
  dsimp only at choice
  simp only [seventhStepInput]
  rw [h0, choice, wang_word_six_unchanged]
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

theorem seventh_step_word_is_rotated_input (block : WordBlock) :
    Cryptopals.MD4Path55.stepWord block 6 =
      (seventhStepInput block).rotateLeft 11 := by
  rw [step_word_eq_trace_at block 6 (by decide), trace_at_succ]
  exact seventh_step_from_state (traceAt block 6) block

theorem full_path_c2_borrow_bits (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 6).getLsbD 18 = false ∧
    (Cryptopals.MD4Path55.stepWord block 6).getLsbD 19 = false ∧
    (Cryptopals.MD4Path55.stepWord block 6).getLsbD 20 = true ∧
    (Cryptopals.MD4Path55.stepWord block 6).getLsbD 21 = false := by
  have h18 := (List.all_eq_true.mp path)
    (⟨6, 18, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.firstConditions1])
  have h19 := (List.all_eq_true.mp path)
    (⟨6, 19, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.firstConditions1])
  have h20 := (List.all_eq_true.mp path)
    (⟨6, 20, false, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.firstConditions1])
  have h21 := (List.all_eq_true.mp path)
    (⟨6, 21, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.firstConditions1])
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
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (seventhStepInput block).getLsbD 7 = false ∧
    (seventhStepInput block).getLsbD 8 = false ∧
    (seventhStepInput block).getLsbD 9 = true ∧
    (seventhStepInput block).getLsbD 10 = false := by
  obtain ⟨h18, h19, h20, h21⟩ := full_path_c2_borrow_bits block path
  rw [seventh_step_word_is_rotated_input,
    BitVec.getLsbD_rotateLeft] at h18 h19 h20 h21
  simpa using And.intro h18 (And.intro h19 (And.intro h20 h21))

theorem add_onehot_eq_xor_of_clear (word : Word) (bit : Nat)
    (clear : word.getLsbD bit = false) :
    word + BitVec.twoPow 32 bit = word ^^^ BitVec.twoPow 32 bit := by
  have disjoint : word &&& BitVec.twoPow 32 bit = 0 := by
    rw [BitVec.and_twoPow, clear]
    rfl
  exact Cryptopals.MD4C6Bit32Correction55.add_disjoint_eq_xor
    word (BitVec.twoPow 32 bit) disjoint

theorem subtract_onehot_eq_xor_of_set (word : Word)
    (bit : BitVec 5) (set : word.getLsbD bit.toNat = true) :
    word - ((1 : Word) <<< bit.toNat) =
      word ^^^ ((1 : Word) <<< bit.toNat) := by
  have toggle := Cryptopals.MD4NaitoThird55.incremental_toggle_bit word bit
  dsimp only at toggle
  rw [set] at toggle
  simpa only [ite_true] using toggle

theorem signed_borrow_toggles_7_to_10 (word : Word)
    (bit7 : word.getLsbD 7 = false)
    (bit8 : word.getLsbD 8 = false)
    (bit9 : word.getLsbD 9 = true)
    (bit10 : word.getLsbD 10 = false) :
    word - 0x00000080 + 0x00000400 = word ^^^ 0x00000780 := by
  have subtract9 : word - 0x00000200 = word ^^^ 0x00000200 := by
    change word - ((1 : Word) <<< (9 : BitVec 5).toNat) =
      word ^^^ ((1 : Word) <<< (9 : BitVec 5).toNat)
    exact subtract_onehot_eq_xor_of_set word 9 bit9
  have clear7 : (word ^^^ (0x00000200 : Word)).getLsbD 7 = false := by
    rw [BitVec.getLsbD_xor]
    simpa [bit7]
  have clear8 : ((word ^^^ (0x00000200 : Word)) ^^^
      (0x00000080 : Word)).getLsbD 8 = false := by
    simp only [BitVec.getLsbD_xor]
    simpa [bit8]
  have add7 : (word ^^^ 0x00000200) + 0x00000080 =
      (word ^^^ 0x00000200) ^^^ 0x00000080 := by
    change (word ^^^ 0x00000200) + BitVec.twoPow 32 7 =
      (word ^^^ 0x00000200) ^^^ BitVec.twoPow 32 7
    exact add_onehot_eq_xor_of_clear _ 7 clear7
  have add8 : ((word ^^^ 0x00000200) ^^^ 0x00000080) + 0x00000100 =
      ((word ^^^ 0x00000200) ^^^ 0x00000080) ^^^ 0x00000100 := by
    change ((word ^^^ 0x00000200) ^^^ 0x00000080) +
      BitVec.twoPow 32 8 =
      ((word ^^^ 0x00000200) ^^^ 0x00000080) ^^^
        BitVec.twoPow 32 8
    exact add_onehot_eq_xor_of_clear _ 8 clear8
  have borrow : word - 0x00000080 = word ^^^ 0x00000380 := by
    calc
      word - 0x00000080 =
          (word - 0x00000200) + 0x00000080 + 0x00000100 := by abel
      _ = ((word ^^^ 0x00000200) ^^^ 0x00000080) ^^^
          0x00000100 := by rw [subtract9, add7, add8]
      _ = word ^^^ 0x00000380 := by
        rw [BitVec.xor_assoc, BitVec.xor_assoc]
        congr 1
  have clear10 : (word ^^^ (0x00000380 : Word)).getLsbD 10 = false := by
    rw [BitVec.getLsbD_xor]
    simpa [bit10]
  have add10 : (word ^^^ 0x00000380) + 0x00000400 =
      (word ^^^ 0x00000380) ^^^ 0x00000400 := by
    change (word ^^^ 0x00000380) + BitVec.twoPow 32 10 =
      (word ^^^ 0x00000380) ^^^ BitVec.twoPow 32 10
    exact add_onehot_eq_xor_of_clear _ 10 clear10
  calc
    word - 0x00000080 + 0x00000400 =
        (word ^^^ 0x00000380) + 0x00000400 := by rw [borrow]
    _ = (word ^^^ 0x00000380) ^^^ 0x00000400 := add10
    _ = word ^^^ 0x00000780 := by
      rw [BitVec.xor_assoc]
      congr 1

theorem full_path_seventh_output_toggle (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 6 =
      Cryptopals.MD4Path55.stepWord block 6 ^^^ 0x003c0000 := by
  obtain ⟨bit7, bit8, bit9, bit10⟩ :=
    full_path_seventh_input_borrow_bits block path
  rw [seventh_step_word_is_rotated_input,
    seventh_step_word_is_rotated_input block,
    full_path_seventh_input_signed_difference block path,
    signed_borrow_toggles_7_to_10 (seventhStepInput block)
      bit7 bit8 bit9 bit10,
    Cryptopals.MD4C6Bit32Correction55.rotateLeft_xor_11]
  congr 1

theorem signed_borrow_toggles_18_to_21 (word : Word)
    (bit18 : word.getLsbD 18 = false)
    (bit19 : word.getLsbD 19 = false)
    (bit20 : word.getLsbD 20 = true)
    (bit21 : word.getLsbD 21 = false) :
    word - 0x00040000 + 0x00200000 = word ^^^ 0x003c0000 := by
  have subtract20 : word - 0x00100000 = word ^^^ 0x00100000 := by
    change word - ((1 : Word) <<< (20 : BitVec 5).toNat) =
      word ^^^ ((1 : Word) <<< (20 : BitVec 5).toNat)
    exact subtract_onehot_eq_xor_of_set word 20 bit20
  have clear18 : (word ^^^ (0x00100000 : Word)).getLsbD 18 = false := by
    rw [BitVec.getLsbD_xor]
    simpa [bit18]
  have clear19 : ((word ^^^ (0x00100000 : Word)) ^^^
      (0x00040000 : Word)).getLsbD 19 = false := by
    simp only [BitVec.getLsbD_xor]
    simpa [bit19]
  have add18 : (word ^^^ 0x00100000) + 0x00040000 =
      (word ^^^ 0x00100000) ^^^ 0x00040000 := by
    change (word ^^^ 0x00100000) + BitVec.twoPow 32 18 =
      (word ^^^ 0x00100000) ^^^ BitVec.twoPow 32 18
    exact add_onehot_eq_xor_of_clear _ 18 clear18
  have add19 : ((word ^^^ 0x00100000) ^^^ 0x00040000) + 0x00080000 =
      ((word ^^^ 0x00100000) ^^^ 0x00040000) ^^^ 0x00080000 := by
    change ((word ^^^ 0x00100000) ^^^ 0x00040000) +
      BitVec.twoPow 32 19 =
      ((word ^^^ 0x00100000) ^^^ 0x00040000) ^^^
        BitVec.twoPow 32 19
    exact add_onehot_eq_xor_of_clear _ 19 clear19
  have borrow : word - 0x00040000 = word ^^^ 0x001c0000 := by
    calc
      word - 0x00040000 =
          (word - 0x00100000) + 0x00040000 + 0x00080000 := by abel
      _ = ((word ^^^ 0x00100000) ^^^ 0x00040000) ^^^
          0x00080000 := by rw [subtract20, add18, add19]
      _ = word ^^^ 0x001c0000 := by
        rw [BitVec.xor_assoc, BitVec.xor_assoc]
        congr 1
  have clear21 : (word ^^^ (0x001c0000 : Word)).getLsbD 21 = false := by
    rw [BitVec.getLsbD_xor]
    simpa [bit21]
  have add21 : (word ^^^ 0x001c0000) + 0x00200000 =
      (word ^^^ 0x001c0000) ^^^ 0x00200000 := by
    change (word ^^^ 0x001c0000) + BitVec.twoPow 32 21 =
      (word ^^^ 0x001c0000) ^^^ BitVec.twoPow 32 21
    exact add_onehot_eq_xor_of_clear _ 21 clear21
  calc
    word - 0x00040000 + 0x00200000 =
        (word ^^^ 0x001c0000) + 0x00200000 := by rw [borrow]
    _ = (word ^^^ 0x001c0000) ^^^ 0x00200000 := add21
    _ = word ^^^ 0x003c0000 := by
      rw [BitVec.xor_assoc]
      congr 1

/-- Wang Table 5, step 7: the borrow chain in c2 gives
    `-2^18 + 2^21`, represented by four toggled output bits. -/
theorem full_path_seventh_signed_difference (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 6 =
      Cryptopals.MD4Path55.stepWord block 6 - 0x00040000 + 0x00200000 := by
  rw [full_path_seventh_output_toggle block path]
  obtain ⟨bit18, bit19, bit20, bit21⟩ :=
    full_path_c2_borrow_bits block path
  exact (signed_borrow_toggles_18_to_21
    (Cryptopals.MD4Path55.stepWord block 6)
    bit18 bit19 bit20 bit21).symm

end Cryptopals.MD4WangSeventhDifference55
