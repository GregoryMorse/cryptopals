import MD4WangNinthDifference55
import Mathlib.Tactic.IntervalCases
import Mathlib.Tactic.Ring

set_option autoImplicit false

namespace Cryptopals.MD4WangTenthDifference55

open Cryptopals.MD4TailTrace55
open Cryptopals.MD4WangNinthDifference55

abbrev Word := BitVec 32
abbrev WordBlock := Cryptopals.MD4WordEncoding55.WordBlock

/-- The operation-9 chooser sees three simultaneous input changes. Its
    changed bits are 12–14 and 18–20; the bit-16 selector and bit-21 data
    changes are shielded by the path. -/
theorem choose_d3_changed_bits (a3 b2 c2 : Word)
    (a12 : a3.getLsbD 12 = true)
    (a13 : a3.getLsbD 13 = true)
    (a14 : a3.getLsbD 14 = true)
    (a18 : a3.getLsbD 18 = false)
    (a19 : a3.getLsbD 19 = false)
    (a20 : a3.getLsbD 20 = false)
    (a21 : a3.getLsbD 21 = true)
    (same16 : b2.getLsbD 16 = c2.getLsbD 16) :
    Cryptopals.MD4ModificationCore.choose
      (a3 ^^^ 0x00010000) (b2 ^^^ 0x00007000)
      (c2 ^^^ 0x003c0000) =
    Cryptopals.MD4ModificationCore.choose a3 b2 c2 ^^^
      0x001c7000 := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro i hi
  simp only [Cryptopals.MD4ModificationCore.choose,
    BitVec.getLsbD_or, BitVec.getLsbD_and, BitVec.getLsbD_not,
    BitVec.getLsbD_xor]
  interval_cases i <;> simp_all
  case «16» => exact Bool.or_comm _ _

theorem chooser_tenth_bits (a3 b2 c2 : Word)
    (a12 : a3.getLsbD 12 = true)
    (a13 : a3.getLsbD 13 = true)
    (a14 : a3.getLsbD 14 = true)
    (a18 : a3.getLsbD 18 = false)
    (a19 : a3.getLsbD 19 = false)
    (a20 : a3.getLsbD 20 = false)
    (b12 : b2.getLsbD 12 = true)
    (b13 : b2.getLsbD 13 = true)
    (b14 : b2.getLsbD 14 = false)
    (c18 : c2.getLsbD 18 = false)
    (c19 : c2.getLsbD 19 = false)
    (c20 : c2.getLsbD 20 = true) :
    let f := Cryptopals.MD4ModificationCore.choose a3 b2 c2
    f.getLsbD 12 = true ∧ f.getLsbD 13 = true ∧
    f.getLsbD 14 = false ∧ f.getLsbD 18 = false ∧
    f.getLsbD 19 = false ∧ f.getLsbD 20 = true := by
  dsimp only
  simp only [Cryptopals.MD4ModificationCore.choose]
  simp only [BitVec.getLsbD_or, BitVec.getLsbD_and, BitVec.getLsbD_not]
  simp_all

/-- A borrow from bit 20 flips exactly bits 18, 19, and 20 under
    the Wang guards. -/
theorem borrow_toggles_18_to_20 (word : Word)
    (h18 : word.getLsbD 18 = false)
    (h19 : word.getLsbD 19 = false)
    (h20 : word.getLsbD 20 = true) :
    word - 0x00040000 = word ^^^ 0x001c0000 := by
  have sub20 : word - 0x00100000 = word ^^^ 0x00100000 := by
    change word - ((1 : Word) <<< (20 : BitVec 5).toNat) =
      word ^^^ ((1 : Word) <<< (20 : BitVec 5).toNat)
    exact Cryptopals.MD4WangSeventhDifference55.subtract_onehot_eq_xor_of_set
      word 20 h20
  have clear18 : (word ^^^ (0x00100000 : Word)).getLsbD 18 = false := by
    rw [BitVec.getLsbD_xor]
    simpa [h18]
  have clear19 : ((word ^^^ (0x00100000 : Word)) ^^^
      (0x00040000 : Word)).getLsbD 19 = false := by
    simp only [BitVec.getLsbD_xor]
    simpa [h19]
  have add18 : (word ^^^ 0x00100000) + 0x00040000 =
      (word ^^^ 0x00100000) ^^^ 0x00040000 := by
    change (word ^^^ 0x00100000) + BitVec.twoPow 32 18 =
      (word ^^^ 0x00100000) ^^^ BitVec.twoPow 32 18
    exact Cryptopals.MD4WangSeventhDifference55.add_onehot_eq_xor_of_clear
      _ 18 clear18
  have add19 : ((word ^^^ 0x00100000) ^^^ 0x00040000) + 0x00080000 =
      ((word ^^^ 0x00100000) ^^^ 0x00040000) ^^^ 0x00080000 := by
    change ((word ^^^ 0x00100000) ^^^ 0x00040000) +
      BitVec.twoPow 32 19 =
      ((word ^^^ 0x00100000) ^^^ 0x00040000) ^^^
        BitVec.twoPow 32 19
    exact Cryptopals.MD4WangSeventhDifference55.add_onehot_eq_xor_of_clear
      _ 19 clear19
  calc
    word - 0x00040000 =
        (word - 0x00100000) + 0x00040000 + 0x00080000 := by abel
    _ = ((word ^^^ 0x00100000) ^^^ 0x00040000) ^^^
        0x00080000 := by rw [sub20, add18, add19]
    _ = word ^^^ 0x001c0000 := by
      rw [BitVec.xor_assoc, BitVec.xor_assoc]
      congr 1

theorem chooser_tenth_signed_toggle (word : Word)
    (h12 : word.getLsbD 12 = true)
    (h13 : word.getLsbD 13 = true)
    (h14 : word.getLsbD 14 = false)
    (h18 : word.getLsbD 18 = false)
    (h19 : word.getLsbD 19 = false)
    (h20 : word.getLsbD 20 = true) :
    word ^^^ 0x001c7000 = word + 0x00001000 - 0x00040000 := by
  have borrow := borrow_toggles_18_to_20 word h18 h19 h20
  have bit12 : (word - 0x00040000).getLsbD 12 = true := by
    rw [borrow, BitVec.getLsbD_xor]
    simp [h12]
  have bit13 : (word - 0x00040000).getLsbD 13 = true := by
    rw [borrow, BitVec.getLsbD_xor]
    simp [h13]
  have bit14 : (word - 0x00040000).getLsbD 14 = false := by
    rw [borrow, BitVec.getLsbD_xor]
    simpa [h14]
  have carry := Cryptopals.MD4WangEighthDifference55.carry_toggles_12_to_14
    (word - 0x00040000) bit12 bit13 bit14
  calc
    word ^^^ 0x001c7000 = (word ^^^ 0x001c0000) ^^^ 0x00007000 := by
      rw [BitVec.xor_assoc]
      congr 1
    _ = (word - 0x00040000) ^^^ 0x00007000 := by rw [borrow]
    _ = (word - 0x00040000) + 0x00001000 := carry.symm
    _ = word + 0x00001000 - 0x00040000 := by abel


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
    (path : Cryptopals.MD4Path55.allConditions.all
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
      (by simp [Cryptopals.MD4Path55.allConditions,
        Cryptopals.MD4Path55.firstConditions2])
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := (List.all_eq_true.mp path)
      (⟨8, 13, false, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by simp [Cryptopals.MD4Path55.allConditions,
        Cryptopals.MD4Path55.firstConditions2])
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := (List.all_eq_true.mp path)
      (⟨8, 14, false, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by simp [Cryptopals.MD4Path55.allConditions,
        Cryptopals.MD4Path55.firstConditions2])
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := (List.all_eq_true.mp path)
      (⟨8, 18, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by simp [Cryptopals.MD4Path55.allConditions,
        Cryptopals.MD4Path55.firstConditions2])
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := (List.all_eq_true.mp path)
      (⟨8, 19, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by simp [Cryptopals.MD4Path55.allConditions,
        Cryptopals.MD4Path55.firstConditions2])
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := (List.all_eq_true.mp path)
      (⟨8, 20, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by simp [Cryptopals.MD4Path55.allConditions,
        Cryptopals.MD4Path55.firstConditions2])
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := (List.all_eq_true.mp path)
      (⟨8, 21, false, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by simp [Cryptopals.MD4Path55.allConditions,
        Cryptopals.MD4Path55.firstConditions2])
    simpa [Cryptopals.MD4Path55.holds] using selected

theorem full_path_tenth_selector_same16 (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 7).getLsbD 16 =
    (Cryptopals.MD4Path55.stepWord block 6).getLsbD 16 := by
  have selected := (List.all_eq_true.mp path)
    (⟨7, 16, true, 6, 16⟩ : Cryptopals.MD4Path55.BitCondition)
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.firstConditions2])
  simpa [Cryptopals.MD4Path55.holds] using selected

theorem full_path_tenth_state_differences (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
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
    Cryptopals.MD4WangNinthDifference55.full_path_ninth_state_differences
      block path
  refine ⟨?_, ?_, ?_, ?_⟩
  · rw [trace_step_zero, trace_step_zero]
    exact h3
  · simpa only [step_word_eq_trace_at
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 8 (by decide),
      step_word_eq_trace_at block 8 (by decide)] using
      Cryptopals.MD4WangNinthDifference55.full_path_ninth_output_toggle
        block path
  · rw [trace_step_two, trace_step_two]
    exact h1
  · rw [trace_step_three, trace_step_three]
    exact h2

theorem full_path_tenth_choice_difference (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 9
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 9
    Cryptopals.MD4ModificationCore.choose right[1] right[2] right[3] =
      Cryptopals.MD4ModificationCore.choose left[1] left[2] left[3] ^^^
        0x001c7000 := by
  dsimp only
  obtain ⟨_, h1, h2, h3⟩ := full_path_tenth_state_differences block path
  rw [h1, h2, h3]
  obtain ⟨a3, b2, c2⟩ := tenth_state_words block
  rw [a3, b2, c2]
  obtain ⟨a12, a13, a14, a18, a19, a20, a21⟩ :=
    full_path_tenth_selector_guards block path
  exact choose_d3_changed_bits
    (Cryptopals.MD4Path55.stepWord block 8)
    (Cryptopals.MD4Path55.stepWord block 7)
    (Cryptopals.MD4Path55.stepWord block 6)
    a12 a13 a14 a18 a19 a20 a21
    (full_path_tenth_selector_same16 block path)

theorem full_path_tenth_choice_bits (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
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
    full_path_tenth_selector_guards block path
  obtain ⟨b12, b13, b14⟩ :=
    Cryptopals.MD4WangEighthDifference55.full_path_b2_carry_bits block path
  obtain ⟨c18, c19, c20, _⟩ :=
    Cryptopals.MD4WangSeventhDifference55.full_path_c2_borrow_bits block path
  exact chooser_tenth_bits
    (Cryptopals.MD4Path55.stepWord block 8)
    (Cryptopals.MD4Path55.stepWord block 7)
    (Cryptopals.MD4Path55.stepWord block 6)
    a12 a13 a14 a18 a19 a20 b12 b13 b14 c18 c19 c20

theorem full_path_tenth_choice_signed_difference (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 9
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 9
    Cryptopals.MD4ModificationCore.choose right[1] right[2] right[3] =
      Cryptopals.MD4ModificationCore.choose left[1] left[2] left[3] +
        0x00001000 - 0x00040000 := by
  dsimp only
  rw [full_path_tenth_choice_difference block path]
  obtain ⟨h12, h13, h14, h18, h19, h20⟩ :=
    full_path_tenth_choice_bits block path
  exact chooser_tenth_signed_toggle _ h12 h13 h14 h18 h19 h20

theorem full_path_tenth_d2_bit_13_clear (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (traceAt block 9)[0].getLsbD 13 = false := by
  rw [trace_step_zero block 8, trace_step_three block 7,
    trace_step_two block 6]
  rw [← step_word_eq_trace_at block 5 (by decide)]
  exact Cryptopals.MD4WangSixthDifference55.full_path_sets_d2_bit_13_clear
    block path

theorem wang_word_nine_unchanged (block : WordBlock) :
    (Cryptopals.MD4WordEncoding55.differentialBlock block)[9] =
      block[9] := by
  exact Cryptopals.MD4DifferentialSuffix55.wang_unchanged_word
    block 9 (by decide) (by decide) (by decide) (by decide)

private def tenthStepInput (block : WordBlock) : Word :=
  let state := traceAt block 9
  state[0] + Cryptopals.MD4ModificationCore.choose
    state[1] state[2] state[3] + block[9]

theorem full_path_tenth_input_difference (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    tenthStepInput (Cryptopals.MD4WordEncoding55.differentialBlock block) =
      tenthStepInput block + 0x00003000 - 0x00040000 := by
  obtain ⟨h0, _, _, _⟩ := full_path_tenth_state_differences block path
  have choice := full_path_tenth_choice_signed_difference block path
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
          _ 13 (full_path_tenth_d2_bit_13_clear block path)).symm
  simp only [tenthStepInput]
  rw [h0', choice, wang_word_nine_unchanged]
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

theorem tenth_step_word_is_rotated_input (block : WordBlock) :
    Cryptopals.MD4Path55.stepWord block 9 =
      (tenthStepInput block).rotateLeft 7 := by
  rw [step_word_eq_trace_at block 9 (by decide), trace_at_succ]
  exact tenth_step_from_state (traceAt block 9) block


theorem full_path_tenth_output_bits (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 9).getLsbD 19 = false ∧
    (Cryptopals.MD4Path55.stepWord block 9).getLsbD 20 = true ∧
    (Cryptopals.MD4Path55.stepWord block 9).getLsbD 21 = true ∧
    (Cryptopals.MD4Path55.stepWord block 9).getLsbD 22 = false ∧
    (Cryptopals.MD4Path55.stepWord block 9).getLsbD 25 = true := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · have selected := (List.all_eq_true.mp path)
      (⟨9, 19, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by simp [Cryptopals.MD4Path55.allConditions,
        Cryptopals.MD4Path55.firstConditions3])
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := (List.all_eq_true.mp path)
      (⟨9, 20, false, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by simp [Cryptopals.MD4Path55.allConditions,
        Cryptopals.MD4Path55.firstConditions3])
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := (List.all_eq_true.mp path)
      (⟨9, 21, false, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by simp [Cryptopals.MD4Path55.allConditions,
        Cryptopals.MD4Path55.firstConditions3])
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := (List.all_eq_true.mp path)
      (⟨9, 22, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by simp [Cryptopals.MD4Path55.allConditions,
        Cryptopals.MD4Path55.firstConditions3])
    simpa [Cryptopals.MD4Path55.holds] using selected
  · have selected := (List.all_eq_true.mp path)
      (⟨9, 25, false, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
      (by simp [Cryptopals.MD4Path55.allConditions,
        Cryptopals.MD4Path55.firstConditions3])
    simpa [Cryptopals.MD4Path55.holds] using selected

theorem full_path_tenth_input_bits (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (tenthStepInput block).getLsbD 12 = false ∧
    (tenthStepInput block).getLsbD 13 = true ∧
    (tenthStepInput block).getLsbD 14 = true ∧
    (tenthStepInput block).getLsbD 15 = false ∧
    (tenthStepInput block).getLsbD 18 = true := by
  obtain ⟨h19, h20, h21, h22, h25⟩ :=
    full_path_tenth_output_bits block path
  rw [tenth_step_word_is_rotated_input,
    BitVec.getLsbD_rotateLeft] at h19 h20 h21 h22 h25
  simpa using And.intro h19 (And.intro h20
    (And.intro h21 (And.intro h22 h25)))

theorem carry_toggles_13_to_15 (word : Word)
    (h13 : word.getLsbD 13 = true)
    (h14 : word.getLsbD 14 = true)
    (h15 : word.getLsbD 15 = false) :
    word + 0x00002000 = word ^^^ 0x0000e000 := by
  have sub13 : word - 0x00002000 = word ^^^ 0x00002000 := by
    change word - ((1 : Word) <<< (13 : BitVec 5).toNat) =
      word ^^^ ((1 : Word) <<< (13 : BitVec 5).toNat)
    exact Cryptopals.MD4WangSeventhDifference55.subtract_onehot_eq_xor_of_set
      word 13 h13
  have bit14 : (word ^^^ (0x00002000 : Word)).getLsbD 14 = true := by
    rw [BitVec.getLsbD_xor]
    simp [h14]
  have sub14 : (word ^^^ 0x00002000) - 0x00004000 =
      (word ^^^ 0x00002000) ^^^ 0x00004000 := by
    change (word ^^^ 0x00002000) -
      ((1 : Word) <<< (14 : BitVec 5).toNat) =
      (word ^^^ 0x00002000) ^^^
        ((1 : Word) <<< (14 : BitVec 5).toNat)
    exact Cryptopals.MD4WangSeventhDifference55.subtract_onehot_eq_xor_of_set
      _ 14 bit14
  have bit15 : ((word ^^^ (0x00002000 : Word)) ^^^
      (0x00004000 : Word)).getLsbD 15 = false := by
    simp only [BitVec.getLsbD_xor]
    simpa [h15]
  have add15 : ((word ^^^ 0x00002000) ^^^ 0x00004000) + 0x00008000 =
      ((word ^^^ 0x00002000) ^^^ 0x00004000) ^^^ 0x00008000 := by
    change ((word ^^^ 0x00002000) ^^^ 0x00004000) +
      BitVec.twoPow 32 15 =
      ((word ^^^ 0x00002000) ^^^ 0x00004000) ^^^
        BitVec.twoPow 32 15
    exact Cryptopals.MD4WangSeventhDifference55.add_onehot_eq_xor_of_clear
      _ 15 bit15
  calc
    word + 0x00002000 =
        (word - 0x00002000) - 0x00004000 + 0x00008000 := by abel
    _ = ((word ^^^ 0x00002000) ^^^ 0x00004000) +
        0x00008000 := by rw [sub13, sub14]
    _ = ((word ^^^ 0x00002000) ^^^ 0x00004000) ^^^
        0x00008000 := add15
    _ = word ^^^ 0x0000e000 := by
      rw [BitVec.xor_assoc, BitVec.xor_assoc]
      congr 1

theorem tenth_input_signed_toggle (word : Word)
    (h12 : word.getLsbD 12 = false)
    (h13 : word.getLsbD 13 = true)
    (h14 : word.getLsbD 14 = true)
    (h15 : word.getLsbD 15 = false)
    (h18 : word.getLsbD 18 = true) :
    word + 0x00003000 - 0x00040000 =
      word ^^^ 0x0004f000 := by
  have add12 : word + 0x00001000 = word ^^^ 0x00001000 := by
    change word + BitVec.twoPow 32 12 =
      word ^^^ BitVec.twoPow 32 12
    exact Cryptopals.MD4WangSeventhDifference55.add_onehot_eq_xor_of_clear
      word 12 h12
  have bit13 : (word + 0x00001000).getLsbD 13 = true := by
    rw [add12, BitVec.getLsbD_xor]
    simp [h13]
  have bit14 : (word + 0x00001000).getLsbD 14 = true := by
    rw [add12, BitVec.getLsbD_xor]
    simp [h14]
  have bit15 : (word + 0x00001000).getLsbD 15 = false := by
    rw [add12, BitVec.getLsbD_xor]
    simpa only [show (0x00001000 : Word).getLsbD 15 = false by decide,
      Bool.xor_false] using h15
  have add13 := carry_toggles_13_to_15
    (word + 0x00001000) bit13 bit14 bit15
  have low : word + 0x00003000 = word ^^^ 0x0000f000 := by
    calc
      word + 0x00003000 =
          (word + 0x00001000) + 0x00002000 := by ring
      _ = (word + 0x00001000) ^^^ 0x0000e000 := add13
      _ = (word ^^^ 0x00001000) ^^^ 0x0000e000 := by rw [add12]
      _ = word ^^^ 0x0000f000 := by
        rw [BitVec.xor_assoc]
        congr 1
  have bit18 : (word + 0x00003000).getLsbD 18 = true := by
    rw [low, BitVec.getLsbD_xor]
    simp [h18]
  have sub18 : (word + 0x00003000) - 0x00040000 =
      (word + 0x00003000) ^^^ 0x00040000 := by
    change (word + 0x00003000) -
      ((1 : Word) <<< (18 : BitVec 5).toNat) =
      (word + 0x00003000) ^^^
        ((1 : Word) <<< (18 : BitVec 5).toNat)
    exact Cryptopals.MD4WangSeventhDifference55.subtract_onehot_eq_xor_of_set
      _ 18 bit18
  calc
    word + 0x00003000 - 0x00040000 =
        (word + 0x00003000) ^^^ 0x00040000 := sub18
    _ = (word ^^^ 0x0000f000) ^^^ 0x00040000 := by rw [low]
    _ = word ^^^ 0x0004f000 := by
      rw [BitVec.xor_assoc]
      congr 1

private theorem rotateLeft_xor_7 (x y : Word) :
    (x ^^^ y).rotateLeft 7 = x.rotateLeft 7 ^^^ y.rotateLeft 7 := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index within
  simp [BitVec.getLsbD_rotateLeft, BitVec.getLsbD_xor,
    Bool.and_xor_distrib_left]
  by_cases low : index < 7 <;> simp [low, within]

theorem full_path_tenth_output_toggle (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 9 =
      Cryptopals.MD4Path55.stepWord block 9 ^^^ 0x02780000 := by
  obtain ⟨h12, h13, h14, h15, h18⟩ :=
    full_path_tenth_input_bits block path
  have toggle := tenth_input_signed_toggle (tenthStepInput block)
    h12 h13 h14 h15 h18
  rw [tenth_step_word_is_rotated_input,
    tenth_step_word_is_rotated_input block,
    full_path_tenth_input_difference block path,
    toggle, rotateLeft_xor_7]
  congr 1

theorem carry_toggles_20_to_22 (word : Word)
    (h20 : word.getLsbD 20 = true)
    (h21 : word.getLsbD 21 = true)
    (h22 : word.getLsbD 22 = false) :
    word + 0x00100000 = word ^^^ 0x00700000 := by
  have sub20 : word - 0x00100000 = word ^^^ 0x00100000 := by
    change word - ((1 : Word) <<< (20 : BitVec 5).toNat) =
      word ^^^ ((1 : Word) <<< (20 : BitVec 5).toNat)
    exact Cryptopals.MD4WangSeventhDifference55.subtract_onehot_eq_xor_of_set
      word 20 h20
  have bit21 : (word ^^^ (0x00100000 : Word)).getLsbD 21 = true := by
    rw [BitVec.getLsbD_xor]
    simp [h21]
  have sub21 : (word ^^^ 0x00100000) - 0x00200000 =
      (word ^^^ 0x00100000) ^^^ 0x00200000 := by
    change (word ^^^ 0x00100000) -
      ((1 : Word) <<< (21 : BitVec 5).toNat) =
      (word ^^^ 0x00100000) ^^^
        ((1 : Word) <<< (21 : BitVec 5).toNat)
    exact Cryptopals.MD4WangSeventhDifference55.subtract_onehot_eq_xor_of_set
      _ 21 bit21
  have bit22 : ((word ^^^ (0x00100000 : Word)) ^^^
      (0x00200000 : Word)).getLsbD 22 = false := by
    simp only [BitVec.getLsbD_xor]
    simpa [h22]
  have add22 : ((word ^^^ 0x00100000) ^^^ 0x00200000) + 0x00400000 =
      ((word ^^^ 0x00100000) ^^^ 0x00200000) ^^^ 0x00400000 := by
    change ((word ^^^ 0x00100000) ^^^ 0x00200000) +
      BitVec.twoPow 32 22 =
      ((word ^^^ 0x00100000) ^^^ 0x00200000) ^^^
        BitVec.twoPow 32 22
    exact Cryptopals.MD4WangSeventhDifference55.add_onehot_eq_xor_of_clear
      _ 22 bit22
  calc
    word + 0x00100000 =
        (word - 0x00100000) - 0x00200000 + 0x00400000 := by abel
    _ = ((word ^^^ 0x00100000) ^^^ 0x00200000) +
        0x00400000 := by rw [sub20, sub21]
    _ = ((word ^^^ 0x00100000) ^^^ 0x00200000) ^^^
        0x00400000 := add22
    _ = word ^^^ 0x00700000 := by
      rw [BitVec.xor_assoc, BitVec.xor_assoc]
      congr 1

theorem tenth_output_signed_toggle (word : Word)
    (h19 : word.getLsbD 19 = false)
    (h20 : word.getLsbD 20 = true)
    (h21 : word.getLsbD 21 = true)
    (h22 : word.getLsbD 22 = false)
    (h25 : word.getLsbD 25 = true) :
    word ^^^ 0x02780000 =
      word + 0x00080000 + 0x00100000 - 0x02000000 := by
  have add19 : word + 0x00080000 = word ^^^ 0x00080000 := by
    change word + BitVec.twoPow 32 19 =
      word ^^^ BitVec.twoPow 32 19
    exact Cryptopals.MD4WangSeventhDifference55.add_onehot_eq_xor_of_clear
      word 19 h19
  have bit20 : (word + 0x00080000).getLsbD 20 = true := by
    rw [add19, BitVec.getLsbD_xor]
    simp [h20]
  have bit21 : (word + 0x00080000).getLsbD 21 = true := by
    rw [add19, BitVec.getLsbD_xor]
    simp [h21]
  have bit22 : (word + 0x00080000).getLsbD 22 = false := by
    rw [add19, BitVec.getLsbD_xor]
    simpa only [show (0x00080000 : Word).getLsbD 22 = false by decide,
      Bool.xor_false] using h22
  have add20 := carry_toggles_20_to_22
    (word + 0x00080000) bit20 bit21 bit22
  have low : word + 0x00080000 + 0x00100000 =
      word ^^^ 0x00780000 := by
    calc
      word + 0x00080000 + 0x00100000 =
          (word + 0x00080000) ^^^ 0x00700000 := add20
      _ = (word ^^^ 0x00080000) ^^^ 0x00700000 := by rw [add19]
      _ = word ^^^ 0x00780000 := by
        rw [BitVec.xor_assoc]
        congr 1
  have bit25 : (word + 0x00080000 + 0x00100000).getLsbD 25 = true := by
    rw [low, BitVec.getLsbD_xor]
    simp [h25]
  have sub25 : (word + 0x00080000 + 0x00100000) - 0x02000000 =
      (word + 0x00080000 + 0x00100000) ^^^ 0x02000000 := by
    change (word + 0x00080000 + 0x00100000) -
      ((1 : Word) <<< (25 : BitVec 5).toNat) =
      (word + 0x00080000 + 0x00100000) ^^^
        ((1 : Word) <<< (25 : BitVec 5).toNat)
    exact Cryptopals.MD4WangSeventhDifference55.subtract_onehot_eq_xor_of_set
      _ 25 bit25
  calc
    word ^^^ 0x02780000 =
        (word ^^^ 0x00780000) ^^^ 0x02000000 := by
          rw [BitVec.xor_assoc]
          congr 1
    _ = (word + 0x00080000 + 0x00100000) ^^^ 0x02000000 := by
      rw [low]
    _ = word + 0x00080000 + 0x00100000 - 0x02000000 :=
      sub25.symm

/-- Wang Table 5, operation 10 (zero-indexed 9): the d3 signed difference. -/
theorem full_path_tenth_signed_difference (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 9 =
      Cryptopals.MD4Path55.stepWord block 9 +
        0x00080000 + 0x00100000 - 0x02000000 := by
  rw [full_path_tenth_output_toggle block path]
  obtain ⟨h19, h20, h21, h22, h25⟩ :=
    full_path_tenth_output_bits block path
  exact tenth_output_signed_toggle _ h19 h20 h21 h22 h25

end Cryptopals.MD4WangTenthDifference55
