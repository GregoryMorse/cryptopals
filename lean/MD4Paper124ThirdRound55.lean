import MD4WangThirdRound55
import MD4Paper124Path55
import MD4Paper124TwentyFifthDifference55

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 5000000
set_option maxRecDepth 4096

/-! Weaker corrected-paper path. Public word algebra is reused from
MD4WangThirdRound55; only path-dependent results and private support are rechecked.
Generated candidates require source/name acceptance. -/
namespace Cryptopals.MD4Paper124ThirdRound55

open Cryptopals.MD4TailTrace55
open Cryptopals.MD4WangThirdRound55

abbrev Word := @Cryptopals.MD4WangThirdRound55.Word

abbrev WordBlock := @Cryptopals.MD4WangThirdRound55.WordBlock

private def b9StepInput (block : WordBlock) : Word :=
  let state := traceAt block 35
  state[0] + Cryptopals.MD4ModificationCore.parity
    state[1] state[2] state[3] + block[12] + 0x6ed9eba1

theorem full_path_b9_input_difference (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    b9StepInput (Cryptopals.MD4WordEncoding55.differentialBlock block) =
      b9StepInput block - 0x00010000 := by
  have same := Cryptopals.MD4Paper124TwentyFifthDifference55.full_path_equal_between_25_and_35
    block path 35 (by decide) (by decide)
  simp only [b9StepInput]
  rw [same, Cryptopals.MD4WangThirteenthDifference55.wang_word_twelve_difference]
  ring

private theorem b9_step_word_is_rotated_input (block : WordBlock) :
    Cryptopals.MD4Path55.stepWord block 35 =
      (b9StepInput block).rotateLeft 15 := by
  rw [step_word_eq_trace_at block 35 (by decide), trace_at_succ]
  simp only [show 35 / 16 = 2 by decide,
    show 35 % 16 = 3 by decide]
  rw [Cryptopals.MD4ModificationCore.third_round_step_output]
  simp only [Cryptopals.MD4ModificationCore.forwardThird,
    Cryptopals.MD4ModificationCore.forwardWord,
    Cryptopals.MD4ModificationCore.inputWord,
    show Cryptopals.MD4.wordIndex 2 3 = 12 by decide,
    show Cryptopals.MD4.shift 2 3 = 15 by decide]
  rw [List.getD_eq_getElem block.toList 0 (by simp),
    Vector.getElem_toList]
  rfl

theorem full_path_b9_input_bit_16_set (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (b9StepInput block).getLsbD 16 = true := by
  have h31 := (List.all_eq_true.mp path)
    (⟨35, 31, false, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
    (by decide)
  simp only [Cryptopals.MD4Path55.holds] at h31
  rw [b9_step_word_is_rotated_input,
    BitVec.getLsbD_rotateLeft] at h31
  simpa using h31

theorem full_path_b9_output_toggle (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 35 =
      Cryptopals.MD4Path55.stepWord block 35 ^^^ 0x80000000 := by
  have bit16 := Cryptopals.MD4Paper124ThirdRound55.full_path_b9_input_bit_16_set block path
  have toggle : b9StepInput block - 0x00010000 =
      b9StepInput block ^^^ 0x00010000 := by
    change b9StepInput block - ((1 : Word) <<< (16 : BitVec 5).toNat) =
      b9StepInput block ^^^ ((1 : Word) <<< (16 : BitVec 5).toNat)
    exact Cryptopals.MD4WangSeventhDifference55.subtract_onehot_eq_xor_of_set
      _ 16 bit16
  rw [b9_step_word_is_rotated_input,
    b9_step_word_is_rotated_input block,
    Cryptopals.MD4Paper124ThirdRound55.full_path_b9_input_difference block path,
    toggle, Cryptopals.MD4WangThirdRound55.rotateLeft_xor_15]
  congr 1

theorem full_path_b9_signed_difference (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 35 =
      Cryptopals.MD4Path55.stepWord block 35 + 0x80000000 := by
  rw [Cryptopals.MD4Paper124ThirdRound55.full_path_b9_output_toggle block path]
  exact (Cryptopals.MD4WangFirstDifference55.high_bit_add_eq_xor _).symm

/-- The only live difference after operation 35 is the high bit of b9. -/
theorem full_path_state_after_b9 (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 36
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 36
    right[0] = left[0] ∧
    right[1] = left[1] ^^^ 0x80000000 ∧
    right[2] = left[2] ∧
    right[3] = left[3] := by
  dsimp only
  have same := Cryptopals.MD4Paper124TwentyFifthDifference55.full_path_equal_between_25_and_35
    block path 35 (by decide) (by decide)
  refine ⟨?_, ?_, ?_, ?_⟩
  · rw [trace_step_zero, trace_step_zero, same]
  · simpa only [step_word_eq_trace_at
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 35 (by decide),
      step_word_eq_trace_at block 35 (by decide)] using
      Cryptopals.MD4Paper124ThirdRound55.full_path_b9_output_toggle block path
  · rw [trace_step_two, trace_step_two, same]
  · rw [trace_step_three, trace_step_three, same]

private def a10StepInput (block : WordBlock) : Word :=
  let state := traceAt block 36
  state[0] + Cryptopals.MD4ModificationCore.parity
    state[1] state[2] state[3] + block[2] + 0x6ed9eba1

theorem full_path_a10_input_difference (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    a10StepInput (Cryptopals.MD4WordEncoding55.differentialBlock block) =
      a10StepInput block - 0x10000000 := by
  obtain ⟨h0, h1, h2, h3⟩ := Cryptopals.MD4Paper124ThirdRound55.full_path_state_after_b9 block path
  simp only [a10StepInput]
  rw [h0, h1, h2, h3,
    Cryptopals.MD4WangThirdDifference55.wang_word_two_difference]
  simp only [Cryptopals.MD4ModificationCore.parity]
  have parity (b c d : Word) :
      ((b ^^^ 0x80000000) ^^^ c) ^^^ d =
        (b ^^^ c ^^^ d) ^^^ 0x80000000 := by
    ac_rfl
  rw [parity, ← Cryptopals.MD4WangFirstDifference55.high_bit_add_eq_xor]
  calc
    _ = (traceAt block 36)[0] +
        ((traceAt block 36)[1] ^^^ (traceAt block 36)[2] ^^^
          (traceAt block 36)[3]) + block[2] + 0x6ed9eba1 +
          (0x80000000 + 0x70000000) := by ring
    _ = _ := by
      rw [show (0x80000000 : Word) + 0x70000000 = -0x10000000 by decide]
      ring

private theorem a10_step_word_is_rotated_input (block : WordBlock) :
    Cryptopals.MD4Path55.stepWord block 36 =
      (a10StepInput block).rotateLeft 3 := by
  rw [step_word_eq_trace_at block 36 (by decide), trace_at_succ]
  simp only [show 36 / 16 = 2 by decide,
    show 36 % 16 = 4 by decide]
  rw [Cryptopals.MD4ModificationCore.third_round_step_output]
  simp only [Cryptopals.MD4ModificationCore.forwardThird,
    Cryptopals.MD4ModificationCore.forwardWord,
    Cryptopals.MD4ModificationCore.inputWord,
    show Cryptopals.MD4.wordIndex 2 4 = 2 by decide,
    show Cryptopals.MD4.shift 2 4 = 3 by decide]
  rw [List.getD_eq_getElem block.toList 0 (by simp),
    Vector.getElem_toList]
  rfl

theorem full_path_a10_input_bit_28_set (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (a10StepInput block).getLsbD 28 = true := by
  have h31 := (List.all_eq_true.mp path)
    (⟨36, 31, false, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
    (by decide)
  simp only [Cryptopals.MD4Path55.holds] at h31
  rw [a10_step_word_is_rotated_input,
    BitVec.getLsbD_rotateLeft] at h31
  simpa using h31

theorem full_path_a10_output_toggle (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 36 =
      Cryptopals.MD4Path55.stepWord block 36 ^^^ 0x80000000 := by
  have bit28 := Cryptopals.MD4Paper124ThirdRound55.full_path_a10_input_bit_28_set block path
  have toggle : a10StepInput block - 0x10000000 =
      a10StepInput block ^^^ 0x10000000 := by
    change a10StepInput block - ((1 : Word) <<< (28 : BitVec 5).toNat) =
      a10StepInput block ^^^ ((1 : Word) <<< (28 : BitVec 5).toNat)
    exact Cryptopals.MD4WangSeventhDifference55.subtract_onehot_eq_xor_of_set
      _ 28 bit28
  rw [a10_step_word_is_rotated_input,
    a10_step_word_is_rotated_input block,
    Cryptopals.MD4Paper124ThirdRound55.full_path_a10_input_difference block path,
    toggle, Cryptopals.MD4WangThirdRound55.rotateLeft_xor_3]
  congr 1

theorem full_path_a10_signed_difference (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 36 =
      Cryptopals.MD4Path55.stepWord block 36 + 0x80000000 := by
  rw [Cryptopals.MD4Paper124ThirdRound55.full_path_a10_output_toggle block path]
  exact (Cryptopals.MD4WangFirstDifference55.high_bit_add_eq_xor _).symm

/-- After a10, the b9 and a10 words carry equal high-bit toggles. -/
theorem full_path_state_after_a10 (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 37
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 37
    right[0] = left[0] ∧
    right[1] = left[1] ^^^ 0x80000000 ∧
    right[2] = left[2] ^^^ 0x80000000 ∧
    right[3] = left[3] := by
  dsimp only
  obtain ⟨h0, h1, h2, h3⟩ := Cryptopals.MD4Paper124ThirdRound55.full_path_state_after_b9 block path
  refine ⟨?_, ?_, ?_, ?_⟩
  · rw [trace_step_zero, trace_step_zero]
    exact h3
  · simpa only [step_word_eq_trace_at
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 36 (by decide),
      step_word_eq_trace_at block 36 (by decide)] using
      Cryptopals.MD4Paper124ThirdRound55.full_path_a10_output_toggle block path
  · rw [trace_step_two, trace_step_two]
    exact h1
  · rw [trace_step_three, trace_step_three]
    exact h2

private def d10StepInput (block : WordBlock) : Word :=
  let state := traceAt block 37
  state[0] + Cryptopals.MD4ModificationCore.parity
    state[1] state[2] state[3] + block[10] + 0x6ed9eba1

theorem full_path_d10_input_equal (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    d10StepInput (Cryptopals.MD4WordEncoding55.differentialBlock block) =
      d10StepInput block := by
  obtain ⟨h0, h1, h2, h3⟩ := Cryptopals.MD4Paper124ThirdRound55.full_path_state_after_a10 block path
  simp only [d10StepInput]
  rw [h0, h1, h2, h3,
    Cryptopals.MD4DifferentialSuffix55.wang_unchanged_word block 10
      (by decide) (by decide) (by decide) (by decide)]
  simp only [Cryptopals.MD4ModificationCore.parity]
  rw [show ∀ b c d : Word,
      (b ^^^ 0x80000000) ^^^ (c ^^^ 0x80000000) ^^^ d =
        b ^^^ c ^^^ d from by
      intro b c d
      calc
        _ = (b ^^^ c ^^^ d) ^^^ (0x80000000 ^^^ 0x80000000) := by ac_rfl
        _ = _ := by simp]

private theorem d10_step_word_is_rotated_input (block : WordBlock) :
    Cryptopals.MD4Path55.stepWord block 37 =
      (d10StepInput block).rotateLeft 9 := by
  rw [step_word_eq_trace_at block 37 (by decide), trace_at_succ]
  simp only [show 37 / 16 = 2 by decide,
    show 37 % 16 = 5 by decide]
  rw [Cryptopals.MD4ModificationCore.third_round_step_output]
  simp only [Cryptopals.MD4ModificationCore.forwardThird,
    Cryptopals.MD4ModificationCore.forwardWord,
    Cryptopals.MD4ModificationCore.inputWord,
    show Cryptopals.MD4.wordIndex 2 5 = 10 by decide,
    show Cryptopals.MD4.shift 2 5 = 9 by decide]
  rw [List.getD_eq_getElem block.toList 0 (by simp),
    Vector.getElem_toList]
  rfl

theorem full_path_d10_output_equal (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 37 =
      Cryptopals.MD4Path55.stepWord block 37 := by
  rw [d10_step_word_is_rotated_input,
    d10_step_word_is_rotated_input block,
    Cryptopals.MD4Paper124ThirdRound55.full_path_d10_input_equal block path]

theorem full_path_state_after_d10 (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 38
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 38
    right[0] = left[0] ∧
    right[1] = left[1] ∧
    right[2] = left[2] ^^^ 0x80000000 ∧
    right[3] = left[3] ^^^ 0x80000000 := by
  dsimp only
  obtain ⟨h0, h1, h2, h3⟩ := Cryptopals.MD4Paper124ThirdRound55.full_path_state_after_a10 block path
  refine ⟨?_, ?_, ?_, ?_⟩
  · rw [trace_step_zero, trace_step_zero]
    exact h3
  · simpa only [step_word_eq_trace_at
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 37 (by decide),
      step_word_eq_trace_at block 37 (by decide)] using
      Cryptopals.MD4Paper124ThirdRound55.full_path_d10_output_equal block path
  · rw [trace_step_two, trace_step_two]
    exact h1
  · rw [trace_step_three, trace_step_three]
    exact h2

private def c10StepInput (block : WordBlock) : Word :=
  let state := traceAt block 38
  state[0] + Cryptopals.MD4ModificationCore.parity
    state[1] state[2] state[3] + block[6] + 0x6ed9eba1

theorem full_path_c10_input_equal (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    c10StepInput (Cryptopals.MD4WordEncoding55.differentialBlock block) =
      c10StepInput block := by
  obtain ⟨h0, h1, h2, h3⟩ := Cryptopals.MD4Paper124ThirdRound55.full_path_state_after_d10 block path
  simp only [c10StepInput]
  rw [h0, h1, h2, h3,
    Cryptopals.MD4DifferentialSuffix55.wang_unchanged_word block 6
      (by decide) (by decide) (by decide) (by decide)]
  simp only [Cryptopals.MD4ModificationCore.parity]
  rw [show ∀ b c d : Word,
      b ^^^ (c ^^^ 0x80000000) ^^^ (d ^^^ 0x80000000) =
        b ^^^ c ^^^ d from by
      intro b c d
      calc
        _ = (b ^^^ c ^^^ d) ^^^ (0x80000000 ^^^ 0x80000000) := by ac_rfl
        _ = _ := by simp]

private theorem c10_step_word_is_rotated_input (block : WordBlock) :
    Cryptopals.MD4Path55.stepWord block 38 =
      (c10StepInput block).rotateLeft 11 := by
  rw [step_word_eq_trace_at block 38 (by decide), trace_at_succ]
  simp only [show 38 / 16 = 2 by decide,
    show 38 % 16 = 6 by decide]
  rw [Cryptopals.MD4ModificationCore.third_round_step_output]
  simp only [Cryptopals.MD4ModificationCore.forwardThird,
    Cryptopals.MD4ModificationCore.forwardWord,
    Cryptopals.MD4ModificationCore.inputWord,
    show Cryptopals.MD4.wordIndex 2 6 = 6 by decide,
    show Cryptopals.MD4.shift 2 6 = 11 by decide]
  rw [List.getD_eq_getElem block.toList 0 (by simp),
    Vector.getElem_toList]
  rfl

theorem full_path_c10_output_equal (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 38 =
      Cryptopals.MD4Path55.stepWord block 38 := by
  rw [c10_step_word_is_rotated_input,
    c10_step_word_is_rotated_input block,
    Cryptopals.MD4Paper124ThirdRound55.full_path_c10_input_equal block path]

theorem full_path_state_after_c10 (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 39
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 39
    right[0] = left[0] ^^^ 0x80000000 ∧
    right[1] = left[1] ∧
    right[2] = left[2] ∧
    right[3] = left[3] ^^^ 0x80000000 := by
  dsimp only
  obtain ⟨h0, h1, h2, h3⟩ := Cryptopals.MD4Paper124ThirdRound55.full_path_state_after_d10 block path
  refine ⟨?_, ?_, ?_, ?_⟩
  · rw [trace_step_zero, trace_step_zero]
    exact h3
  · simpa only [step_word_eq_trace_at
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 38 (by decide),
      step_word_eq_trace_at block 38 (by decide)] using
      Cryptopals.MD4Paper124ThirdRound55.full_path_c10_output_equal block path
  · rw [trace_step_two, trace_step_two]
    exact h1
  · rw [trace_step_three, trace_step_three]
    exact h2

private def b10StepInput (block : WordBlock) : Word :=
  let state := traceAt block 39
  state[0] + Cryptopals.MD4ModificationCore.parity
    state[1] state[2] state[3] + block[14] + 0x6ed9eba1

private theorem two_high_bits_cancel (x y : Word) :
    (x ^^^ 0x80000000) + (y ^^^ 0x80000000) = x + y := by
  rw [← Cryptopals.MD4WangFirstDifference55.high_bit_add_eq_xor,
    ← Cryptopals.MD4WangFirstDifference55.high_bit_add_eq_xor]
  calc
    _ = x + y + (0x80000000 + 0x80000000) := by ring
    _ = x + y := by
      rw [show (0x80000000 : Word) + 0x80000000 = 0 by decide]
      simp

theorem full_path_b10_input_equal (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    b10StepInput (Cryptopals.MD4WordEncoding55.differentialBlock block) =
      b10StepInput block := by
  obtain ⟨h0, h1, h2, h3⟩ := Cryptopals.MD4Paper124ThirdRound55.full_path_state_after_c10 block path
  simp only [b10StepInput]
  rw [h0, h1, h2, h3,
    Cryptopals.MD4DifferentialSuffix55.wang_unchanged_word block 14
      (by decide) (by decide) (by decide) (by decide)]
  simp only [Cryptopals.MD4ModificationCore.parity]
  rw [show ∀ b c d : Word,
      b ^^^ c ^^^ (d ^^^ 0x80000000) =
        (b ^^^ c ^^^ d) ^^^ 0x80000000 from by intros; ac_rfl]
  rw [two_high_bits_cancel]

private theorem b10_step_word_is_rotated_input (block : WordBlock) :
    Cryptopals.MD4Path55.stepWord block 39 =
      (b10StepInput block).rotateLeft 15 := by
  rw [step_word_eq_trace_at block 39 (by decide), trace_at_succ]
  simp only [show 39 / 16 = 2 by decide,
    show 39 % 16 = 7 by decide]
  rw [Cryptopals.MD4ModificationCore.third_round_step_output]
  simp only [Cryptopals.MD4ModificationCore.forwardThird,
    Cryptopals.MD4ModificationCore.forwardWord,
    Cryptopals.MD4ModificationCore.inputWord,
    show Cryptopals.MD4.wordIndex 2 7 = 14 by decide,
    show Cryptopals.MD4.shift 2 7 = 15 by decide]
  rw [List.getD_eq_getElem block.toList 0 (by simp),
    Vector.getElem_toList]
  rfl

theorem full_path_b10_output_equal (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 39 =
      Cryptopals.MD4Path55.stepWord block 39 := by
  rw [b10_step_word_is_rotated_input,
    b10_step_word_is_rotated_input block,
    Cryptopals.MD4Paper124ThirdRound55.full_path_b10_input_equal block path]

theorem full_path_state_after_b10 (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    let left := traceAt block 40
    let right := traceAt
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 40
    right[0] = left[0] ^^^ 0x80000000 ∧
    right[1] = left[1] ∧
    right[2] = left[2] ∧
    right[3] = left[3] := by
  dsimp only
  obtain ⟨h0, h1, h2, h3⟩ := Cryptopals.MD4Paper124ThirdRound55.full_path_state_after_c10 block path
  refine ⟨?_, ?_, ?_, ?_⟩
  · rw [trace_step_zero, trace_step_zero]
    exact h3
  · simpa only [step_word_eq_trace_at
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 39 (by decide),
      step_word_eq_trace_at block 39 (by decide)] using
      Cryptopals.MD4Paper124ThirdRound55.full_path_b10_output_equal block path
  · rw [trace_step_two, trace_step_two]
    exact h1
  · rw [trace_step_three, trace_step_three]
    exact h2

private def a11StepInput (block : WordBlock) : Word :=
  let state := traceAt block 40
  state[0] + Cryptopals.MD4ModificationCore.parity
    state[1] state[2] state[3] + block[1] + 0x6ed9eba1

theorem full_path_a11_input_equal (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    a11StepInput (Cryptopals.MD4WordEncoding55.differentialBlock block) =
      a11StepInput block := by
  obtain ⟨h0, h1, h2, h3⟩ := Cryptopals.MD4Paper124ThirdRound55.full_path_state_after_b10 block path
  simp only [a11StepInput]
  rw [h0, h1, h2, h3,
    Cryptopals.MD4WangFirstDifference55.wang_word_one_difference,
    ← Cryptopals.MD4WangFirstDifference55.high_bit_add_eq_xor]
  calc
    _ = (traceAt block 40)[0] +
        Cryptopals.MD4ModificationCore.parity
          (traceAt block 40)[1] (traceAt block 40)[2]
          (traceAt block 40)[3] + block[1] + 0x6ed9eba1 +
          (0x80000000 + 0x80000000) := by ring
    _ = _ := by
      rw [show (0x80000000 : Word) + 0x80000000 = 0 by decide]
      simp

private theorem a11_step_word_is_rotated_input (block : WordBlock) :
    Cryptopals.MD4Path55.stepWord block 40 =
      (a11StepInput block).rotateLeft 3 := by
  rw [step_word_eq_trace_at block 40 (by decide), trace_at_succ]
  simp only [show 40 / 16 = 2 by decide,
    show 40 % 16 = 8 by decide]
  rw [Cryptopals.MD4ModificationCore.third_round_step_output]
  simp only [Cryptopals.MD4ModificationCore.forwardThird,
    Cryptopals.MD4ModificationCore.forwardWord,
    Cryptopals.MD4ModificationCore.inputWord,
    show Cryptopals.MD4.wordIndex 2 8 = 1 by decide,
    show Cryptopals.MD4.shift 2 8 = 3 by decide]
  rw [List.getD_eq_getElem block.toList 0 (by simp),
    Vector.getElem_toList]
  rfl

theorem full_path_a11_output_equal (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 40 =
      Cryptopals.MD4Path55.stepWord block 40 := by
  rw [a11_step_word_is_rotated_input,
    a11_step_word_is_rotated_input block,
    Cryptopals.MD4Paper124ThirdRound55.full_path_a11_input_equal block path]

/-- All disturbances cancel after the last edited message word is read. -/
theorem full_path_equal_after_a11 (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    traceAt block 41 =
      traceAt (Cryptopals.MD4WordEncoding55.differentialBlock block) 41 := by
  obtain ⟨h0, h1, h2, h3⟩ := Cryptopals.MD4Paper124ThirdRound55.full_path_state_after_b10 block path
  apply Vector.ext
  intro index within
  have cases : index = 0 ∨ index = 1 ∨ index = 2 ∨ index = 3 := by omega
  rcases cases with rfl | rfl | rfl | rfl
  · rw [trace_step_zero, trace_step_zero, h3]
  · simpa only [step_word_eq_trace_at
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 40 (by decide),
      step_word_eq_trace_at block 40 (by decide)] using
      (Cryptopals.MD4Paper124ThirdRound55.full_path_a11_output_equal block path).symm
  · rw [trace_step_two, trace_step_two, h1]
  · rw [trace_step_three, trace_step_three, h2]


end Cryptopals.MD4Paper124ThirdRound55
