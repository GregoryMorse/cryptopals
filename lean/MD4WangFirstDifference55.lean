import MD4DifferentialSuffix55
import MD4Path55
import MD4NaitoThird55
import MD4C6Bit32Correction55

set_option autoImplicit false

namespace Cryptopals.MD4WangFirstDifference55

abbrev WordBlock := Cryptopals.MD4WordEncoding55.WordBlock

private theorem rotateLeft_xor_7 (x y : BitVec 32) :
    (x ^^^ y).rotateLeft 7 = x.rotateLeft 7 ^^^ y.rotateLeft 7 := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index within
  simp [BitVec.getLsbD_rotateLeft, BitVec.getLsbD_xor,
    Bool.and_xor_distrib_left]
  by_cases low : index < 7 <;> simp [low, within]

theorem high_bit_add_eq_xor (word : BitVec 32) :
    word + 0x80000000 = word ^^^ 0x80000000 := by
  have negative : -(0x80000000 : BitVec 32) = 0x80000000 := by decide
  have toggle := Cryptopals.MD4NaitoThird55.incremental_toggle_bit word (31 : BitVec 5)
  dsimp only at toggle
  have mask : ((1 : BitVec 32) <<< (31 : BitVec 5).toNat) = 0x80000000 := by
    decide
  rw [mask] at toggle
  split at toggle
  · simpa only [BitVec.sub_eq_add_neg, negative] using toggle
  · exact toggle

theorem rotate_high_bit_toggle (word : BitVec 32) :
    (word + 0x80000000).rotateLeft 7 =
      word.rotateLeft 7 ^^^ 0x00000040 := by
  rw [high_bit_add_eq_xor, rotateLeft_xor_7]
  congr 1

theorem bit_six_clear_turns_toggle_into_add (word : BitVec 32)
    (clear : word.getLsbD 6 = false) :
    word ^^^ 0x00000040 = word + 0x00000040 := by
  have disjoint : word &&& (0x00000040 : BitVec 32) = 0 := by
    change word &&& BitVec.twoPow 32 6 = 0
    rw [BitVec.and_twoPow, clear]
    rfl
  exact (Cryptopals.MD4C6Bit32Correction55.add_disjoint_eq_xor
    word 0x00000040 disjoint).symm

theorem wang_word_one_difference (block : WordBlock) :
    (Cryptopals.MD4WordEncoding55.differentialBlock block)[1] =
      block[1] + 0x80000000 := by
  simp [Cryptopals.MD4WordEncoding55.differentialBlock,
    Cryptopals.MD4Collision.applyWangDifferential]

theorem wang_word_zero_unchanged (block : WordBlock) :
    block.toList.getD 0 0 =
      (Cryptopals.MD4WordEncoding55.differentialBlock block).toList.getD 0 0 := by
  rw [List.getD_eq_getElem block.toList 0 (by simp),
    List.getD_eq_getElem
      (Cryptopals.MD4WordEncoding55.differentialBlock block).toList 0 (by simp)]
  exact (Cryptopals.MD4DifferentialSuffix55.wang_unchanged_word
    block 0 (by decide) (by decide) (by decide) (by decide)).symm

theorem equal_after_first_step (block : WordBlock) :
    Cryptopals.MD4TailTrace55.traceAt block 1 =
      Cryptopals.MD4TailTrace55.traceAt
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 1 := by
  rw [show (1 : Nat) = 0 + 1 by decide,
    Cryptopals.MD4TailTrace55.trace_at_succ,
    Cryptopals.MD4TailTrace55.trace_at_succ]
  exact Cryptopals.MD4DifferentialSuffix55.round_step_matches_of_word
    Cryptopals.MD4.initial block
    (Cryptopals.MD4WordEncoding55.differentialBlock block)
    0 0 (by
      change block.toList.getD 0 0 =
        (Cryptopals.MD4WordEncoding55.differentialBlock block).toList.getD 0 0
      exact wang_word_zero_unchanged block)

theorem second_step_toggles_bit_six
    (state : Cryptopals.MD4.State) (block : WordBlock) :
    (Cryptopals.MD4.roundStep state 0 1
      (Cryptopals.MD4WordEncoding55.differentialBlock block))[1] =
    (Cryptopals.MD4.roundStep state 0 1 block)[1] ^^^ 0x00000040 := by
  simp [Cryptopals.MD4.roundStep, Cryptopals.MD4.wordIndex,
    Cryptopals.MD4.shift, wang_word_one_difference]
  rw [← BitVec.add_assoc]
  exact rotate_high_bit_toggle
    (state[0] + (state[1] &&& state[2] ||| ~~~state[1] &&& state[3]) +
      block[1])

theorem second_step_word_difference (block : WordBlock) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 1 =
      Cryptopals.MD4Path55.stepWord block 1 ^^^ 0x00000040 := by
  rw [Cryptopals.MD4TailTrace55.step_word_eq_trace_at _ 1 (by decide),
    Cryptopals.MD4TailTrace55.step_word_eq_trace_at block 1 (by decide),
    Cryptopals.MD4TailTrace55.trace_at_succ
      (Cryptopals.MD4WordEncoding55.differentialBlock block) 1,
    Cryptopals.MD4TailTrace55.trace_at_succ block 1,
    ← equal_after_first_step block]
  exact second_step_toggles_bit_six
    (Cryptopals.MD4TailTrace55.traceAt block 1) block

theorem second_step_positive_difference (block : WordBlock)
    (clear : (Cryptopals.MD4Path55.stepWord block 1).getLsbD 6 = false) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 1 =
      Cryptopals.MD4Path55.stepWord block 1 + 0x00000040 := by
  rw [second_step_word_difference,
    bit_six_clear_turns_toggle_into_add _ clear]

theorem full_path_sets_d1_bit_six_zero (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 1).getLsbD 6 = false := by
  have selected := (List.all_eq_true.mp path)
    (⟨1, 6, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
    (by simp [Cryptopals.MD4Path55.allConditions,
      Cryptopals.MD4Path55.firstConditions0])
  simpa [Cryptopals.MD4Path55.holds] using selected

theorem full_path_first_positive_difference (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 1 =
      Cryptopals.MD4Path55.stepWord block 1 + 0x00000040 := by
  exact second_step_positive_difference block
    (full_path_sets_d1_bit_six_zero block path)

end Cryptopals.MD4WangFirstDifference55
