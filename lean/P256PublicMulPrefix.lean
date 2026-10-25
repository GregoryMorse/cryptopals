import P256PublicMulStages
import P256MontgomeryProduct

set_option autoImplicit false

/-! The complete alternating product/reduction prefix computes four
full-product Montgomery steps. Every operand and carry precondition is
derived from the actual preceding stage, including all raw inputs. -/
namespace Cryptopals.P256PublicMulPrefix

open WordRegisterMachine WordRegisterViews WordRegisterFiveViews WordFiveAddition WordSquareCrosses P256CarryLimb P256PublicMulFrames

def code : List Instruction := stage0 ++ stage1 ++ stage2 ++ stage3

set_option maxRecDepth 4096 in
theorem instruction_count : code.length = 145 := by rfl

theorem program_partition : P256PublicMulProgram.program = code ++ P256PublicMulProgram.select ++ P256PublicMulProgram.stores := by
  simpa only [code, stage0, stage1, stage2, stage3, List.append_assoc] using P256PublicMulProgram.partition_exact

theorem source_contract (state : State) (leftBound : bounded (words4 state 15 16 17 18))
    (rightBound : bounded (words4 state 19 20 21 22)) :
    let next := run radix code state
    Bounded5 (words5 next 8 9 4 5 6) ∧ next.carry = 0 ∧ pack5 (words5 next 8 9 4 5 6) =
      WordMontgomeryReduction.run radix P256MontgomeryFold.prime 4
        (pack (words4 state 15 16 17 18) * pack (words4 state 19 20 21 22)) ∧
      pack5 (words5 next 8 9 4 5 6) < radix ^ 4 + P256MontgomeryFold.prime := by
  let s1 := run radix stage0 state
  let s2 := run radix stage1 s1
  let s3 := run radix stage2 s2
  let s4 := run radix stage3 s3
  have frame0 := input_frames state stage0 (by simp [stages])
  have frame1 := input_frames s1 stage1 (by simp [stages])
  have frame2 := input_frames s2 stage2 (by simp [stages])
  have left1 := frame0.1
  have left2 := frame1.1.trans left1
  have left3 := frame2.1.trans left2
  have right1 := frame0.2
  have right2 := frame1.2.trans right1
  have right3 := frame2.2.trans right2
  have r1 := (right_registers s1 state right1).2.1
  have r2 := (right_registers s2 state right2).2.2.1
  have r3 := (right_registers s3 state right3).2.2.2
  have bLeft1 : bounded (words4 s1 15 16 17 18) := (congrArg bounded left1).mpr leftBound
  have bLeft2 : bounded (words4 s2 15 16 17 18) := (congrArg bounded left2).mpr leftBound
  have bLeft3 : bounded (words4 s3 15 16 17 18) := (congrArg bounded left3).mpr leftBound
  have bRight1 : s1.registers 20 < radix := by rw [r1]; exact rightBound.2.1
  have bRight2 : s2.registers 21 < radix := by rw [r2]; exact rightBound.2.2.1
  have bRight3 : s3.registers 22 < radix := by rw [r3]; exact rightBound.2.2.2
  have h0 := P256PublicMulStages.stage0_contract state leftBound rightBound.1
  have h1 := P256PublicMulStages.stage1_contract s1 bLeft1 bRight1 h0.1 h0.2.2.1 h0.2.2.2.1
  have h2 := P256PublicMulStages.stage2_contract s2 bLeft2 bRight2 h1.1 h1.2.2.1 h1.2.2.2.1
  have h3 := P256PublicMulStages.stage3_contract s3 bLeft3 bRight3 h2.1 h2.2.2.1 h2.2.2.2.1
  rw [left1, r1] at h1
  rw [left2, r2] at h2
  rw [left3, r3] at h3
  let left := words4 state 15 16 17 18
  let right := words4 state 19 20 21 22
  have computed := WordInterleavedMontgomery.zero_initial radix P256MontgomeryFold.prime P256MontgomeryFold.coefficient
    (pack left) (LimbSourceLayout.wordsList right) (by decide) P256MontgomeryFold.parameter_identity
  rw [P256MontgomeryProduct.words_pack] at computed
  have assembled : pack5 (words5 s4 8 9 4 5 6) = WordInterleavedMontgomery.loop radix P256MontgomeryFold.prime
      (pack left) 0 (LimbSourceLayout.wordsList right) := by
    rw [h3.2.2.1, h2.2.1, h1.2.1, h0.2.1]
    simp only [WordInterleavedMontgomery.loop, LimbSourceLayout.wordsList, Nat.zero_add, left, right, words4]
  have value := assembled.trans computed
  dsimp only
  rw [code, run_append, run_append, run_append]
  exact ⟨h3.1, h3.2.1, value, h3.2.2.2⟩

end Cryptopals.P256PublicMulPrefix
