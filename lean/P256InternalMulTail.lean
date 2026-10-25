import P256InternalMulFolds
import WordRegisterSubtract

set_option autoImplicit false

/-! The 19 literal final instructions: the flag-preserving zero MOV,
high-half addition, fifth carry word, four copies, subtraction and restore. -/
namespace Cryptopals.P256InternalMulTail

open WordRegisterMachine P256CarryLimb P256InternalMulFolds WordRegisterSubtract

def addCode : List Instruction :=
  [.mov (.imm 0) 14, .adc (.reg 2) 6, .adc (.reg 3) 7, .adc (.reg 4) 8,
    .adc (.reg 5) 9, .adc (.imm 0) 14]

def selectCode : List Instruction :=
  [.mov (.reg 6) 2, .mov (.reg 7) 3, .mov (.reg 8) 4, .mov (.reg 9) 5,
    .sub (.imm (radix - 1)) 6, .sbb (.imm (2 ^ 32 - 1)) 7, .sbb (.imm 0) 8,
    .sbb (.imm P256MontgomeryFold.constant) 9, .sbb (.imm 0) 14,
    .cmov (.reg 2) 6, .cmov (.reg 3) 7, .cmov (.reg 4) 8, .cmov (.reg 5) 9]

theorem code_partition : P256InternalMulProgram.finish = addCode ++ selectCode := by rfl

theorem add_exact (state : State) (zero : state.carry = 0) :
    let next := run radix addCode state
    let result := addChain (words state 6 7 8 9) (words state 2 3 4 5)
    words next 6 7 8 9 = result.1 ∧ next.registers 14 = result.2 % radix := by
  simp [addCode, run, execute, WordRegisterMachine.add, WordRegisterMachine.read, put, writeFlag,
    words, addChain, addStep, zero]

theorem select_exact (state : State) :
    words (run radix selectCode state) 6 7 8 9 =
      P256MontgomeryFinish.select (words state 6 7 8 9) (state.registers 14) := by
  simp only [selectCode, run, sub_instruction, sbb_instruction, cmov_instruction, mov_instruction,
    WordRegisterMachine.read, put, writeFlag, Function.update_apply]
  simp [words, P256MontgomeryFinish.select, subChain, primeWords, P256MontgomeryFold.constant,
    P256MontgomeryFold.half]
  exact words_ite ((subStep (state.registers 14) 0 (subChain (words state 6 7 8 9) primeWords).2).2 = 1)
    (words state 6 7 8 9) (subChain (words state 6 7 8 9) primeWords).1

theorem finish_exact (state : State) (zero : state.carry = 0)
    (lowBound : bounded (words state 2 3 4 5)) (highBound : bounded (words state 6 7 8 9)) :
    words (run radix P256InternalMulProgram.finish state) 6 7 8 9 =
      P256MontgomeryFinish.finish (words state 2 3 4 5) (words state 6 7 8 9) := by
  have addition := add_exact state zero
  have bounds := addChain_correct (words state 6 7 8 9) (words state 2 3 4 5) highBound lowBound
  have carryBound : (addChain (words state 6 7 8 9) (words state 2 3 4 5)).2 < radix :=
    lt_of_le_of_lt bounds.2.2 (by decide : 1 < radix)
  rw [code_partition, run_append, select_exact, addition.1, addition.2, Nat.mod_eq_of_lt carryBound]
  rfl

end Cryptopals.P256InternalMulTail
