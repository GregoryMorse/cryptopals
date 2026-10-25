import P256InlinePrograms
import WordRegisterSelectReuse

set_option autoImplicit false

/-! Both actual inline prefixes and their shared subtraction/restore.
The carry word is physical AX, so it is kept separate from MUL-specific
register permutations. All unread add operands survive until their use. -/
namespace Cryptopals.P256InlineLimb

open WordRegisterMachine WordRegisterViews WordRegisterSubtract P256CarryLimb

theorem add_prefix_exact (state : State) :
    let next := run radix P256InlinePrograms.addPrefix state
    let expected := addChain (words4 state 6 7 8 9) (words4 state 10 11 12 13)
    words4 next 6 7 8 9 = expected.1 ∧ next.registers 0 = expected.2 % radix := by
  simp [P256InlinePrograms.addPrefix, run, execute, WordRegisterMachine.add, WordRegisterMachine.read,
    writeFlag, words4, addChain, addStep]

theorem double_prefix_exact (state : State) :
    let next := run radix P256InlinePrograms.doublePrefix state
    let expected := addChain (words4 state 6 7 8 9) (words4 state 6 7 8 9)
    words4 next 6 7 8 9 = expected.1 ∧ next.registers 0 = expected.2 % radix := by
  simp [P256InlinePrograms.doublePrefix, run, execute, WordRegisterMachine.add, WordRegisterMachine.read,
    writeFlag, words4, addChain, addStep]

theorem suffix_exact (state : State) :
    words4 (run radix P256InlinePrograms.suffix state) 10 11 12 13 =
      P256MontgomeryFinish.select (words4 state 6 7 8 9) (state.registers 0) := by
  simp only [P256InlinePrograms.suffix, run, sub_instruction, sbb_instruction, cmov_instruction, mov_instruction,
    WordRegisterMachine.read, put, writeFlag, Function.update_apply]
  simp [words4, P256MontgomeryFinish.select, subChain, primeWords]
  exact words_ite ((subStep (state.registers 0) 0 (subChain (words4 state 6 7 8 9) primeWords).2).2 = 1)
    (words4 state 6 7 8 9) (subChain (words4 state 6 7 8 9) primeWords).1

theorem add_exact (state : State) (leftBound : bounded (words4 state 6 7 8 9)) (rightBound : bounded (words4 state 10 11 12 13)) :
    words4 (run radix P256InlinePrograms.addProgram state) 10 11 12 13 =
      P256MontgomeryFinish.finish (words4 state 6 7 8 9) (words4 state 10 11 12 13) := by
  have addition := add_prefix_exact state
  have bounds := addChain_correct (words4 state 6 7 8 9) (words4 state 10 11 12 13) leftBound rightBound
  have bitBound : (addChain (words4 state 6 7 8 9) (words4 state 10 11 12 13)).2 < radix :=
    lt_of_le_of_lt bounds.2.2 (by decide : 1 < radix)
  rw [P256InlinePrograms.partitions_exact.1, run_append, suffix_exact,
    addition.1, addition.2, Nat.mod_eq_of_lt bitBound]
  unfold P256MontgomeryFinish.finish
  rw [WordRegisterSelectReuse.add_chain_comm (words4 state 10 11 12 13) (words4 state 6 7 8 9)]

theorem double_exact (state : State) (within : bounded (words4 state 6 7 8 9)) :
    words4 (run radix P256InlinePrograms.doubleProgram state) 10 11 12 13 =
      P256MontgomeryFinish.finish (words4 state 6 7 8 9) (words4 state 6 7 8 9) := by
  have addition := double_prefix_exact state
  have bounds := addChain_correct (words4 state 6 7 8 9) (words4 state 6 7 8 9) within within
  have bitBound : (addChain (words4 state 6 7 8 9) (words4 state 6 7 8 9)).2 < radix :=
    lt_of_le_of_lt bounds.2.2 (by decide : 1 < radix)
  rw [P256InlinePrograms.partitions_exact.2, run_append, suffix_exact,
    addition.1, addition.2, Nat.mod_eq_of_lt bitBound]
  rfl

end Cryptopals.P256InlineLimb
