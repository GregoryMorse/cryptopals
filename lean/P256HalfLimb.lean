import P256HalfProgram
import P256HalfWords
import WordRegisterViews
import WordRegisterSubtract

set_option autoImplicit false

/-! Exact source-level composition of the conditional halver: the original
words are saved before addition, the latched parity controls all four
restores, and the carry is masked before the four cross-word shifts. -/
namespace Cryptopals.P256HalfLimb

open P256CarryLimb WordRegisterViews
open WordRegisterControl

theorem prefix_exact (state : WordRegisterMachine.State) :
    let next := WordRegisterMachine.run radix P256HalfProgram.corePrefix state
    let added := addChain (words4 state 6 7 8 9) primeWords
    words4 next 6 7 8 9 = added.1 ∧ next.registers 0 = added.2 % radix ∧
      words4 next 10 11 12 13 = words4 state 6 7 8 9 := by
  simp [P256HalfProgram.corePrefix, WordRegisterMachine.run, WordRegisterMachine.execute,
    WordRegisterMachine.add, WordRegisterMachine.read, WordRegisterMachine.put,
    WordRegisterMachine.writeFlag, words4, addChain, addStep, primeWords, radix]

theorem selection_exact (state : State) (bit : state.core.registers 0 ≤ 1) :
    let next := run radix P256HalfProgram.selection state
    words4 next.core 6 7 8 9 =
        (if state.core.registers 10 % 2 = 0 then words4 state.core 10 11 12 13 else words4 state.core 6 7 8 9) ∧
      next.core.registers 0 = if state.core.registers 10 % 2 = 0 then 0 else state.core.registers 0 := by
  have mask := P256HalfWords.and_carry (state.core.registers 0) (state.core.registers 10) bit
  by_cases even : state.core.registers 10 % 2 = 0
  · simp [P256HalfProgram.selection, run, execute, WordRegisterMachine.read,
      WordRegisterMachine.put, WordRegisterMachine.writeFlag, Nat.one_and_eq_mod_two, words4, even, mask]
  · simp [P256HalfProgram.selection, run, execute, WordRegisterMachine.read,
      WordRegisterMachine.writeFlag, Nat.one_and_eq_mod_two, words4, even, mask]

theorem shifts_exact (state : State) :
    words4 (run radix P256HalfProgram.shifts state).core 6 7 8 9 =
      P256HalfWords.shift (words4 state.core 6 7 8 9) (state.core.registers 0) := by
  simp [P256HalfProgram.shifts, run, execute, WordRegisterMachine.read,
    WordRegisterMachine.writeFlag, words4, P256HalfWords.shift, P256HalfWords.pairShift]

theorem source_exact (state : State) (within : bounded (words4 state.core 6 7 8 9)) :
    words4 (run radix P256HalfProgram.program state).core 6 7 8 9 =
      P256HalfWords.half (words4 state.core 6 7 8 9) := by
  let next := run radix (P256HalfProgram.corePrefix.map Instruction.core) state
  have projected : next.core = WordRegisterMachine.run radix P256HalfProgram.corePrefix state.core :=
    core_projection radix P256HalfProgram.corePrefix state
  have addition := prefix_exact state.core
  have saved : words4 next.core 10 11 12 13 = words4 state.core 6 7 8 9 := by rw [projected]; exact addition.2.2
  have bounds := addChain_correct (words4 state.core 6 7 8 9) primeWords within primeWords_bounded
  have carry : next.core.registers 0 = (addChain (words4 state.core 6 7 8 9) primeWords).2 := by
    rw [projected, addition.2.1, Nat.mod_eq_of_lt (lt_of_le_of_lt bounds.2.2 (by decide : 1 < radix))]
  have bit : next.core.registers 0 ≤ 1 := by rw [carry]; exact bounds.2.2
  have selection := selection_exact next bit
  have low : next.core.registers 10 = (words4 state.core 6 7 8 9).w0 := congrArg Words.w0 saved
  have wordSelection : words4 (run radix P256HalfProgram.selection next).core 6 7 8 9 =
      (P256HalfWords.selected (words4 state.core 6 7 8 9)).1 := by
    rw [selection.1, low, saved, projected, addition.1]
    unfold P256HalfWords.selected
    split_ifs <;> rfl
  have topSelection : (run radix P256HalfProgram.selection next).core.registers 0 =
      (P256HalfWords.selected (words4 state.core 6 7 8 9)).2 := by
    rw [selection.2, low, carry]
    unfold P256HalfWords.selected
    split_ifs <;> rfl
  rw [P256HalfProgram.partitions_exact, run_append, run_append, shifts_exact]
  change P256HalfWords.shift (words4 (run radix P256HalfProgram.selection next).core 6 7 8 9)
      ((run radix P256HalfProgram.selection next).core.registers 0) = _
  rw [wordSelection, topSelection]
  rfl

theorem source_contract (state : State) (within : bounded (words4 state.core 6 7 8 9)) :
    let output := words4 (run radix P256HalfProgram.program state).core 6 7 8 9
    bounded output ∧ pack output = P256HalfWords.halfValue (pack (words4 state.core 6 7 8 9)) := by
  rw [source_exact state within]
  exact P256HalfWords.half_contract _ within

theorem operands_checked : codeCheck radix P256HalfProgram.program = true := by rfl

theorem every_prefix (state : State) (within : WordRegisterBounds.Bounded radix state.core) (count : Nat) :
    WordRegisterBounds.Bounded radix (run radix (P256HalfProgram.program.take count) state).core :=
  prefix_bound radix P256HalfProgram.program state count (by decide) P256HalfWords.radix_even within operands_checked

end Cryptopals.P256HalfLimb
