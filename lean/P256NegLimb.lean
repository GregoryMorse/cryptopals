import P256NegProgram
import P256SubLimb

set_option autoImplicit false

/-! Exact conditional ordinate negation, including the original value's
retention and the noncanonical representations of zero. -/
namespace Cryptopals.P256NegLimb

open P256CarryLimb WordRegisterViews WordRegisterSubtract
open WordRegisterControl

theorem sub_prefix (state : WordRegisterMachine.State) :
    let next := WordRegisterMachine.run radix P256NegProgram.subPrefix state
    let difference := subChain primeWords (words4 state 6 7 8 9)
    words4 next 2 3 4 5 = difference.1 ∧ next.registers 0 = (subStep 0 0 difference.2).1 ∧
      words4 next 10 11 12 13 = difference.1 ∧ words4 next 6 7 8 9 = words4 state 6 7 8 9 ∧
      next.registers 1 = state.registers 1 := by
  simp only [P256NegProgram.subPrefix, WordRegisterMachine.run, sub_instruction, sbb_instruction,
    mov_instruction, P256SubLimb.clear_instruction, WordRegisterMachine.read,
    WordRegisterMachine.put, WordRegisterMachine.writeFlag, Function.update_apply]
  simp [words4, subChain, primeWords, radix]

theorem add_prefix (state : WordRegisterMachine.State) :
    let next := WordRegisterMachine.run radix P256NegProgram.addPrefix state
    let corrected := addChain (words4 state 2 3 4 5) primeWords
    words4 next 2 3 4 5 = corrected.1 ∧ next.registers 0 = (state.registers 0 + corrected.2) % radix ∧
      words4 next 10 11 12 13 = words4 state 10 11 12 13 ∧
      words4 next 6 7 8 9 = words4 state 6 7 8 9 ∧ next.registers 1 = state.registers 1 := by
  simp [P256NegProgram.addPrefix, WordRegisterMachine.run, WordRegisterMachine.execute,
    WordRegisterMachine.add, WordRegisterMachine.read, WordRegisterMachine.writeFlag,
    words4, addChain, addStep, primeWords, radix]

theorem correction_zero (state : State) :
    (run radix (P256NegProgram.addPrefix.map Instruction.core) state).zero =
      decide ((WordRegisterMachine.run radix P256NegProgram.addPrefix state.core).registers 0 = 0) := by
  rfl

theorem selection_exact (state : State) :
    words4 (run radix P256NegProgram.selection state).core 2 3 4 5 =
      if state.core.registers 1 = 0 then words4 state.core 6 7 8 9 else
        if state.zero then words4 state.core 2 3 4 5 else words4 state.core 10 11 12 13 := by
  by_cases sign : state.core.registers 1 = 0 <;> cases flag : state.zero <;>
    simp [P256NegProgram.selection, run, execute, flag, sign, WordRegisterMachine.read,
      WordRegisterMachine.put, words4]

theorem source_computed (state : State) (within : bounded (words4 state.core 6 7 8 9)) :
    pack (words4 (run radix P256NegProgram.program state).core 2 3 4 5) =
      if state.core.registers 1 = 0 then pack (words4 state.core 6 7 8 9) else
        P256SubLimb.computed primeWords (words4 state.core 6 7 8 9) := by
  let first := run radix (P256NegProgram.subPrefix.map Instruction.core) state
  let second := run radix (P256NegProgram.addPrefix.map Instruction.core) first
  let input := words4 state.core 6 7 8 9
  let difference := subChain primeWords input
  let correction := addChain difference.1 primeWords
  have firstCore : first.core = WordRegisterMachine.run radix P256NegProgram.subPrefix state.core := core_projection _ _ _
  have secondCore : second.core = WordRegisterMachine.run radix P256NegProgram.addPrefix first.core := core_projection _ _ _
  have subtraction := sub_prefix state.core
  have addition := add_prefix first.core
  have bounds := subChain_correct primeWords input primeWords_bounded within
  have firstWords : words4 first.core 2 3 4 5 = difference.1 := by rw [firstCore]; exact subtraction.1
  have saved : words4 first.core 10 11 12 13 = difference.1 := by rw [firstCore]; exact subtraction.2.2.1
  have firstTop : first.core.registers 0 = if difference.2 = 1 then radix - 1 else 0 := by
    rw [firstCore, subtraction.2.1]
    exact P256SubLimb.borrow_word _ bounds.2.2
  have output : words4 second.core 2 3 4 5 = correction.1 := by rw [secondCore, addition.1, firstWords]
  have savedSecond : words4 second.core 10 11 12 13 = difference.1 := by rw [secondCore, addition.2.2.1, saved]
  have original : words4 second.core 6 7 8 9 = input := by
    rw [secondCore, addition.2.2.2.1, firstCore]; exact subtraction.2.2.2.1
  have sign : second.core.registers 1 = state.core.registers 1 := by
    rw [secondCore, addition.2.2.2.2, firstCore]; exact subtraction.2.2.2.2
  have top : second.core.registers 0 = selector difference.2 correction.2 := by
    rw [secondCore, addition.2.1, firstTop, firstWords]; rfl
  have zero : second.zero = decide (selector difference.2 correction.2 = 0) := by
    rw [correction_zero, ← secondCore, top]
  rw [P256NegProgram.partitions_exact, run_append, run_append, selection_exact]
  change pack (if second.core.registers 1 = 0 then words4 second.core 6 7 8 9 else
      if second.zero then words4 second.core 2 3 4 5 else words4 second.core 10 11 12 13) = _
  rw [zero, original, sign, output, savedSecond]
  unfold P256SubLimb.computed
  simp only [Bool.decide_iff]
  split_ifs <;> rfl

def value (input sign : Nat) : Nat := if sign = 0 then input else P256RawSubtraction.rawValue P256CarryFault.prime input

theorem source_contract (state : State) (within : bounded (words4 state.core 6 7 8 9)) :
    pack (words4 (run radix P256NegProgram.program state).core 2 3 4 5) =
      value (pack (words4 state.core 6 7 8 9)) (state.core.registers 1) := by
  rw [source_computed state within, P256SubLimb.computed_assembly _ _ primeWords_bounded within, primeWords_pack]
  rw [P256RawSubtraction.assembly_exact _ _ P256CarryFault.prime_lt_limb
    (by rw [← radix_four]; exact pack_lt_radix_four _ within)]
  rfl

theorem value_bounded (input sign : Nat) (within : input < P256CarryFault.limbModulus) :
    value input sign < P256CarryFault.limbModulus := by
  unfold value
  split_ifs
  · exact within
  · exact P256RawSubtraction.value_bounded _ _ P256CarryFault.prime_lt_limb within

theorem residue (input sign : Nat) (within : input < P256CarryFault.limbModulus) :
    value input sign % P256CarryFault.prime =
      if sign = 0 then input % P256CarryFault.prime else P256RawSubtraction.fieldDifference P256CarryFault.prime input := by
  unfold value
  split_ifs
  · rfl
  · exact P256RawSubtraction.no_wrap_residue _ _ (by have h := P256CarryFault.prime_add_gap; have h' := P256CarryFault.gap_lt_prime; omega)

theorem zero_representation : value 0 1 = P256CarryFault.prime := by decide

theorem operands_checked : codeCheck radix P256NegProgram.program = true := by rfl

theorem every_prefix (state : State) (within : WordRegisterBounds.Bounded radix state.core) (count : Nat) :
    WordRegisterBounds.Bounded radix (run radix (P256NegProgram.program.take count) state).core :=
  prefix_bound radix P256NegProgram.program state count (by decide) (by decide) within operands_checked

end Cryptopals.P256NegLimb
